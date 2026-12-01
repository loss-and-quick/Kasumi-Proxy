//! Privilege separation for the desktop data-path.
//!
//! Instead of running the whole WebKit GUI elevated, the GUI stays unprivileged and
//! drives a small privileged process that owns the data-path. They speak [`proto`]
//! over an OS transport ([`transport`]): a unix socket to a pkexec'd root helper on
//! Linux, a named pipe to a LocalSystem service on Windows. The request loop
//! ([`server`]), the client ([`client`]) and the GUI-side [`RemotePlatform`] are
//! shared; only the transport and the launch/lifecycle differ per OS.

pub mod client;
pub mod proto;
pub mod remote;
pub mod server;
pub mod session;
pub mod transport;

pub use client::Client;
pub use remote::RemotePlatform;

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod hlog;

// Linux: the GUI spawns the root helper through pkexec/sudo and it exits with the
// GUI. Windows hosts the same data-path in a LocalSystem service under the SCM.
#[cfg(target_os = "linux")]
pub mod entry;
#[cfg(target_os = "linux")]
pub mod spawn;
#[cfg(target_os = "linux")]
pub use entry::run_helper;
#[cfg(target_os = "linux")]
pub use spawn::spawn_and_connect;

#[cfg(target_os = "windows")]
pub mod connect;
#[cfg(target_os = "windows")]
pub mod service;
#[cfg(target_os = "windows")]
pub use connect::connect_service;

/// Acquire an exclusive cross-process lock in `run_dir` so a replacement portable
/// helper waits for the previous helper's teardown before binding its pipe.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn acquire_runtime_lock(
    run_dir: &std::path::Path,
    timeout: std::time::Duration,
) -> anyhow::Result<std::fs::File> {
    use anyhow::Context;
    tokio::fs::create_dir_all(run_dir)
        .await
        .with_context(|| format!("create run dir {}", run_dir.display()))?;
    let lock_path = run_dir.join("transient.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open transient lock {}", lock_path.display()))?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "timed out waiting for previous transient helper teardown ({})",
                        lock_path.display()
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(e)
                    .with_context(|| format!("lock transient helper {}", lock_path.display()));
            }
        }
    }
}

/// Reap an already-finished active connection task before admitting a new client.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn reap_finished_active<T>(
    active: &mut Option<(tokio::task::JoinHandle<()>, T)>,
) -> bool {
    if active.as_ref().is_some_and(|(task, _)| task.is_finished()) {
        if let Some((task, _)) = active.take() {
            let _ = task.await;
        }
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{acquire_runtime_lock, reap_finished_active};

    #[tokio::test]
    async fn second_runtime_lock_waits_until_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = acquire_runtime_lock(dir.path(), Duration::from_secs(5))
            .await
            .unwrap();

        assert!(
            acquire_runtime_lock(dir.path(), Duration::from_millis(60))
                .await
                .is_err()
        );

        let path = dir.path().to_path_buf();
        let second =
            tokio::spawn(async move { acquire_runtime_lock(&path, Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!second.is_finished());

        drop(first);
        let _second_lock = second.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reap_finished_active_clears_only_finished_tasks() {
        let running = tokio::spawn(std::future::pending::<()>());
        let mut active = Some((running, 1u32));
        assert!(!reap_finished_active(&mut active).await);
        assert!(active.is_some());
        if let Some((task, _)) = active.take() {
            task.abort();
        }

        let finished = tokio::spawn(async {});
        while !finished.is_finished() {
            tokio::task::yield_now().await;
        }
        let mut active = Some((finished, 2u32));
        assert!(reap_finished_active(&mut active).await);
        assert!(active.is_none());
    }
}
