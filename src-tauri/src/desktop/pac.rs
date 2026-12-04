//! A tiny PAC (proxy auto-config) server for the `pac` proxy mode. It serves one
//! static PAC over HTTP on loopback that points browsers at the core's local http +
//! socks inbound, with a DIRECT fallback for loopback/plain hosts. There is only one
//! server per process, so it is held in a module global rather than on the platform.
//! Like the rest of the OS-proxy layer it runs in the GUI process, not the helper.

use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

static SERVER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// The PAC script pointing at the local proxy, DIRECT for loopback/plain hosts.
fn build_pac(http_port: u16, socks_port: u16) -> String {
    format!(
        "function FindProxyForURL(url, host) {{\n  \
         if (isPlainHostName(host) || host == \"localhost\" || shExpMatch(host, \"127.*\")) \
         return \"DIRECT\";\n  \
         return \"PROXY 127.0.0.1:{http_port}; SOCKS5 127.0.0.1:{socks_port}; DIRECT\";\n}}\n"
    )
}

/// Serve the PAC on an already-bound listener, replacing the stored handle. The caller
/// proves the port is free by holding the bind; handing the listener here closes the
/// re-bind window that exists when binding by port number. Callers must stop any prior
/// server before binding the listener they hand in.
fn start_on_listener(listener: TcpListener, http_port: u16, socks_port: u16) -> Option<String> {
    let port = listener.local_addr().ok()?.port();
    let pac = build_pac(http_port, socks_port);
    let handle = tokio::spawn(serve(listener, pac));
    *SERVER.lock().unwrap() = Some(handle);
    Some(format!("http://127.0.0.1:{port}/proxy.pac"))
}

/// Start (replacing any prior) the PAC server on `pac_port` and return the URL to
/// hand the OS, or `None` if the port could not be bound. The URL carries the port the
/// listener actually holds, so a `pac_port` of 0 lets the OS pick one.
pub async fn start(pac_port: u16, http_port: u16, socks_port: u16) -> Option<String> {
    stop().await;
    let listener = TcpListener::bind(("127.0.0.1", pac_port)).await.ok()?;
    start_on_listener(listener, http_port, socks_port)
}

/// Stop the PAC server if running. Idempotent. Awaits the aborted task so the
/// listener is truly dropped before a caller re-binds the port (restart with new
/// ports).
pub async fn stop() {
    let handle = SERVER.lock().unwrap().take();
    if let Some(h) = handle {
        h.abort();
        let _ = h.await;
    }
}

/// Answer every connection with the same PAC document until the task is aborted.
async fn serve(listener: TcpListener, pac: String) {
    let body = pac.into_bytes();
    let response = format!(
        "HTTP/1.0 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            // Transient accept errors (EMFILE, …) mustn't spin the loop hot.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let head = response.clone();
        let body = body.clone();
        tokio::spawn(async move {
            // Drain the request line so the client doesn't see a reset before the body.
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            let _ = sock.flush().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GET the PAC from `port` and return the raw response.
    async fn fetch_pac(port: u16) -> String {
        let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to the pac server");
        sock.write_all(b"GET /proxy.pac HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        sock.read_to_string(&mut out).await.unwrap();
        out
    }

    /// The bound port out of a PAC server URL.
    fn pac_port(url: &str) -> u16 {
        url.strip_prefix("http://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix("/proxy.pac"))
            .and_then(|port| port.parse().ok())
            .expect("pac URL carries the bound port")
    }

    #[tokio::test]
    async fn serves_the_pac_and_stops() {
        // Retry over fresh ports, not the same port: a foreign ephemeral bind can grab a
        // released port between stop() and our proof bind, but it cannot make bind() fail
        // on every fresh OS-assigned port. A leaked listener, by contrast, keeps the port
        // it held; proving release by binding that same port would fail on every attempt,
        // so exhausting the loop is a real leak signal. No sleeps, no re-binding by port
        // number: the restarted server serves on the listener the test holds.
        for _ in 0..5 {
            let url = start(0, 10809, 10808).await.expect("pac server starts");
            let port = pac_port(&url);
            assert_eq!(url, format!("http://127.0.0.1:{port}/proxy.pac"));

            let out = fetch_pac(port).await;
            assert!(out.starts_with("HTTP/1.0 200 OK"));
            assert!(out.contains("PROXY 127.0.0.1:10809; SOCKS5 127.0.0.1:10808; DIRECT"));

            stop().await;
            match TcpListener::bind(("127.0.0.1", port)).await {
                Ok(listener) => {
                    // stop() released the port and we hold it now, so no process can
                    // steal it before the restart serves on this same listener.
                    let again =
                        start_on_listener(listener, 1081, 1080).expect("restart on held listener");
                    assert_eq!(again, format!("http://127.0.0.1:{port}/proxy.pac"));
                    let out = fetch_pac(port).await;
                    assert!(out.starts_with("HTTP/1.0 200 OK"));
                    assert!(out.contains("PROXY 127.0.0.1:1081; SOCKS5 127.0.0.1:1080; DIRECT"));
                    stop().await;
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("unexpected bind error while proving stop() freed the port: {e}"),
            }
        }
        panic!("stop() never released the port it held in 5 attempts");
    }
}
