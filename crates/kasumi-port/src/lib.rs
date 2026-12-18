//! A process-local, cooperative port lease registry.
//!
//! It arbitrates only between code that asks it: in-process allocators that
//! claim through [`claim`] / [`reserve_range`]. It is not a system-wide
//! allocator and cannot see raw binders (a listener made with a plain `bind`,
//! an outbound connection's source port, another process). Those can still take
//! a port in the window between a probe's release and the child's bind; the OS
//! bind is the final arbiter there, and a lost race stays a visible failure
//! rather than a silently shared endpoint.
//!
//! The registry mutex guards bookkeeping only: it is held while ports are
//! inserted or removed, never for the lifetime of a core or a test.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, OnceLock};

fn leased_ports() -> &'static Mutex<HashSet<u16>> {
    static LEASED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    LEASED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// One poison policy for every holder: a panicking test must not cascade into
/// "registry poisoned" failures in the rest of the suite.
fn lock() -> MutexGuard<'static, HashSet<u16>> {
    leased_ports()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// An RAII reservation of local ports, released on drop.
pub struct PortLease {
    ports: Vec<u16>,
}

impl PortLease {
    /// The first reserved port.
    pub fn base(&self) -> u16 {
        self.ports[0]
    }

    /// Every reserved port.
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        let mut leased = lock();
        for port in &self.ports {
            leased.remove(port);
        }
    }
}

/// Claim `ports` in the registry, or `None` when any is already claimed.
///
/// The caller must own the ports at this moment (its probe sockets are still
/// bound, or it is about to bind them): this checks only the registry, never
/// the OS. The returned lease must be held until the owner is confirmed
/// listening, the start failed, or teardown finished.
pub fn claim(ports: &[u16]) -> Option<PortLease> {
    let mut leased = lock();
    if ports.iter().any(|port| leased.contains(port)) {
        return None;
    }
    leased.extend(ports.iter().copied());
    Some(PortLease {
        ports: ports.to_vec(),
    })
}

/// Reserve `span` consecutive ports from `start` that are in neither `used`
/// (the caller's OS-level snapshot) nor the registry, and return the lease.
///
/// `None` means the range is exhausted. It never falls back to `start`: a
/// fallback span could overlap a port another allocator still holds, and the
/// registry would then hand out a second guard for one entry whose release is
/// not independent -- dropping either guard would free the port under the
/// other owner. Exhaustion is the caller's to report, not to mask.
pub fn reserve_range(start: u16, span: u16, used: &HashSet<u16>) -> Option<PortLease> {
    let mut leased = lock();
    let span = u32::from(span);
    if span == 0 {
        return None;
    }
    // Scan in u32 so the last valid start (`u16::MAX - span + 1`) is
    // reachable without overflowing, and a start near the top is still
    // served when its span fits.
    let last_start = u32::from(u16::MAX) + 1 - span;
    let mut port = u32::from(start);
    while port <= last_start {
        if (0..span).all(|i| {
            let candidate = (port + i) as u16;
            !used.contains(&candidate) && !leased.contains(&candidate)
        }) {
            let ports: Vec<u16> = (0..span).map(|i| (port + i) as u16).collect();
            leased.extend(ports.iter().copied());
            return Some(PortLease { ports });
        }
        port += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_a_lease_releases_its_ports() {
        // Far below any lease start, so no sibling test holds them.
        let _held = claim(&[7, 8]).expect("claim the low ports");
        assert!(claim(&[8, 9]).is_none(), "an overlapping claim is refused");
        drop(_held);
        let released = claim(&[7, 8]).expect("released ports are reusable");
        drop(released);
    }

    #[test]
    fn reserve_range_skips_used_and_leased_ports_and_reuses_released_ones() {
        let used = HashSet::from([41001]);
        let first = reserve_range(41000, 2, &used).expect("a free pair");
        assert_eq!(first.base(), 41002);
        // A second lease anchored on the same start skips the held pair.
        let second = reserve_range(41000, 2, &used).expect("the next free pair");
        assert_eq!(second.base(), 41004);
        // Dropping the first makes its base free again.
        drop(first);
        let third = reserve_range(41002, 2, &used).expect("the released pair");
        assert_eq!(third.base(), 41002);
        drop((second, third));
    }

    #[test]
    fn reserve_range_serves_a_start_near_the_top_of_the_range() {
        let top =
            reserve_range(65534, 2, &HashSet::new()).expect("the last two ports are a valid span");
        assert_eq!(top.base(), 65534);
        assert_eq!(top.ports(), &[65534, 65535]);
        drop(top);
        assert!(
            reserve_range(65535, 2, &HashSet::new()).is_none(),
            "a span that does not fit is exhaustion, not a truncated lease"
        );
    }

    #[test]
    fn reserve_range_reports_exhaustion_without_aliasing_a_held_port() {
        // A control port is held while the diagnostic range has nowhere to go:
        // the old fallback would have returned a second guard for it, and
        // dropping either guard would have freed the port under the other.
        let start = 63990u16;
        let span = 2u16;
        let control = claim(&[start]).expect("hold the control port");
        let used: HashSet<u16> = (start..=u16::MAX).collect();
        assert!(
            reserve_range(start, span, &used).is_none(),
            "exhaustion is reported, never masked by a fallback claim"
        );
        assert!(
            claim(&[start]).is_none(),
            "the held control port is still owned by its only guard"
        );
        drop(control);
        assert!(
            claim(&[start]).is_some(),
            "dropping the real owner releases the port"
        );
    }

    #[test]
    fn concurrent_churners_never_hold_one_port_twice() {
        // A deliberately tiny pool with many churners: claim must make a
        // second claim of a held port fail, never alias it. This proves the
        // cooperative registry only; raw binders and other processes are
        // outside it.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ports: Vec<u16> = (42000..42008).collect();
        let held: Vec<AtomicUsize> = ports.iter().map(|_| AtomicUsize::new(0)).collect();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..300 {
                        for (i, port) in ports.iter().enumerate() {
                            if let Some(lease) = claim(&[*port]) {
                                assert_eq!(
                                    held[i].fetch_add(1, Ordering::SeqCst),
                                    0,
                                    "port {port} was held twice at once"
                                );
                                std::hint::spin_loop();
                                held[i].fetch_sub(1, Ordering::SeqCst);
                                drop(lease);
                            }
                        }
                    }
                });
            }
        });
    }
}
