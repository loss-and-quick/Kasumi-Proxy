//! Test-only port ownership helpers shared by the backend, daemon and core test
//! binaries.
//!
//! Two different problems need two different primitives:
//!
//! * [`HeldPort`] owns a bound, non-listening socket. A bound socket that is not
//!   listening refuses connections while still reserving the port, so a refusal
//!   assertion can run with no probe-and-release window, and the same socket can
//!   later be put into listen mode for a zero-close handoff.
//! * [`claim`] / [`PortLease`] is a process-local registry for ports a child
//!   process is about to bind itself. The lease is held from just before the
//!   child starts until it is confirmed listening (or the start failed), so
//!   parallel allocations in the same process never hand out the same port.
//!
//! The registry is per process. Two test binaries (or a test binary and any
//! other process) share no registry, so a port free in both can still be claimed
//! twice; the OS bind is the final arbiter and a lost race stays a visible
//! failure, never a silently shared endpoint. A system-wide allocator would need
//! OS-level coordination, which is out of scope.

use std::collections::HashSet;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Child;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// A loopback TCP socket bound to an ephemeral port and left non-listening.
///
/// While it lives the port is reserved: connects are refused (bound but not
/// listening) and no other binder can take it.
pub struct HeldPort {
    socket: tokio::net::TcpSocket,
    addr: SocketAddr,
}

impl HeldPort {
    /// Bind an IPv4 loopback ephemeral port without listening.
    pub fn reserve_v4() -> io::Result<Self> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind("127.0.0.1:0".parse().expect("valid loopback addr"))?;
        let addr = socket.local_addr()?;
        Ok(Self { socket, addr })
    }

    /// The reserved address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The reserved port.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Turn the same socket into a listener: no close and rebind in between, so
    /// the port cannot be taken by anyone else in the handoff. Needs a Tokio
    /// runtime (the resulting listener is registered with its reactor).
    pub fn into_listener(self) -> io::Result<tokio::net::TcpListener> {
        self.socket.listen(1024)
    }
}

fn leased_ports() -> &'static Mutex<HashSet<u16>> {
    static LEASED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    LEASED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// An RAII claim on local ports in this process's registry, released on drop.
pub struct PortLease {
    ports: Vec<u16>,
}

impl PortLease {
    /// The claimed ports, in claim order.
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// The first claimed port.
    pub fn first(&self) -> u16 {
        self.ports[0]
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        if let Ok(mut leased) = leased_ports().lock() {
            for port in &self.ports {
                leased.remove(port);
            }
        }
    }
}

/// Claim `ports` in this process's registry, or `None` when any is already
/// claimed. The caller must own the ports at this moment (its probe sockets are
/// still bound); this checks only the registry, not the OS.
pub fn claim(ports: &[u16]) -> Option<PortLease> {
    let mut leased = leased_ports()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if ports.iter().any(|port| leased.contains(port)) {
        return None;
    }
    leased.extend(ports.iter().copied());
    Some(PortLease {
        ports: ports.to_vec(),
    })
}

/// Reserve `count` distinct ephemeral loopback ports plus the ports `derive`
/// computes from them, as one lease.
///
/// The probe sockets stay bound while the registry claim is recorded and are
/// dropped only afterwards, so a parallel allocator in this process can never
/// observe the ports free in between. The returned lease must be held until the
/// child that binds these ports is confirmed listening (or its start failed).
pub fn reserve_ports(
    count: usize,
    derive: impl Fn(&[u16]) -> Vec<u16>,
) -> io::Result<(Vec<u16>, PortLease)> {
    for _ in 0..100 {
        let mut held: Vec<TcpListener> = Vec::new();
        let mut ports: Vec<u16> = Vec::new();
        let mut retry = false;
        for _ in 0..count {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            if ports.contains(&port) {
                retry = true;
                break;
            }
            ports.push(port);
            held.push(listener);
        }
        if retry {
            continue;
        }
        let mut all = ports.clone();
        for extra in derive(&ports) {
            if all.contains(&extra) {
                retry = true;
                break;
            }
            match TcpListener::bind(("127.0.0.1", extra)) {
                Ok(listener) => {
                    all.push(extra);
                    held.push(listener);
                }
                Err(_) => {
                    retry = true;
                    break;
                }
            }
        }
        if retry {
            continue;
        }
        if let Some(lease) = claim(&all) {
            drop(held);
            return Ok((ports, lease));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no free non-colliding port set after 100 attempts",
    ))
}

/// Wait until `port` accepts a connection, failing early when the child exits.
/// Used to confirm a started core is listening before its port lease drops.
pub fn wait_until_listening(child: &mut Child, port: u16, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "child process exited prematurely with status {status} before port {port} opened"
            ));
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
        return Err(format!(
            "child process exited with status {status} while waiting for port {port}"
        ));
    }
    Err(format!(
        "port {port} did not become available within {timeout:?}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_held_port_refuses_and_the_same_socket_can_listen() {
        let held = HeldPort::reserve_v4().unwrap();
        let addr = held.addr();
        assert!(TcpStream::connect(addr).is_err(), "not listening yet");
        let listener = held.into_listener().unwrap();
        assert_eq!(listener.local_addr().unwrap(), addr);
        TcpStream::connect(addr).expect("the listener accepts on the same port");
        drop(listener);
    }

    #[test]
    fn a_claim_excludes_a_second_claim_until_dropped() {
        let first = claim(&[41010, 41011]).expect("first claim");
        assert!(claim(&[41011, 41012]).is_none(), "overlap is refused");
        assert!(claim(&[41012]).is_some());
        drop(first);
        assert!(claim(&[41010]).is_some(), "released ports are reusable");
    }

    #[test]
    fn concurrent_churners_never_hold_one_port_twice() {
        // A deliberately tiny port pool with many churners: the registry must
        // make a second claim of a held port fail, never alias it.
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

    #[test]
    fn reserved_ports_are_distinct_and_leased_until_dropped() {
        let (ports, lease) = reserve_ports(2, |p| vec![p[0].wrapping_add(1)]).unwrap();
        assert_ne!(ports[0], ports[1]);
        assert_eq!(lease.ports().len(), 3);
        assert!(
            claim(&ports).is_none(),
            "a parallel allocator sees the reservation"
        );
        drop(lease);
        assert!(claim(&ports).is_some());
    }
}
