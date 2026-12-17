//! Test-only port ownership helpers shared by the backend, daemon and core test
//! binaries.
//!
//! Two different problems need two different primitives:
//!
//! * [`HeldPort`] owns a bound, non-listening socket. A bound socket that is not
//!   listening refuses connections while still reserving the port, so a refusal
//!   assertion can run with no probe-and-release window, and the same socket can
//!   later be put into listen mode for a zero-close handoff.
//! * [`claim`] / [`PortLease`] (re-exported from `kasumi-port`) is the
//!   process-local cooperative registry for ports a child process is about to
//!   bind itself. The lease is held from just before the child starts until it
//!   is confirmed listening (or the start failed), so parallel allocations in
//!   the same process never hand out the same port.
//!
//! What this cannot cover, and does not promise: the registry only arbitrates
//! between code that asks it. Raw binders (a plain `bind`), a child's outbound
//! source-port allocation, and other processes share no view of it, so any of
//! them can still take a port in the window between a probe's release and the
//! child's bind. [`real_core_suite_guard`] serializes such tests within one
//! binary to bound that churn; across processes the OS bind is the final
//! arbiter and a lost race stays a visible failure, never a silently shared
//! endpoint.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Child;
use std::time::{Duration, Instant};

pub use kasumi_port::{PortLease, claim};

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

/// Bind an ephemeral loopback listener and claim its port in the registry,
/// retrying when a parallel allocator already holds it. Keep both the listener
/// and the lease for as long as the server serves.
pub fn claimed_listener() -> io::Result<(TcpListener, PortLease)> {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        if let Some(lease) = claim(&[port]) {
            return Ok((listener, lease));
        }
    }
}

/// One guard shared by the real-core tests of a binary. Parallel tests each
/// hand ports to a child after releasing their probe sockets, and the child's
/// own outbound connections draw ephemeral source ports, so serializing them
/// bounds the churn the cooperative registry cannot see. It is a per-process
/// mutex: it makes no promise across test binaries or other processes.
///
/// The tokio mutex lets an async test hold it across awaits; a plain `#[test]`
/// takes [`real_core_suite_guard_blocking`] instead. Both use the same lock.
pub async fn real_core_suite_guard() -> tokio::sync::MutexGuard<'static, ()> {
    suite_lock().lock().await
}

/// [`real_core_suite_guard`] for a synchronous test (panics inside a runtime).
pub fn real_core_suite_guard_blocking() -> tokio::sync::MutexGuard<'static, ()> {
    suite_lock().blocking_lock()
}

fn suite_lock() -> &'static tokio::sync::Mutex<()> {
    static SUITE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &SUITE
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
    fn a_claimed_listener_stays_claimed_while_bound() {
        let (listener, lease) = claimed_listener().unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(claim(&[port]).is_none(), "a parallel allocator sees it");
        drop(lease);
        assert!(claim(&[port]).is_some());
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
