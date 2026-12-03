//! SOCKS5 domain-name CONNECT to an onion service (RFC 1928 / 1929).
//!
//! The only code in this crate that dials a socket. It talks to a *local*
//! SOCKS proxy (the supervised Tor client) and hands it the onion hostname as
//! a domain name (`ATYP = 0x03`): the hostname is never resolved by this
//! process or the operating system, so no DNS query for it can leave the host.
//! A proxy address that is not loopback is refused.
//!
//! Username/password authentication carries only the local [`IsolationContext`]
//! token, which Tor uses for stream isolation (`IsolateSOCKSAuth`): different
//! contexts do not share a circuit. The token is random and local; it is not a
//! DID and identifies nothing.
//!
//! Anything unexpected from the proxy is an error. There is no fallback to a
//! direct connection, and no retry over another route.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::onion::OnionV3Endpoint;
use crate::profile::IsolationContext;
use crate::{AnonError, Result};

const SOCKS_VERSION: u8 = 5;
const AUTH_USER_PASS: u8 = 2;
const CMD_CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const AUTH_USER: &[u8] = b"mininet";

/// Dial `proxy` and CONNECT to `endpoint`, within `timeout`.
pub(crate) fn connect_via_socks(
    proxy: SocketAddr,
    endpoint: &OnionV3Endpoint,
    isolation: &IsolationContext,
    timeout: Duration,
    cancelled: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<TcpStream> {
    if timeout.is_zero() {
        return Err(AnonError::Expired);
    }
    connect_until(
        proxy,
        endpoint,
        isolation,
        Instant::now() + timeout,
        cancelled,
    )
}

/// Longest single connect attempt, so a pending dial notices cancellation.
const DIAL_SLICE: Duration = Duration::from_millis(100);

/// As [`connect_via_socks`], against one **absolute** deadline that covers the
/// TCP dial *and* the negotiation: time spent dialing is not given back to the
/// handshake, and a cancellation (stop, profile change) ends a dial that is
/// still pending.
pub(crate) fn connect_until(
    proxy: SocketAddr,
    endpoint: &OnionV3Endpoint,
    isolation: &IsolationContext,
    deadline: Instant,
    cancelled: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<TcpStream> {
    if !proxy.ip().is_loopback() {
        return Err(AnonError::ProfileDenied);
    }
    let cancelled = Arc::new(cancelled);
    let remaining = |now: Instant| deadline.saturating_duration_since(now);
    let mut stream = loop {
        if cancelled() {
            return Err(AnonError::Stopped);
        }
        let left = remaining(Instant::now());
        if left.is_zero() {
            return Err(AnonError::Expired);
        }
        match TcpStream::connect_timeout(&proxy, left.min(DIAL_SLICE)) {
            Ok(s) => break s,
            // A slice that timed out is retried (until the deadline); any
            // other failure (refused, unreachable) is final.
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e.into()),
        }
    };
    if cancelled() {
        return Err(AnonError::Stopped);
    }
    let left = remaining(Instant::now());
    if left.is_zero() {
        return Err(AnonError::Expired);
    }
    stream.set_read_timeout(Some(left))?;
    stream.set_write_timeout(Some(left))?;
    // The whole negotiation shares what is left of the one deadline and can be
    // cancelled; per-read timeouts alone would let a proxy that dribbles
    // replies hold it open.
    let watch = cancelled.clone();
    let guard = crate::profile::DeadlineGuard::start(stream.try_clone()?, left, move || watch());
    let negotiated = handshake(
        &mut stream,
        &endpoint.hostname(),
        endpoint.port(),
        isolation.token().as_bytes(),
    );
    drop(guard);
    negotiated?;
    // The session's own deadlines are the caller's concern from here on.
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

/// Whether something accepts connections at the loopback `addr` (used to wait
/// for the supervised Tor client's SOCKS port). Refuses non-loopback addresses.
pub(crate) fn probe_loopback(addr: SocketAddr, timeout: Duration) -> bool {
    addr.ip().is_loopback() && TcpStream::connect_timeout(&addr, timeout).is_ok()
}

/// Run the SOCKS5 negotiation on an already-connected stream.
pub(crate) fn handshake<S: Read + Write>(
    s: &mut S,
    host: &str,
    port: u16,
    password: &[u8],
) -> Result<()> {
    if host.is_empty() || host.len() > 255 || password.is_empty() || password.len() > 255 {
        return Err(AnonError::Malformed);
    }
    // Offer exactly one method: username/password.
    s.write_all(&[SOCKS_VERSION, 1, AUTH_USER_PASS])?;
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice)?;
    if choice[0] != SOCKS_VERSION || choice[1] != AUTH_USER_PASS {
        return Err(AnonError::Protocol);
    }
    let mut auth = vec![1u8, AUTH_USER.len() as u8];
    auth.extend_from_slice(AUTH_USER);
    auth.push(password.len() as u8);
    auth.extend_from_slice(password);
    s.write_all(&auth)?;
    let mut status = [0u8; 2];
    s.read_exact(&mut status)?;
    if status[0] != 1 || status[1] != 0 {
        return Err(AnonError::Protocol);
    }
    // CONNECT by domain name: the proxy resolves it; we never do.
    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, 0, ATYP_DOMAIN, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != SOCKS_VERSION {
        return Err(AnonError::Protocol);
    }
    if head[1] != 0 {
        return Err(AnonError::Proxy(head[1]));
    }
    if head[2] != 0 {
        return Err(AnonError::Protocol);
    }
    // Consume the bound address precisely; anything else is a violation.
    let skip = match head[3] {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len)?;
            len[0] as usize + 2
        }
        _ => return Err(AnonError::Protocol),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;
    use std::net::TcpListener;

    use super::*;

    /// A scripted proxy: bytes it will send, and everything the client wrote.
    struct Script {
        reply: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }
    impl Read for Script {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.reply.read(b)
        }
    }
    impl Write for Script {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A fresh runtime isolation token, as the real connector sends: never a
    /// literal secret in test source.
    fn token() -> Vec<u8> {
        IsolationContext::fresh().unwrap().token().into_bytes()
    }

    fn script(reply: &[u8]) -> Script {
        Script {
            reply: Cursor::new(reply.to_vec()),
            sent: Vec::new(),
        }
    }

    fn good_reply() -> Vec<u8> {
        let mut r = vec![5, 2, 1, 0];
        r.extend_from_slice(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        r
    }

    /// Server half of the handshake for in-process loopback tests; returns the
    /// requested (host, port, password).
    pub(crate) fn serve_handshake<S: Read + Write>(s: &mut S) -> (String, u16, Vec<u8>) {
        let mut g = [0u8; 3];
        s.read_exact(&mut g).unwrap();
        assert_eq!(g, [5, 1, 2]);
        s.write_all(&[5, 2]).unwrap();
        let mut h = [0u8; 2];
        s.read_exact(&mut h).unwrap();
        let mut user = vec![0u8; h[1] as usize];
        s.read_exact(&mut user).unwrap();
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).unwrap();
        let mut pass = vec![0u8; pl[0] as usize];
        s.read_exact(&mut pass).unwrap();
        s.write_all(&[1, 0]).unwrap();
        let mut r = [0u8; 5];
        s.read_exact(&mut r).unwrap();
        assert_eq!(&r[..4], &[5, 1, 0, 3], "domain-name CONNECT only");
        let mut host = vec![0u8; r[4] as usize];
        s.read_exact(&mut host).unwrap();
        let mut p = [0u8; 2];
        s.read_exact(&mut p).unwrap();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        (
            String::from_utf8(host).unwrap(),
            u16::from_be_bytes(p),
            pass,
        )
    }

    #[test]
    fn the_onion_name_is_sent_as_a_domain_never_resolved_locally() {
        let host = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        let mut s = script(&good_reply());
        handshake(&mut s, host, 80, &token()).unwrap();
        // greeting, auth, then CONNECT with ATYP=3 and the literal hostname.
        assert_eq!(&s.sent[..3], &[5, 1, 2]);
        let connect = &s.sent[s.sent.len() - (4 + 1 + host.len() + 2)..];
        assert_eq!(&connect[..4], &[5, 1, 0, 3]);
        assert_eq!(connect[4] as usize, host.len());
        assert_eq!(&connect[5..5 + host.len()], host.as_bytes());
        assert_eq!(&connect[5 + host.len()..], &80u16.to_be_bytes());
    }

    #[test]
    fn only_the_username_password_method_is_offered_and_accepted() {
        // Proxy picks "no authentication": refused, since isolation relies on auth.
        assert_eq!(
            handshake(&mut script(&[5, 0]), "a.onion", 80, &token()).unwrap_err(),
            AnonError::Protocol
        );
        assert_eq!(
            handshake(&mut script(&[4, 2]), "a.onion", 80, &token()).unwrap_err(),
            AnonError::Protocol
        );
        assert_eq!(
            handshake(&mut script(&[5, 2, 1, 1]), "a.onion", 80, &token()).unwrap_err(),
            AnonError::Protocol
        );
    }

    #[test]
    fn proxy_failure_codes_surface_and_are_never_retried_elsewhere() {
        for code in [1u8, 4, 0xf0, 0xf2, 0xf7] {
            let reply = [5, 2, 1, 0, 5, code, 0, 1];
            assert_eq!(
                handshake(&mut script(&reply), "a.onion", 80, &token()).unwrap_err(),
                AnonError::Proxy(code)
            );
        }
    }

    #[test]
    fn malformed_replies_are_protocol_violations() {
        for tail in [
            vec![5u8, 0, 1, 1, 0, 0, 0, 0, 0, 0], // reserved byte set
            vec![5, 0, 0, 9, 0, 0],               // unknown address type
            vec![4, 0, 0, 1, 0, 0, 0, 0, 0, 0],   // wrong version
        ] {
            let mut r = vec![5, 2, 1, 0];
            r.extend_from_slice(&tail);
            assert_eq!(
                handshake(&mut script(&r), "a.onion", 80, &token()).unwrap_err(),
                AnonError::Protocol
            );
        }
        // Truncated mid-reply is an I/O error, not a success.
        assert!(handshake(&mut script(&[5, 2, 1, 0, 5, 0]), "a.onion", 80, &token()).is_err());
    }

    #[test]
    fn domain_and_ipv6_bound_addresses_are_consumed_exactly() {
        let mut r = vec![5, 2, 1, 0, 5, 0, 0, 3, 3];
        r.extend_from_slice(b"abc");
        r.extend_from_slice(&[0, 80]);
        assert!(handshake(&mut script(&r), "a.onion", 80, &token()).is_ok());
        let mut r6 = vec![5, 2, 1, 0, 5, 0, 0, 4];
        r6.extend_from_slice(&[0; 18]);
        assert!(handshake(&mut script(&r6), "a.onion", 80, &token()).is_ok());
    }

    #[test]
    fn oversized_or_empty_inputs_are_refused_before_any_write() {
        let mut s = script(&good_reply());
        assert!(handshake(&mut s, "", 80, &token()).is_err());
        assert!(handshake(&mut s, &"a".repeat(256), 80, &token()).is_err());
        assert!(handshake(&mut s, "a.onion", 80, &Vec::<u8>::new()).is_err());
        assert!(s.sent.is_empty());
    }

    #[test]
    fn a_non_loopback_proxy_is_refused_without_connecting() {
        let e = OnionV3Endpoint::from_public_key([1; 32], 80).unwrap();
        let iso = IsolationContext::fresh().unwrap();
        for addr in ["8.8.8.8:9050", "192.168.1.5:9050", "[2001:db8::1]:9050"] {
            assert_eq!(
                connect_via_socks(
                    addr.parse().unwrap(),
                    &e,
                    &iso,
                    Duration::from_secs(1),
                    || false
                )
                .unwrap_err(),
                AnonError::ProfileDenied
            );
        }
    }

    #[test]
    fn dialing_and_the_handshake_share_one_absolute_deadline() {
        use std::io::Write as _;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // A proxy that accepts, then dribbles one byte at a time forever.
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // First byte of a valid choice, then silence far longer than the
            // deadline: only the deadline can end the exchange.
            let _ = s.write_all(&[5]);
            std::thread::sleep(Duration::from_secs(3));
        });
        let endpoint = OnionV3Endpoint::from_public_key([7; 32], 80).unwrap();
        let isolation = IsolationContext::fresh().unwrap();
        // The dial has, in effect, already used 300 ms of a 500 ms budget:
        // only the remaining 200 ms may go to the handshake, not a new 500.
        let started = Instant::now();
        let deadline = started + Duration::from_millis(200);
        let err = connect_until(addr, &endpoint, &isolation, deadline, || false).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(450),
            "{:?} after {:?}",
            err,
            started.elapsed()
        );
        assert!(
            matches!(err, AnonError::Io(_) | AnonError::Expired),
            "{err:?}"
        );
        drop(server);

        // A deadline already in the past never dials at all.
        let none = connect_until(addr, &endpoint, &isolation, Instant::now(), || false);
        assert_eq!(none.unwrap_err(), AnonError::Expired);
    }

    #[test]
    fn a_stop_ends_a_dial_that_has_not_completed_and_one_before_it_starts() {
        let endpoint = OnionV3Endpoint::from_public_key([7; 32], 80).unwrap();
        let isolation = IsolationContext::fresh().unwrap();
        // Cancelled from the start: nothing is dialed, whatever is listening.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = Instant::now();
        let err = connect_via_socks(addr, &endpoint, &isolation, Duration::from_secs(30), || {
            true
        })
        .unwrap_err();
        assert_eq!(err, AnonError::Stopped);
        assert!(t.elapsed() < Duration::from_millis(200));
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "no connection was attempted");

        // Cancelled while the proxy stalls the handshake: released promptly,
        // not at the 30 s budget.
        let stall = TcpListener::bind("127.0.0.1:0").unwrap();
        let saddr = stall.local_addr().unwrap();
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f2 = flag.clone();
        let h = std::thread::spawn(move || {
            connect_via_socks(
                saddr,
                &endpoint,
                &isolation,
                Duration::from_secs(30),
                move || f2.load(std::sync::atomic::Ordering::SeqCst),
            )
        });
        let (_held, _) = stall.accept().unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let t = Instant::now();
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(h.join().unwrap().is_err());
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }
}
