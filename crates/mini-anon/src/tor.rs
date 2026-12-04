//! Tor client supervision and the anonymous connector built on it.
//!
//! This module owns three narrow things:
//!
//! 1. [`render_torrc`] — a *fixed-shape* configuration generator. The torrc is
//!    produced from typed fields only; no caller-supplied configuration text,
//!    no `Exec`/control-port/transport-plugin lines, SOCKS bound to loopback,
//!    `IsolateSOCKSAuth` on, `SafeSocks` on, client-only.
//! 2. [`TorProcess`] — spawns the pinned `tor` binary with fixed arguments and
//!    **no shell**, an emptied environment, a private data directory, and kills
//!    it on drop. The binary's BLAKE3 digest must match the pinned value.
//! 3. [`TorProvider`] — the [`AnonymousConnector`]: it re-checks the broker,
//!    insists the grant is for exactly the locator's endpoint, then performs a
//!    SOCKS5 domain CONNECT through the local proxy.
//!
//! **Not verified here:** that a real `tor` process builds circuits, that the
//! onion service is reachable, and that nothing else on the host reaches the
//! network. No live Tor test has run. A pinned digest is checked before spawn,
//! not atomically with it; it detects a replaced binary, it does not defend a
//! host an attacker already controls.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use mini_crypto::HashAlgorithm;

use crate::locator::VerifiedServiceLocator;
use crate::profile::{AnonymousConnector, AnonymousReadSession, NetworkBroker, RouteGrant};
use crate::socks5::connect_via_socks;
use crate::{AnonError, Result};

/// Longest time one connect attempt may take.
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Where a hosted onion service forwards to. Always `127.0.0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HiddenServicePorts {
    /// Port published on the onion address.
    pub virtual_port: u16,
    /// Loopback port the local public-read service listens on.
    pub local_port: u16,
}

/// Typed Tor configuration.
#[derive(Debug, Clone)]
pub struct TorConfig {
    /// Absolute path to the pinned `tor` executable.
    pub tor_binary: PathBuf,
    /// BLAKE3 digest the executable must match before it is spawned.
    pub tor_binary_blake3: [u8; 32],
    /// Private state directory (created `0700`, must not be a symlink).
    pub data_dir: PathBuf,
    /// Loopback SOCKS port for client connections (nonzero).
    pub socks_port: u16,
    /// Optional hosted onion service.
    pub hidden_service: Option<HiddenServicePorts>,
}

fn safe_path(path: &Path) -> Result<&str> {
    let s = path.to_str().ok_or(AnonError::Malformed)?;
    if !path.is_absolute()
        || s.is_empty()
        || s.chars().any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err(AnonError::Malformed);
    }
    Ok(s)
}

/// Render the torrc. Pure; no I/O.
pub fn render_torrc(config: &TorConfig) -> Result<String> {
    if config.socks_port == 0 {
        return Err(AnonError::Malformed);
    }
    let dir = safe_path(&config.data_dir)?;
    let mut t = String::new();
    t.push_str(&format!("DataDirectory \"{dir}/data\"\n"));
    t.push_str("ClientOnly 1\n");
    t.push_str(&format!(
        "SocksPort 127.0.0.1:{} IsolateSOCKSAuth\n",
        config.socks_port
    ));
    t.push_str("SafeSocks 1\n");
    // Explicitly foreground and without a control listener, whatever an
    // ambient defaults file might say.
    t.push_str("RunAsDaemon 0\n");
    t.push_str("ControlPort 0\n");
    t.push_str(&format!("Log notice file \"{dir}/tor.log\"\n"));
    if let Some(hs) = config.hidden_service {
        if hs.virtual_port == 0 || hs.local_port == 0 {
            return Err(AnonError::Malformed);
        }
        t.push_str(&format!("HiddenServiceDir \"{dir}/hidden-service\"\n"));
        t.push_str("HiddenServiceVersion 3\n");
        t.push_str(&format!(
            "HiddenServicePort {} 127.0.0.1:{}\n",
            hs.virtual_port, hs.local_port
        ));
    }
    Ok(t)
}

/// The supervised child. Dropping it terminates the process.
#[derive(Debug)]
pub struct TorProcess {
    child: Child,
    socks: SocketAddr,
    /// Tor's own log (notice level), which is where it reports bootstrap.
    log_path: PathBuf,
}

#[cfg(unix)]
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(AnonError::Malformed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        }
        Err(e) => return Err(e.into()),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// No platform ACL is applied or verified on non-Unix targets, so a state
/// directory could be readable by other local users. Rather than promise a
/// private directory it cannot provide, supervision is refused there.
#[cfg(not(unix))]
fn private_dir(_path: &Path) -> Result<()> {
    Err(AnonError::CapabilityDenied)
}

impl TorProcess {
    /// Verify the pinned binary, write the torrc, and spawn Tor.
    pub fn spawn(config: &TorConfig) -> Result<Self> {
        let torrc = render_torrc(config)?;
        let binary = safe_path(&config.tor_binary)?;
        let bytes = fs::read(binary)?;
        if HashAlgorithm::Blake3.digest(&bytes) != config.tor_binary_blake3 {
            return Err(AnonError::CapabilityDenied);
        }
        private_dir(&config.data_dir)?;
        private_dir(&config.data_dir.join("data"))?;
        let torrc_path = config.data_dir.join("torrc");
        fs::write(&torrc_path, torrc)?;
        // An owned, empty defaults file: Tor otherwise also loads a
        // compiled-in torrc-defaults, whose options (a daemon mode, an extra
        // listener) would silently become part of the effective configuration.
        let defaults_path = config.data_dir.join("torrc-defaults");
        fs::write(&defaults_path, "")?;
        // No shell, no inherited environment, no stdio: fixed arguments only.
        let child = Command::new(binary)
            .arg("-f")
            .arg(&torrc_path)
            .arg("--defaults-torrc")
            .arg(&defaults_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            child,
            socks: SocketAddr::from((Ipv4Addr::LOCALHOST, config.socks_port)),
            log_path: config.data_dir.join("tor.log"),
        })
    }

    /// The loopback SOCKS address clients use.
    pub fn socks_addr(&self) -> SocketAddr {
        self.socks
    }

    /// Whether the process is still running.
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Wait until the process is running *and* its SOCKS port accepts
    /// connections, or fail. A process that exits early (port in use, rejected
    /// configuration) is an error, not a silent success. This is a liveness
    /// check on the SOCKS listener, not proof that circuits can be built.
    pub fn wait_ready(&mut self, timeout: Duration) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if !self.is_running() {
                return Err(AnonError::Io("tor exited during startup".into()));
            }
            if crate::socks5::probe_loopback(self.socks, Duration::from_millis(200)) {
                // Something accepted the connection. If that something is not
                // our Tor (the port was already taken, so Tor is about to
                // exit), the process will be gone a moment later: require it
                // to still be alive after a short settle.
                std::thread::sleep(Duration::from_millis(250));
                if self.is_running() {
                    return Ok(());
                }
                return Err(AnonError::Io("tor exited during startup".into()));
            }
            if std::time::Instant::now() >= deadline {
                return Err(AnonError::Io(
                    "tor did not open its SOCKS port in time".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait until Tor itself reports that it has **bootstrapped** (a consensus
    /// and enough circuits to use the network). [`Self::wait_ready`] only shows
    /// that something answers on the SOCKS port; this reads Tor's own log for
    /// its `Bootstrapped 100%` line, so "ready" can mean the network is usable.
    ///
    /// A process that exits, or never reaches 100% in time, is an error that
    /// names the last progress Tor reported. This is still not proof that a
    /// *hosted onion service* is reachable: only a remote read over the real
    /// network shows that (see the real-Tor rehearsal test).
    pub fn wait_bootstrapped(&mut self, timeout: Duration) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        let mut last = None;
        loop {
            if !self.is_running() {
                return Err(AnonError::Io("tor exited before it bootstrapped".into()));
            }
            if let Some(text) = read_log_tail(&self.log_path) {
                last = bootstrap_progress(&text).or(last);
                if last == Some(100) {
                    return Ok(());
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(AnonError::Io(match last {
                    Some(p) => format!("tor bootstrap stalled at {p}%"),
                    None => "tor reported no bootstrap progress in time".into(),
                }));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Terminate the process.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// A connector for this process's SOCKS port.
    pub fn provider(&self) -> Result<TorProvider> {
        TorProvider::new(self.socks)
    }
}

/// The last part of Tor's log, never more than 256 KiB (a hostile or runaway
/// log cannot make a status check allocate without bound).
fn read_log_tail(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL: u64 = 256 * 1024;
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(TAIL))).ok()?;
    let mut bytes = Vec::new();
    f.take(TAIL).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The highest `Bootstrapped N%` Tor has reported in `log`, if any. Tor logs
/// `Bootstrapped 100% (done): Done` when it is ready. Only whole-line matches
/// of that shape count, so unrelated text that merely mentions the phrase does
/// not.
pub fn bootstrap_progress(log: &str) -> Option<u8> {
    log.lines()
        .filter_map(|line| {
            let rest = line.split("Bootstrapped ").nth(1)?;
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            let after = &rest[digits.len()..];
            if digits.is_empty() || digits.len() > 3 || !after.starts_with('%') {
                return None;
            }
            // The notice-level line is `<time> [notice] Bootstrapped N% ...`.
            if !line.contains("[notice]") && !line.trim_start().starts_with("Bootstrapped") {
                return None;
            }
            digits.parse::<u8>().ok().filter(|p| *p <= 100)
        })
        .max()
}

impl Drop for TorProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The only [`AnonymousConnector`]. Dials a loopback SOCKS proxy; nothing else.
#[derive(Debug, Clone, Copy)]
pub struct TorProvider {
    socks: SocketAddr,
}

impl TorProvider {
    /// A provider for a loopback SOCKS proxy.
    pub fn new(socks: SocketAddr) -> Result<Self> {
        if !socks.ip().is_loopback() || socks.port() == 0 {
            return Err(AnonError::ProfileDenied);
        }
        Ok(Self { socks })
    }
}

impl AnonymousConnector for TorProvider {
    fn connect_public(
        &self,
        broker: &NetworkBroker,
        grant: &RouteGrant,
        locator: &VerifiedServiceLocator,
        now_ms: u64,
    ) -> Result<AnonymousReadSession> {
        broker.revalidate(grant, now_ms)?;
        if !grant.matches(locator) {
            return Err(AnonError::IdentityMismatch);
        }
        // The signed authorization must still be in force *now*, whatever the
        // grant's own deadline says, and must be for a protocol we speak.
        if now_ms > locator.expires_at_ms() {
            return Err(AnonError::Expired);
        }
        if locator.locator().protocol_version != u16::from(crate::proto::PUBLIC_READ_VERSION) {
            return Err(AnonError::UnsupportedVersion);
        }
        // One deadline for the whole operation, fixed *before* dialing: the
        // time spent negotiating with the proxy counts against it, and the
        // session inherits what is left rather than a fresh window.
        let live = grant.live(now_ms);
        let timeout = live.remaining()?.min(MAX_CONNECT_TIMEOUT);
        let watched = live.clone();
        let stream = connect_via_socks(
            self.socks,
            grant.endpoint(),
            grant.isolation(),
            timeout,
            move || watched.withdrawn(),
        )?;
        AnonymousReadSession::mint(
            stream,
            grant.endpoint().clone(),
            grant.isolation().clone(),
            live,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use did_mini::{Capabilities, Controller, FreshnessPins};
    use mini_bearer::TcpBearer;
    use mini_objects::{Object, ObjectBuilder, ObjectId, ObjectType, Payload};

    use super::*;
    use crate::export::{ExportPolicyHandle, ObjectRead, PublicExportBuilder, ReadBudget};
    use crate::locator::{LocatorPins, ServiceLocatorV1, ServiceRole};
    use crate::onion::OnionV3Endpoint;
    use crate::profile::{IsolationContext, NetworkProfile, OperationBudget, Purpose};
    use crate::service::{fetch_verified, list_approved, serve_one};
    use crate::socks5::tests::serve_handshake;

    const NET: [u8; 32] = [7; 32];
    const NOW: u64 = 10_000;

    struct One(Object);
    impl ObjectRead for One {
        fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
            Ok((self.0.id() == id).then(|| self.0.clone()))
        }
    }

    struct Fixture {
        persona: Controller,
        locator: VerifiedServiceLocator,
        object: Object,
        view: crate::export::PublicExportView,
        policy: ExportPolicyHandle,
    }

    fn fixture() -> Fixture {
        let mut persona = Controller::incept_single_from_seeds(&[1; 32], &[2; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[3; 32], &[4; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let object = ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(b"hello onion".to_vec()))
            .sign(&persona.did(), &delegate)
            .unwrap();
        let endpoint = OnionV3Endpoint::from_public_key([9; 32], 80).unwrap();
        let signed = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            &delegate,
            ServiceRole::PublicRead,
            1,
            endpoint,
            1,
            NOW - 1,
            NOW + 600_000,
        )
        .unwrap();
        let locator = signed
            .verify(
                NET,
                NOW,
                &persona.kel(),
                &delegate.kel(),
                &mut FreshnessPins::new(),
                &mut LocatorPins::new(),
            )
            .unwrap();
        let policy = ExportPolicyHandle::new();
        let view = PublicExportBuilder::build(
            &persona.did(),
            &[object.id().clone()],
            &One(object.clone()),
            &policy,
            NOW,
            NOW + 600_000,
        )
        .unwrap();
        Fixture {
            persona,
            locator,
            object,
            view,
            policy,
        }
    }

    fn budget() -> OperationBudget {
        OperationBudget {
            deadline_ms: NOW + 30_000,
            max_bytes: 1 << 20,
            max_objects: 16,
        }
    }

    /// A stand-in for Tor: accepts one SOCKS connection, asserts the request
    /// is a domain CONNECT for the expected onion name, then *is* the service.
    fn fake_tor(
        f: &Fixture,
        requests: usize,
    ) -> (SocketAddr, thread::JoinHandle<(String, u16, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let view = f.view.clone();
        let h = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let seen = serve_handshake(&mut stream);
            let mut bearer = TcpBearer::from_stream(stream).unwrap();
            for _ in 0..requests {
                serve_one(&mut bearer, &view, ReadBudget::default(), NOW).unwrap();
            }
            seen
        });
        (addr, h)
    }

    #[test]
    fn a_public_read_round_trips_through_a_socks_proxy_and_is_verified() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let iso = IsolationContext::fresh().unwrap();
        let grant = broker
            .authorize_anonymous(&f.locator, Purpose::PublicRead, iso, budget(), NOW)
            .unwrap();
        let (addr, server) = fake_tor(&f, 1);
        let provider = TorProvider::new(addr).unwrap();
        let session = provider
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        let batch = fetch_verified(session, &f.locator, &[f.object.id().clone()]).unwrap();
        assert_eq!(batch.objects.len(), 1);
        assert_eq!(batch.objects[0].id(), f.object.id());

        let (host, port, password) = server.join().unwrap();
        assert_eq!(host, f.locator.endpoint().hostname());
        assert_eq!(port, 80);
        assert_eq!(
            password.len(),
            32,
            "isolation token only; no persona or reader id"
        );
        assert!(password.iter().all(u8::is_ascii_hexdigit));
        assert!(!String::from_utf8_lossy(&password).contains(f.persona.did().as_str()));
    }

    #[test]
    fn listing_works_and_each_isolation_context_sends_a_different_credential() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let mut creds = Vec::new();
        for _ in 0..2 {
            let grant = broker
                .authorize_anonymous(
                    &f.locator,
                    Purpose::PublicRead,
                    IsolationContext::fresh().unwrap(),
                    budget(),
                    NOW,
                )
                .unwrap();
            let (addr, server) = fake_tor(&f, 1);
            let session = TorProvider::new(addr)
                .unwrap()
                .connect_public(&broker, &grant, &f.locator, NOW)
                .unwrap();
            let ids = list_approved(session, &f.locator).unwrap();
            assert_eq!(ids, vec![f.object.id().clone()]);
            creds.push(server.join().unwrap().2);
        }
        assert_ne!(creds[0], creds[1]);
    }

    #[test]
    fn stop_profile_change_or_a_foreign_grant_prevents_any_connection() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                budget(),
                NOW,
            )
            .unwrap();
        // Nothing listens here: if the provider tried to connect, it would
        // fail with an I/O error rather than the policy error we assert.
        let provider = TorProvider::new("127.0.0.1:9".parse().unwrap()).unwrap();
        broker.stop();
        assert_eq!(
            provider
                .connect_public(&broker, &grant, &f.locator, NOW)
                .unwrap_err(),
            AnonError::Stopped
        );
        broker.resume();
        assert_eq!(
            provider
                .connect_public(&broker, &grant, &f.locator, NOW)
                .unwrap_err(),
            AnonError::GrantInvalid
        );
        broker.set_profile(NetworkProfile::Offline);
        assert_eq!(
            provider
                .connect_public(&broker, &grant, &f.locator, NOW)
                .unwrap_err(),
            AnonError::ProfileDenied
        );
    }

    #[test]
    fn a_reply_with_extra_or_foreign_objects_is_rejected_by_the_reader() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                budget(),
                NOW,
            )
            .unwrap();
        // A malicious "service" that returns something we did not ask for.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let other = f.object.to_bytes();
        let server = thread::spawn(move || {
            use mini_bearer::Bearer;
            let (mut s, _) = listener.accept().unwrap();
            serve_handshake(&mut s);
            let mut b = TcpBearer::from_stream(s).unwrap();
            let _ = b.recv().unwrap();
            let resp = crate::proto::PublicReadResponse::Objects(vec![other.clone(), other])
                .to_bytes()
                .unwrap();
            b.send(&resp).unwrap();
        });
        let session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        // Duplicate object in the reply: refused.
        assert!(fetch_verified(session, &f.locator, &[f.object.id().clone()]).is_err());
        server.join().unwrap();
        let _ = &f.policy;
    }

    #[test]
    fn the_provider_only_accepts_loopback_proxies() {
        for a in ["8.8.8.8:9050", "10.0.0.1:9050", "[::2]:9050"] {
            assert!(TorProvider::new(a.parse().unwrap()).is_err());
        }
        assert!(TorProvider::new("127.0.0.1:0".parse().unwrap()).is_err());
        assert!(TorProvider::new("127.0.0.1:9050".parse().unwrap()).is_ok());
        assert!(TorProvider::new("[::1]:9050".parse().unwrap()).is_ok());
    }

    fn cfg(dir: &Path) -> TorConfig {
        TorConfig {
            tor_binary: PathBuf::from("/usr/bin/tor"),
            tor_binary_blake3: [0; 32],
            data_dir: dir.to_path_buf(),
            socks_port: 9150,
            hidden_service: None,
        }
    }

    #[test]
    fn the_torrc_is_fixed_shape_loopback_only_and_isolated() {
        let t = render_torrc(&cfg(Path::new("/var/lib/mininet/tor"))).unwrap();
        assert!(t.contains("SocksPort 127.0.0.1:9150 IsolateSOCKSAuth"));
        assert!(t.contains("ClientOnly 1") && t.contains("SafeSocks 1"));
        assert!(!t.contains("HiddenService"));
        // The only control line is the one that disables the listener.
        assert!(t
            .lines()
            .filter(|l| l.starts_with("ControlPort"))
            .all(|l| l == "ControlPort 0"));
        assert!(t.contains("RunAsDaemon 0"));
        for banned in ["Exec", "ClientTransportPlugin", "0.0.0.0", "SocksPort 9150"] {
            assert!(!t.contains(banned), "{banned}");
        }
        let mut c = cfg(Path::new("/var/lib/mininet/tor"));
        c.hidden_service = Some(HiddenServicePorts {
            virtual_port: 80,
            local_port: 7777,
        });
        let t = render_torrc(&c).unwrap();
        assert!(t.contains("HiddenServiceVersion 3"));
        assert!(t.contains("HiddenServicePort 80 127.0.0.1:7777"));
    }

    #[test]
    fn config_injection_and_bad_values_are_refused() {
        for bad in [
            "relative/path",
            "/tmp/a\nControlPort 9051",
            "/tmp/a\"b",
            "/tmp/a\\b",
            "",
        ] {
            assert!(render_torrc(&cfg(Path::new(bad))).is_err(), "{bad:?}");
        }
        let mut c = cfg(Path::new("/tmp/x"));
        c.socks_port = 0;
        assert!(render_torrc(&c).is_err());
        let mut c = cfg(Path::new("/tmp/x"));
        c.hidden_service = Some(HiddenServicePorts {
            virtual_port: 0,
            local_port: 1,
        });
        assert!(render_torrc(&c).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn spawn_checks_the_pinned_digest_runs_without_a_shell_and_kills_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mini-anon-tor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("fake-tor");
        let record = dir.join("args.txt");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nenv > '{}.env'\nexec sleep 30\n",
            record.display(),
            record.display()
        );
        fs::write(&bin, &script).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut c = cfg(&dir.join("state"));
        c.tor_binary = bin.clone();
        c.tor_binary_blake3 = HashAlgorithm::Blake3.digest(script.as_bytes());
        let mut p = TorProcess::spawn(&c).unwrap();
        assert_eq!(p.socks_addr(), "127.0.0.1:9150".parse().unwrap());
        for _ in 0..100 {
            if record.exists() && fs::read_to_string(record.with_extension("txt.env")).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let args = fs::read_to_string(&record).unwrap();
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            vec![
                "-f",
                dir.join("state/torrc").to_str().unwrap(),
                "--defaults-torrc",
                dir.join("state/torrc-defaults").to_str().unwrap(),
            ]
        );
        let env = fs::read_to_string(dir.join("args.txt.env")).unwrap();
        assert!(
            !env.contains("HOME=") && !env.contains("PATH=/usr"),
            "{env}"
        );
        let mode = fs::metadata(dir.join("state"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        assert!(p.is_running());
        p.stop();
        assert!(!p.is_running());

        // A swapped binary is refused before it runs.
        let mut tampered = c.clone();
        tampered.tor_binary_blake3[0] ^= 1;
        assert_eq!(
            TorProcess::spawn(&tampered).unwrap_err(),
            AnonError::CapabilityDenied
        );
        // A symlinked data directory is refused.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let mut linked = c.clone();
        linked.data_dir = link;
        assert!(TorProcess::spawn(&linked).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_open_session_stops_when_the_node_stops_or_the_profile_changes() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                budget(),
                NOW,
            )
            .unwrap();
        let (addr, server) = fake_tor(&f, 1);
        let session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        // The owner stops the node after the circuit is up: the next use is
        // refused before anything is sent.
        broker.stop();
        assert_eq!(
            list_approved(session, &f.locator).unwrap_err(),
            AnonError::Stopped
        );
        drop(server); // the fake proxy never saw a request; let it go
    }

    #[test]
    fn a_declared_oversize_frame_is_refused_from_its_header_and_poisons_the_session() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    max_bytes: 1024,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            use std::io::Write;
            let (mut s, _) = listener.accept().unwrap();
            serve_handshake(&mut s);
            let mut b = TcpBearer::from_stream(s.try_clone().unwrap()).unwrap();
            let _ = mini_bearer::Bearer::recv(&mut b).unwrap();
            // Declare 8 MiB, send nothing more, and hold the connection open:
            // a reader that waited for the body would block here.
            s.write_all(&(8u32 << 20).to_be_bytes()).unwrap();
            thread::sleep(Duration::from_secs(4));
        });
        let mut session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        let started = std::time::Instant::now();
        let err = session.request(b"x").unwrap_err();
        assert!(
            matches!(err, AnonError::Budget | AnonError::LimitExceeded),
            "{err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "refused from the header, without waiting for the body"
        );
        // The stream is in an unknown position: the session refuses any more
        // use rather than reading a desynchronised frame.
        let again = std::time::Instant::now();
        assert!(session.request(b"y").is_err());
        assert!(again.elapsed() < Duration::from_millis(500));
        drop(session);
        server.join().unwrap();
    }

    #[test]
    fn a_stalled_service_cannot_hold_the_session_past_the_operation_deadline() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    deadline_ms: NOW + 400,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        // A proxy that completes the handshake and then never answers.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            serve_handshake(&mut s);
            thread::sleep(Duration::from_millis(1500));
        });
        let session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            list_approved(session, &f.locator).unwrap_err(),
            AnonError::Expired
        );
        assert!(
            started.elapsed() < Duration::from_millis(1400),
            "bounded wait"
        );
        hold.join().unwrap();
    }

    #[test]
    fn the_grants_byte_limit_binds_the_session_not_a_caller_supplied_budget() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    max_bytes: 1,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        let (addr, server) = fake_tor(&f, 1);
        let session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        // The service answers with a real object; the grant allowed 1 byte.
        assert!(fetch_verified(session, &f.locator, &[f.object.id().clone()]).is_err());
        server.join().unwrap();
    }

    #[test]
    fn a_locator_that_expired_after_the_grant_was_minted_is_not_dialed() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    deadline_ms: NOW + 10_000_000,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        // Nothing listens on this port; an attempt to dial would be an I/O
        // error, not the expiry we assert.
        let provider = TorProvider::new("127.0.0.1:9".parse().unwrap()).unwrap();
        assert_eq!(
            provider
                .connect_public(&broker, &grant, &f.locator, f.locator.expires_at_ms() + 1)
                .unwrap_err(),
            AnonError::Expired
        );
    }

    #[test]
    fn a_service_that_trickles_its_reply_cannot_outlast_the_operation_deadline() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    deadline_ms: NOW + 500,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        // Completes the handshake, announces a 100-byte frame, then sends one
        // byte every 100 ms: every individual read is well inside any
        // per-read timeout, so only an absolute deadline can end the call.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let slow = thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut s, _) = listener.accept().unwrap();
            serve_handshake(&mut s);
            let mut request = [0u8; 4096];
            let _ = s.read(&mut request);
            let _ = s.write_all(&[0, 0, 0, 100]);
            for _ in 0..40 {
                thread::sleep(Duration::from_millis(100));
                if s.write_all(&[1]).is_err() {
                    break;
                }
            }
        });
        let session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            list_approved(session, &f.locator).unwrap_err(),
            AnonError::Expired
        );
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the whole exchange is bounded, not each read"
        );
        slow.join().unwrap();
    }

    #[test]
    fn a_listing_larger_than_the_grants_object_limit_is_refused() {
        let f = fixture();
        let broker = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let grant = broker
            .authorize_anonymous(
                &f.locator,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    max_objects: 2,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        // A service that answers a listing request with far more entries than
        // the operation allowed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let id = f.object.id().clone();
        let server = thread::spawn(move || {
            use mini_bearer::Bearer;
            let (mut s, _) = listener.accept().unwrap();
            serve_handshake(&mut s);
            let mut b = TcpBearer::from_stream(s).unwrap();
            let _ = b.recv().unwrap();
            let reply = crate::proto::PublicReadResponse::Approved {
                ids: vec![id; 5],
                more: false,
            }
            .to_bytes()
            .unwrap();
            b.send(&reply).unwrap();
        });
        let session = TorProvider::new(addr)
            .unwrap()
            .connect_public(&broker, &grant, &f.locator, NOW)
            .unwrap();
        assert_eq!(
            list_approved(session, &f.locator).unwrap_err(),
            AnonError::LimitExceeded
        );
        server.join().unwrap();
    }

    #[test]
    fn bootstrap_progress_reads_only_genuine_tor_lines() {
        let real = "Dec 03 10:00:01.000 [notice] Bootstrapped 5% (conn): Connecting to a relay\n\
                    Dec 03 10:00:09.000 [notice] Bootstrapped 80% (ap_conn): Connecting to a relay to build circuits\n";
        assert_eq!(bootstrap_progress(real), Some(80));
        let done = format!("{real}Dec 03 10:00:12.000 [notice] Bootstrapped 100% (done): Done\n");
        assert_eq!(bootstrap_progress(&done), Some(100));
        assert_eq!(bootstrap_progress(""), None);
        assert_eq!(
            bootstrap_progress("Bootstrapped 100% (done): Done"),
            Some(100)
        );
        // Text that only mentions the phrase, or is out of range or malformed.
        for noise in [
            "[warn] the word Bootstrapped 100 without a percent sign",
            "[warn] Bootstrapped 1000% (nonsense)",
            "[warn] Bootstrapped 200% (nonsense)",
            "[warn] Bootstrapped abc%",
            "random line: Bootstrapped 100% (not from tor)",
            "[notice] Bootstrapped -5%",
        ] {
            assert_eq!(bootstrap_progress(noise), None, "{noise}");
        }
        // A run of lines far past the cap is still cheap to scan.
        let big = "[notice] Bootstrapped 10% x\n".repeat(20_000);
        assert_eq!(bootstrap_progress(&big), Some(10));
    }
}
