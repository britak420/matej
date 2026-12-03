//! Runs the real `mini-anon-node` binary against stand-in `tor` scripts, then
//! drives the loopback page like a browser would. This proves the wiring, the
//! offline-means-nothing-starts rule, readiness/failure handling and shutdown.
//! It proves nothing about real Tor.
//!
//! Ports: the node is started with port 0 and reports the ports it bound, and
//! the stand-in SOCKS listener is held by the test for its whole life, so
//! parallel tests cannot collide on a port.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// These tests bind real loopback ports, and one of them needs a port that is
/// known to be closed, so they run one at a time rather than racing each other
/// for ephemeral ports.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn http(port: u16, raw: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Setup {
    dir: PathBuf,
    tor: PathBuf,
    digest: [u8; 32],
    /// Stand-in for Tor's SOCKS listener, held so its port stays reserved.
    socks: TcpListener,
}

fn setup(name: &str, script: &str) -> Setup {
    let dir = std::env::temp_dir().join(format!("mini-anon-bin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let tor = dir.join("fake-tor");
    std::fs::write(&tor, script).unwrap();
    std::fs::set_permissions(&tor, std::fs::Permissions::from_mode(0o755)).unwrap();
    Setup {
        digest: mini_crypto::HashAlgorithm::Blake3.digest(script.as_bytes()),
        tor,
        dir,
        socks: TcpListener::bind("127.0.0.1:0").unwrap(),
    }
}

fn spawn(s: &Setup, extra: &[&str]) -> Child {
    spawn_with_socks(s, s.socks.local_addr().unwrap().port(), extra)
}

fn spawn_with_socks(s: &Setup, socks: u16, extra: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .args([
            "--state-dir",
            s.dir.join("state").to_str().unwrap(),
            "--tor-bin",
            s.tor.to_str().unwrap(),
            "--tor-blake3",
            &hex(&s.digest),
            "--network-id",
            &hex(&[7u8; 32]),
            "--socks-port",
            &socks.to_string(),
            "--service-port",
            "0",
            "--ui-port",
            "0",
        ])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

struct Session {
    ui: u16,
    service: Option<u16>,
    command: Box<dyn Fn(&str) -> String>,
}

/// Read the `service:`/`launch:` lines from stdout, bootstrap, and return a
/// command helper plus the ports the node chose.
fn login(child: &mut Child) -> Session {
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    let mut service = None;
    let url = loop {
        let mut line = String::new();
        lines.read_line(&mut line).unwrap();
        if let Some(p) = line.trim().strip_prefix("service: ") {
            service = Some(p.parse::<u16>().unwrap());
        } else if let Some(u) = line.trim().strip_prefix("launch: ") {
            break u.to_string();
        } else {
            panic!("unexpected startup output: {line:?}");
        }
    };
    let ui: u16 = url
        .strip_prefix("http://127.0.0.1:")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let token = url.split("t=").nth(1).unwrap().to_string();
    let boot = http(
        ui,
        &format!("GET /bootstrap?t={token} HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\n\r\n"),
    );
    assert!(boot.starts_with("HTTP/1.1 303"), "{boot}");
    let cookie = boot
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let reuse = http(
        ui,
        &format!("GET /bootstrap?t={token} HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\n\r\n"),
    );
    assert!(
        reuse.starts_with("HTTP/1.1 403"),
        "token must be single use"
    );
    // The capability travels in the redirect's fragment, never in a cookie.
    let capability = boot
        .lines()
        .find_map(|l| l.strip_prefix("Location: /#"))
        .unwrap()
        .trim()
        .to_string();
    assert!(!boot.contains(&format!("{capability};")), "{boot}");
    // A cookie alone is not enough.
    let cookie_only = http(
        ui,
        &format!("GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nCookie: {cookie}\r\n\r\n"),
    );
    assert!(cookie_only.starts_with("HTTP/1.1 403"), "{cookie_only}");
    let session = http(
        ui,
        &format!(
            "GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nCookie: {cookie}\r\nX-Capability: {capability}\r\n\r\n"
        ),
    );
    let csrf = session
        .split("\"csrf\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    Session {
        ui,
        service,
        command: Box::new(move |body: &str| {
            http(
                ui,
                &format!(
                    "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nOrigin: http://127.0.0.1:{ui}\r\n\
                     Cookie: {cookie}\r\nX-Capability: {capability}\r\nX-CSRF-Token: {csrf}\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
        }),
    }
}

fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    for _ in 0..150 {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    panic!("node did not exit; stderr: {err}");
}

fn stderr_of(child: &mut Child) -> String {
    let mut text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

/// Portable liveness check (no procfs): signal 0 only tests existence.
fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn offline_by_default_starts_nothing_serves_the_page_and_stops_on_request() {
    let _serial = serial();
    // The stand-in leaves a marker if it is ever run.
    let marker = std::env::temp_dir().join(format!("mini-anon-tor-ran-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let script = format!("#!/bin/sh\ntouch '{}'\nexec sleep 60\n", marker.display());
    let s = setup("offline", &script);
    let mut child = spawn(&s, &[]);
    let session = login(&mut child);

    let status = (session.command)("op=status");
    assert!(
        status.contains("profile=offline stopped=false contacts=0 published=0"),
        "{status}"
    );
    // Offline means no Tor and no public listener at all.
    assert!(!marker.exists(), "tor must not be started while offline");
    assert!(
        session.service.is_none(),
        "no public service is announced while offline"
    );
    // A forged-origin command is refused even with a valid session.
    let forged = http(
        session.ui,
        &format!(
            "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\nOrigin: http://evil.example\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nop=stop",
            session.ui
        ),
    );
    assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");

    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn enabling_anonymous_starts_tor_waits_for_it_and_stop_kills_it() {
    let _serial = serial();
    let pid_file = std::env::temp_dir().join(format!("mini-anon-tor-pid-{}", std::process::id()));
    let script = format!(
        "#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n",
        pid_file.display()
    );
    let s = setup("enabled", &script);
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let session = login(&mut child);

    assert!((session.command)("op=status").contains("profile=anonymous-only"));
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(alive(pid));
    assert!(
        TcpStream::connect(("127.0.0.1", session.service.expect("service announced"))).is_ok(),
        "the public service listens once enabled"
    );

    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    for _ in 0..50 {
        if !alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!alive(pid), "the supervised tor must be killed on stop");
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_tor_that_exits_at_startup_stops_the_node_with_an_error() {
    let _serial = serial();
    // The test's own listener accepts the readiness probe, so only noticing
    // that the process is gone can fail the start (the case of a SOCKS port
    // already taken by someone else).
    let s = setup("dies", "#!/bin/sh\nexit 1\n");
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    let err = stderr_of(&mut child);
    assert!(err.contains("tor is not usable"), "{err}");
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_tor_that_runs_but_never_opens_its_port_is_a_bounded_error() {
    let _serial = serial();
    let s = setup("silent", "#!/bin/sh\nexec sleep 60\n");
    // A port that was just released and is used immediately (the node probes it
    // within milliseconds), so nothing listens on it.
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut child = spawn_with_socks(
        &s,
        closed,
        &["--enable-anonymous", "--tor-ready-timeout-ms", "400"],
    );
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    let err = stderr_of(&mut child);
    assert!(err.contains("tor is not usable"), "{err}");
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_tor_that_dies_while_running_stops_the_node_instead_of_reporting_a_dead_profile() {
    let _serial = serial();
    let s = setup("late-death", "#!/bin/sh\nexec sleep 2\n");
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let _session = login(&mut child);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("tor exited"));
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_swapped_tor_binary_or_missing_options_are_refused() {
    let _serial = serial();
    let mut s = setup("swapped", "#!/bin/sh\nexec sleep 60\n");
    s.digest = [0u8; 32];
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("could not start tor"));

    let missing = Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .arg("--state-dir")
        .arg(s.dir.join("s"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing required option"));
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_relative_state_dir_works_and_an_oversized_contact_file_is_refused() {
    let _serial = serial();
    // Relative state and tor paths are resolved to absolute ones.
    let s = setup("relative", "#!/bin/sh\nexec sleep 60\n");
    let mut child = Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .current_dir(&s.dir)
        .args([
            "--state-dir",
            "./rel-state",
            "--tor-bin",
            "./fake-tor",
            "--tor-blake3",
            &hex(&s.digest),
            "--network-id",
            &hex(&[7u8; 32]),
            "--socks-port",
            &s.socks.local_addr().unwrap().port().to_string(),
            "--service-port",
            "0",
            "--ui-port",
            "0",
            "--enable-anonymous",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let session = login(&mut child);
    assert!((session.command)("op=status").contains("profile=anonymous-only"));
    (session.command)("op=stop");
    assert!(wait_exit(&mut child).success());

    // A contact file far over the decoder limit is refused without being read
    // whole (sparse file: the bound, not the size, is what matters).
    let big = s.dir.join("big.bundle");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let mut child = spawn(&s, &["--contact", big.to_str().unwrap()]);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("too large"));
    let _ = std::fs::remove_dir_all(&s.dir);
}
