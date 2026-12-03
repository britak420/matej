//! Runs the real `mini-anon-node` binary against stand-in `tor` scripts, then
//! drives the loopback page like a browser would. This proves the wiring, the
//! offline-means-nothing-starts rule, readiness/failure handling and shutdown.
//! It proves nothing about real Tor.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
    ui: u16,
    svc: u16,
    socks: u16,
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
        ui: free_port(),
        svc: free_port(),
        socks: free_port(),
    }
}

fn spawn(s: &Setup, extra: &[&str]) -> Child {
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
            &s.socks.to_string(),
            "--service-port",
            &s.svc.to_string(),
            "--ui-port",
            &s.ui.to_string(),
        ])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Read the launch URL from stdout, bootstrap, and return a command helper.
fn login(child: &mut Child, ui: u16) -> impl Fn(&str) -> String {
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    lines.read_line(&mut first).unwrap();
    let url = first
        .trim()
        .strip_prefix("launch: ")
        .expect(&first)
        .to_string();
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
    let session = http(
        ui,
        &format!("GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nCookie: {cookie}\r\n\r\n"),
    );
    let csrf = session
        .split("\"csrf\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    move |body: &str| {
        http(
            ui,
            &format!(
                "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nOrigin: http://127.0.0.1:{ui}\r\n\
                 Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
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
    panic!("node did not exit");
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

fn alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

#[test]
fn offline_by_default_starts_nothing_serves_the_page_and_stops_on_request() {
    // The stand-in leaves a marker if it is ever run.
    let marker_dir = std::env::temp_dir();
    let marker = marker_dir.join(format!("mini-anon-tor-ran-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let script = format!("#!/bin/sh\ntouch '{}'\nexec sleep 60\n", marker.display());
    let s = setup("offline", &script);
    let mut child = spawn(&s, &[]);
    let command = login(&mut child, s.ui);

    let status = command("op=status");
    assert!(
        status.contains("profile=offline stopped=false contacts=0 published=0"),
        "{status}"
    );
    // Offline means no Tor and no public listener.
    assert!(!marker.exists(), "tor must not be started while offline");
    assert!(
        TcpStream::connect(("127.0.0.1", s.svc)).is_err(),
        "the public service must not listen while offline"
    );
    // A forged-origin command is refused even with a valid session.
    let forged = http(
        s.ui,
        &format!(
            "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\nOrigin: http://evil.example\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nop=stop",
            s.ui
        ),
    );
    assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");

    assert!(command("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn enabling_anonymous_starts_tor_waits_for_it_and_stop_kills_it() {
    let pid_file = std::env::temp_dir().join(format!("mini-anon-tor-pid-{}", std::process::id()));
    let script = format!(
        "#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n",
        pid_file.display()
    );
    let s = setup("enabled", &script);
    // The stand-in never opens a SOCKS port, so the test plays that part.
    let socks = TcpListener::bind(("127.0.0.1", s.socks)).unwrap();
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let command = login(&mut child, s.ui);

    assert!(command("op=status").contains("profile=anonymous-only"));
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(alive(pid));
    assert!(
        TcpStream::connect(("127.0.0.1", s.svc)).is_ok(),
        "the public service listens once enabled"
    );

    assert!(command("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    for _ in 0..50 {
        if !alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!alive(pid), "the supervised tor must be killed on stop");
    drop(socks);
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_tor_that_exits_at_startup_or_never_opens_its_port_stops_the_node_with_an_error() {
    // Exits at once.
    let s = setup("dies", "#!/bin/sh\nexit 1\n");
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("tor is not usable"));
    let _ = std::fs::remove_dir_all(&s.dir);

    // Runs but never opens the SOCKS port: bounded wait, then an error.
    let s = setup("silent", "#!/bin/sh\nexec sleep 60\n");
    let mut child = spawn(&s, &["--enable-anonymous", "--tor-ready-timeout-ms", "400"]);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("tor is not usable"));
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_tor_that_dies_while_running_stops_the_node_instead_of_reporting_a_dead_profile() {
    let s = setup("late-death", "#!/bin/sh\nexec sleep 2\n");
    let socks = TcpListener::bind(("127.0.0.1", s.socks)).unwrap();
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let _command = login(&mut child, s.ui);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("tor exited"));
    drop(socks);
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_swapped_tor_binary_or_missing_options_are_refused() {
    let s = setup("swapped", "#!/bin/sh\nexec sleep 60\n");
    let mut wrong = Setup {
        digest: [0u8; 32],
        ..s
    };
    wrong.socks = free_port();
    let mut child = spawn(&wrong, &["--enable-anonymous"]);
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(2));
    assert!(stderr_of(&mut child).contains("could not start tor"));

    let missing = Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .arg("--state-dir")
        .arg(wrong.dir.join("s"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing required option"));
    let _ = std::fs::remove_dir_all(&wrong.dir);
}
