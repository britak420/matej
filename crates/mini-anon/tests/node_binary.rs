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
    /// `persona:`, `post:` and `locator:` lines printed at startup.
    info: Vec<(String, String)>,
    command: Box<dyn Fn(&str) -> String>,
}

/// Read the `service:`/`launch:` lines from stdout, bootstrap, and return a
/// command helper plus the ports the node chose.
fn login(child: &mut Child) -> Session {
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    let mut service = None;
    let mut info = Vec::new();
    let url = loop {
        let mut line = String::new();
        lines.read_line(&mut line).unwrap();
        if let Some(p) = line.trim().strip_prefix("service: ") {
            service = Some(p.parse::<u16>().unwrap());
        } else if let Some(u) = line.trim().strip_prefix("launch: ") {
            break u.to_string();
        } else if let Some((k, v)) = line
            .trim()
            .split_once(": ")
            .filter(|(k, _)| ["persona", "post", "locator", "tor"].contains(k))
        {
            info.push((k.to_string(), v.to_string()));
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
        info,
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

/// Run the offline owner tool; returns its stdout.
fn owner_tool(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_mini-anon-owner"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "owner tool failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// What a browser's `encodeURIComponent` produces.
fn encode_component(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A stand-in for Tor's SOCKS listener: speaks just enough SOCKS5 (user/pass
/// auth, domain CONNECT) and relays every connection to `target`, whatever
/// onion name was asked for. It models the *path*, not Tor.
fn relay(client: &mut TcpStream, target: u16) -> std::io::Result<()> {
    client.set_nonblocking(false)?;
    let mut b = [0u8; 2];
    client.read_exact(&mut b)?;
    let mut methods = vec![0u8; b[1] as usize];
    client.read_exact(&mut methods)?;
    client.write_all(&[5, 2])?;
    client.read_exact(&mut b)?; // ver, ulen
    let mut user_and_plen = vec![0u8; b[1] as usize + 1];
    client.read_exact(&mut user_and_plen)?;
    let mut pass = vec![0u8; *user_and_plen.last().unwrap() as usize];
    client.read_exact(&mut pass)?;
    client.write_all(&[1, 0])?;
    let mut head = [0u8; 5];
    client.read_exact(&mut head)?; // ver cmd rsv atyp len
    let mut rest = vec![0u8; head[4] as usize + 2];
    client.read_exact(&mut rest)?;
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let up = TcpStream::connect(("127.0.0.1", target))?;
    let (mut c2, mut u2) = (client.try_clone()?, up.try_clone()?);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut c2, &mut &up);
        // Like a closed circuit: the far end sees EOF when the client leaves.
        let _ = up.shutdown(std::net::Shutdown::Both);
    });
    let _ = std::io::copy(&mut u2, client);
    let _ = t.join();
    Ok(())
}

fn forward_socks(
    listener: TcpListener,
    target: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::Ordering;
    listener.set_nonblocking(true).unwrap();
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut client, _)) => {
                std::thread::spawn(move || {
                    let _ = relay(&mut client, target);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return,
        }
    }
}

#[test]
fn two_real_nodes_publish_and_read_content_end_to_end_over_a_stand_in_socks_path() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _serial = serial();

    // Publisher: the offline tool makes the persona; the node gets only the
    // publisher-level signer file, and signs a post and a locator for the
    // onion address its (stand-in) Tor "created".
    let host = mini_anon::OnionV3Endpoint::from_public_key([4; 32], 80)
        .unwrap()
        .hostname();
    let script = format!(
        "#!/bin/sh\nd=$(dirname \"$2\")\nmkdir -p \"$d/hidden-service\"\necho '{host}' > \"$d/hidden-service/hostname\"\nexec sleep 60\n"
    );
    let a = setup("e2e-pub", &script);
    let locator = a.dir.join("locator.bin");
    let root = a.dir.join("cold/root.secret");
    let signer = a.dir.join("hot/signer.secret");
    let created = owner_tool(&[
        "create",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    assert!(created.contains("persona: mininet://"), "{created}");
    let mut publisher = spawn(
        &a,
        &[
            "--enable-anonymous",
            "--signer",
            signer.to_str().unwrap(),
            "--post",
            "hello <b>world</b> & friends",
            "--write-locator",
            locator.to_str().unwrap(),
        ],
    );
    let pub_session = login(&mut publisher);
    let find = |k: &str| {
        pub_session
            .info
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("no {k} line: {:?}", pub_session.info))
    };
    let (persona_link, post_link) = (find("persona"), find("post"));
    assert!(locator.exists(), "the locator file is written");
    // The node's state holds no root secret: only the cold directory does.
    assert!(!a.dir.join("state/owner").exists());
    assert_ne!(
        std::fs::read(&root).unwrap(),
        std::fs::read(&signer).unwrap(),
        "the signer file is not the root file"
    );
    assert!(
        a.dir.join("state/published/approvals.log").exists(),
        "approved posts are durable"
    );

    // Reader: key-free (no --signer), pointed at the publisher's service port
    // through a SOCKS stand-in, with the publisher's locator as its contact.
    let b = setup("e2e-read", "#!/bin/sh\nexec sleep 60\n");
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let fwd = {
        let l = b.socks.try_clone().unwrap();
        let (target, stop) = (pub_session.service.unwrap(), stop.clone());
        std::thread::spawn(move || forward_socks(l, target, stop))
    };
    let mut reader = spawn(
        &b,
        &["--enable-anonymous", "--contact", locator.to_str().unwrap()],
    );
    let reader_session = login(&mut reader);
    assert!(reader_session.info.is_empty(), "a reader holds no persona");
    assert!(
        !b.dir.join("state/owner").exists(),
        "a reader makes no keys"
    );

    // Exactly what the shipped page sends.
    let listing =
        (reader_session.command)(&format!("op=read&link={}", encode_component(&persona_link)));
    assert!(listing.starts_with("HTTP/1.1 200"), "{listing}");
    let post_id = post_link.rsplit('/').next().unwrap();
    assert!(listing.contains(post_id), "{listing}");
    let post = (reader_session.command)(&format!("op=read&link={}", encode_component(&post_link)));
    assert!(post.starts_with("HTTP/1.1 200"), "{post}");
    // Markup is carried as inert, escaped text.
    assert!(
        post.contains("hello \\u003cb\\u003eworld\\u003c/b\\u003e \\u0026 friends"),
        "{post}"
    );

    // Stopping the publisher ends hosting; the reader's next read fails.
    assert!((pub_session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut publisher).success());
    let after = (reader_session.command)(&format!("op=read&link={}", encode_component(&post_link)));
    assert!(!after.starts_with("HTTP/1.1 200"), "{after}");

    // Restart the publisher *without* --post: the same object, with the same
    // id, is served again from the durable store.
    let mut again = spawn(
        &a,
        &["--enable-anonymous", "--signer", signer.to_str().unwrap()],
    );
    let again_session = login(&mut again);
    let again_post: Vec<&String> = again_session
        .info
        .iter()
        .filter(|(k, _)| k == "post")
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        again_post,
        vec![&post_link],
        "restart must keep the same id"
    );
    assert!((again_session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut again).success());

    // Withdraw it: gone now, and still gone after another restart, with no
    // key needed to withdraw or to serve what remains.
    let post_id = post_link.rsplit('/').next().unwrap().to_string();
    let mut withdrawn = spawn(&a, &["--enable-anonymous", "--withdraw", &post_id]);
    let w = login(&mut withdrawn);
    assert!(w.info.iter().all(|(k, _)| k != "post"), "{:?}", w.info);
    assert!((w.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut withdrawn).success());
    let mut third = spawn(
        &a,
        &["--enable-anonymous", "--signer", signer.to_str().unwrap()],
    );
    let t = login(&mut third);
    assert!(
        t.info.iter().all(|(k, _)| k != "post"),
        "must not resurrect: {:?}",
        t.info
    );
    assert!((t.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut third).success());

    assert!((reader_session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut reader).success());
    stop.store(true, Ordering::SeqCst);
    fwd.join().unwrap();
    let _ = std::fs::remove_dir_all(&a.dir);
    let _ = std::fs::remove_dir_all(&b.dir);
}

#[test]
fn owner_options_are_validated_and_a_reader_never_creates_keys() {
    let _serial = serial();
    let s = setup("owner-args", "#!/bin/sh\nexec sleep 60\n");
    for extra in [
        &["--post", "x"][..],               // needs --signer
        &["--write-locator", "/tmp/x"][..], // needs --signer
        &[
            "--signer",
            "/nonexistent/signer",
            "--write-locator",
            "/tmp/x",
        ][..], // needs --enable-anonymous
    ] {
        let mut child = spawn(&s, extra);
        let status = wait_exit(&mut child);
        assert!(!status.success(), "{extra:?}");
        assert!(stderr_of(&mut child).contains("need"), "{extra:?}");
    }
    assert!(!s.dir.join("state/owner").exists());
    // A missing signer file is an error, never a new identity.
    let mut missing = spawn(
        &s,
        &["--signer", s.dir.join("nope/signer").to_str().unwrap()],
    );
    assert!(!wait_exit(&mut missing).success());
    assert!(!s.dir.join("nope").exists());
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_verified_inbox_imports_a_new_contact_without_restarting_the_node() {
    use mini_anon::owner::{OnlineSigner, OwnerAuthority, PublicLocatorRequest, RootCustody};

    let _serial = serial();
    let s = setup("inbox-live", "#!/bin/sh\nexec sleep 60\n");
    let inbox = s.dir.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    // The operator explicitly enables the local inbox; the node still starts
    // offline and no Tor process is launched.
    let mut child = spawn(&s, &["--inbox", inbox.to_str().unwrap()]);
    let session = login(&mut child);
    assert!((session.command)("op=status").contains("contacts=0"));

    // A second persona signs a canonical, self-contained locator bundle.
    let root = RootCustody::create(&s.dir.join("cold/root")).unwrap();
    root.export_signer(&s.dir.join("hot/signer")).unwrap();
    let signer = OnlineSigner::open(&s.dir.join("hot/signer")).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let locator = signer
        .issue_public_locator(PublicLocatorRequest {
            network_id: [7u8; 32],
            endpoint: mini_anon::OnionV3Endpoint::from_public_key([23; 32], 80).unwrap(),
            issued_at_ms: now,
            expires_at_ms: now + 60_000,
        })
        .unwrap();
    let path = inbox.join("friend.contact");
    std::fs::write(&path, locator.to_bytes().unwrap()).unwrap();

    // The browser command set remains status/read/stop. The separate operator
    // inbox is polled and imports verified data without a browser mutation API.
    let mut imported = false;
    for _ in 0..60 {
        if (session.command)("op=status").contains("contacts=1") {
            imported = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        imported,
        "the running node did not accept the signed locator"
    );
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    drop(signer);
    drop(root);
    std::fs::remove_dir_all(&s.dir).unwrap();
}

#[test]
fn a_replaced_publishers_old_posts_are_readable_only_with_the_roots_endorsement() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _serial = serial();
    let host = mini_anon::OnionV3Endpoint::from_public_key([4; 32], 80)
        .unwrap()
        .hostname();
    let script = format!(
        "#!/bin/sh\nd=$(dirname \"$2\")\nmkdir -p \"$d/hidden-service\"\necho '{host}' > \"$d/hidden-service/hostname\"\nexec sleep 60\n"
    );
    let a = setup("recover-pub", &script);
    let (root, signer) = (
        a.dir.join("cold/root.secret"),
        a.dir.join("hot/signer.secret"),
    );
    owner_tool(&[
        "create",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);

    // Era one: the first publisher signs a post.
    let mut first = spawn(
        &a,
        &[
            "--enable-anonymous",
            "--signer",
            signer.to_str().unwrap(),
            "--post",
            "from the first publisher",
        ],
    );
    let s1 = login(&mut first);
    let old_link = s1.info.iter().find(|(k, _)| k == "post").unwrap().1.clone();
    assert!((s1.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut first).success());

    // The publisher is replaced offline; the old post is endorsed by the root.
    let out = owner_tool(&[
        "replace-publisher",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    let retired = out
        .lines()
        .find_map(|l| l.strip_prefix("retired: "))
        .unwrap()
        .to_string();
    let old_id = old_link.rsplit('/').next().unwrap();
    let endorsement = a.dir.join("endorse.bin");
    owner_tool(&[
        "endorse",
        "--root",
        root.to_str().unwrap(),
        "--publisher",
        &retired,
        "--object",
        old_id,
        "--out",
        endorsement.to_str().unwrap(),
    ]);

    // Era two: the new publisher signs a new post and a new locator; the old
    // post is still in the durable store and is still served.
    let locator = a.dir.join("locator.bin");
    let mut second = spawn(
        &a,
        &[
            "--enable-anonymous",
            "--signer",
            signer.to_str().unwrap(),
            "--post",
            "from the second publisher",
            "--write-locator",
            locator.to_str().unwrap(),
            // The publisher *offers* the root's endorsement to readers.
            "--serve-retirement",
            endorsement.to_str().unwrap(),
        ],
    );
    let s2 = login(&mut second);
    let posts: Vec<String> = s2
        .info
        .iter()
        .filter(|(k, _)| k == "post")
        .map(|(_, v)| v.clone())
        .collect();
    assert_eq!(posts.len(), 2, "{:?}", s2.info);
    let new_link = posts.iter().find(|p| **p != old_link).unwrap().clone();

    let persona_link = s2
        .info
        .iter()
        .find(|(k, _)| k == "persona")
        .unwrap()
        .1
        .clone();
    let read_with = |name: &str, extra: &[&str], open_persona_first: bool| -> (String, String) {
        let b = setup(name, "#!/bin/sh\nexec sleep 60\n");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let fwd = {
            let l = b.socks.try_clone().unwrap();
            let (target, stop) = (s2.service.unwrap(), stop.clone());
            std::thread::spawn(move || forward_socks(l, target, stop))
        };
        let mut args = vec!["--enable-anonymous", "--contact", locator.to_str().unwrap()];
        args.extend_from_slice(extra);
        let mut reader = spawn(&b, &args);
        let rs = login(&mut reader);
        let read = |link: &str| (rs.command)(&format!("op=read&link={}", encode_component(link)));
        if open_persona_first {
            // Opening the persona's page also pulls the publisher's signed
            // locator and endorsements, verified like any imported file.
            assert!(read(&persona_link).starts_with("HTTP/1.1 200"));
        }
        let (old, new) = (read(&old_link), read(&new_link));
        assert!((rs.command)("op=stop").contains("\"stopped\":true"));
        assert!(wait_exit(&mut reader).success());
        stop.store(true, Ordering::SeqCst);
        fwd.join().unwrap();
        let _ = std::fs::remove_dir_all(&b.dir);
        (old, new)
    };

    // Without the endorsement: new content shows, old content does not.
    let (old, new) = read_with("recover-r1", &[], false);
    assert!(
        new.starts_with("HTTP/1.1 200") && new.contains("from the second publisher"),
        "{new}"
    );
    assert!(!old.starts_with("HTTP/1.1 200"), "{old}");
    // With it: the old content shows, marked as a retired publisher's.
    let (old, new) = read_with(
        "recover-r2",
        &["--retirement", endorsement.to_str().unwrap()],
        false,
    );
    assert!(new.starts_with("HTTP/1.1 200"), "{new}");
    assert!(old.starts_with("HTTP/1.1 200"), "{old}");
    assert!(
        old.contains("from the first publisher") && old.contains("retired publisher"),
        "{old}"
    );

    // With no file at all: opening the persona's page makes the publisher's
    // own served endorsement available, and the old content then shows.
    let (old, new) = read_with("recover-r3", &[], true);
    assert!(new.starts_with("HTTP/1.1 200"), "{new}");
    assert!(
        old.starts_with("HTTP/1.1 200") && old.contains("retired publisher"),
        "served endorsement not applied: {old}"
    );

    assert!((s2.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut second).success());
    let _ = std::fs::remove_dir_all(&a.dir);
}

// ---------------------------------------------------------------------------
// OS-level egress evidence.
//
// The inventory test scans source; this one watches the real process. The
// binaries run under `strace -f` (children included: the supervised Tor
// stand-in too) and every network-relevant system call is checked. It shows
// what these processes actually asked the kernel to do in the scenarios below.
// It is a trace of specific runs, not a sandbox, and it says nothing about a
// real Tor client's own traffic.
// ---------------------------------------------------------------------------

fn have(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {tool} >/dev/null")])
        .status()
        .is_ok_and(|s| s.success())
}

/// Network system calls in `log` that left (or tried to leave) loopback, or
/// that open a resolver- or interface-discovery channel.
fn egress_violations(log: &str) -> Vec<String> {
    let loopback = |line: &str| {
        line.contains("inet_addr(\"127.0.0.1\")") || line.contains("inet_pton(AF_INET6, \"::1\"")
    };
    let mut bad = Vec::new();
    for line in log.lines() {
        let l = line.trim();
        let is_addressed = ["connect(", "bind(", "sendto(", "sendmsg(", "accept("]
            .iter()
            .any(|c| l.contains(c));
        // A TCP connect to a loopback resolver is not harmless: the local
        // resolver can forward DNS outside the process. The existing UDP and
        // AF_UNIX checks do not cover DNS-over-TCP on localhost.
        if (l.contains("connect(") || l.contains("sendto(") || l.contains("sendmsg("))
            && (l.contains("AF_INET") || l.contains("AF_INET6"))
            && (l.contains("sin_port=htons(53)") || l.contains("sin6_port=htons(53)"))
        {
            bad.push(l.to_string());
            continue;
        }
        if is_addressed && (l.contains("AF_INET") || l.contains("AF_INET6")) && !loopback(l) {
            // `accept` and `sendto` on a connected socket carry no address.
            if !l.contains("sin_addr") && !l.contains("sin6_addr") {
                continue;
            }
            // 0.0.0.0 is "every interface": not loopback either.
            bad.push(l.to_string());
        }
        // Local-resolver and interface-discovery channels.
        if l.contains("connect(") && l.contains("AF_UNIX") {
            bad.push(l.to_string());
        }
        if l.contains("socket(") && (l.contains("AF_NETLINK") || l.contains("AF_PACKET")) {
            bad.push(l.to_string());
        }
        if l.contains("socket(") && l.contains("SOCK_DGRAM") && l.contains("AF_INET") {
            bad.push(l.to_string());
        }
    }
    bad
}

fn trace_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "mini-anon-strace-{name}-{}.log",
        std::process::id()
    ))
}

/// Start the node under strace, writing the network trace to `log`.
fn spawn_traced(s: &Setup, log: &std::path::Path, extra: &[&str]) -> Child {
    Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=network", "-o"])
        .arg(log)
        .arg("--")
        .arg(env!("CARGO_BIN_EXE_mini-anon-node"))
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
            &s.socks.local_addr().unwrap().port().to_string(),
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

#[test]
fn the_egress_checker_refuses_local_resolver_and_remote_socket_traces_without_strace() {
    // This parser-level control must run on CI hosts even when strace, nc,
    // Tor and network access are not installed.
    let allowed = [
        r#"bind(3, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0"#,
        r#"connect(4, {sa_family=AF_INET, sin_port=htons(9050), sin_addr=inet_addr("127.0.0.1")}, 16) = 0"#,
        "accept(3, NULL, NULL) = 4",
    ]
    .join("\n");
    assert!(egress_violations(&allowed).is_empty(), "{allowed}");

    for violation in [
        r#"connect(4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("192.0.2.1")}, 16) = -1"#,
        r#"connect(4, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = 0"#,
        r#"connect(4, {sa_family=AF_INET6, sin6_port=htons(53), inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = 0"#,
        r#"connect(4, {sa_family=AF_UNIX, sun_path="/run/systemd/resolve/io.systemd.Resolve"}, 110) = 0"#,
        "socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) = 4",
        "socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_UDP) = 4",
    ] {
        assert!(
            !egress_violations(violation).is_empty(),
            "a disallowed trace must not be silently accepted: {violation}"
        );
    }
}

#[test]
fn the_egress_checker_flags_real_leaks_so_a_clean_trace_means_something() {
    let _serial = serial();
    if !have("strace") || !have("nc") || !have("python3") {
        eprintln!("skipped: strace, nc and python3 are needed");
        return;
    }
    let log = trace_path("control");
    // A deliberate connection to a documentation-range address (TEST-NET-1).
    let _ = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=network", "-o"])
        .arg(&log)
        .args(["--", "nc", "-w", "1", "192.0.2.1", "80"])
        .stderr(Stdio::null())
        .status();
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let bad = egress_violations(&text);
    assert!(
        bad.iter().any(|l| l.contains("192.0.2.1")),
        "the checker missed a deliberate outbound connect: {text}"
    );
    // And loopback-only traffic is clean.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let _ = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=network", "-o"])
        .arg(&log)
        .args([
            "--",
            "python3",
            "-c",
            &format!("import socket; socket.create_connection(('127.0.0.1', {port}), 2).close()"),
        ])
        .stderr(Stdio::null())
        .status();
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(egress_violations(&text).is_empty(), "{text}");
    let _ = std::fs::remove_file(&log);
}

#[test]
fn an_offline_node_makes_no_network_syscall_beyond_loopback() {
    let _serial = serial();
    if !have("strace") {
        eprintln!("skipped: strace is not installed");
        return;
    }
    let s = setup("trace-offline", "#!/bin/sh\nexec sleep 60\n");
    let log = trace_path("offline");
    let mut child = spawn_traced(&s, &log, &[]);
    let session = login(&mut child);
    assert!((session.command)("op=status").contains("profile=offline"));
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("127.0.0.1"),
        "the trace should at least show the loopback UI listener: {text}"
    );
    let bad = egress_violations(&text);
    assert!(bad.is_empty(), "an offline node left loopback: {bad:?}");
    // Offline means no public listener and no outbound dial at all: the only
    // addressed calls are the UI listener's bind and the test's own requests.
    assert!(
        !text
            .lines()
            .any(|l| l.contains("connect(") && !l.contains("127.0.0.1")),
        "{text}"
    );
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn an_anonymous_publisher_with_tor_and_owner_flows_stays_on_loopback() {
    let _serial = serial();
    if !have("strace") {
        eprintln!("skipped: strace is not installed");
        return;
    }
    let host = mini_anon::OnionV3Endpoint::from_public_key([4; 32], 80)
        .unwrap()
        .hostname();
    let script = format!(
        "#!/bin/sh\nd=$(dirname \"$2\")\nmkdir -p \"$d/hidden-service\"\necho '{host}' > \"$d/hidden-service/hostname\"\nexec sleep 60\n"
    );
    let s = setup("trace-anon", &script);
    let root = s.dir.join("cold/root.secret");
    let signer = s.dir.join("hot/signer.secret");
    owner_tool(&[
        "create",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    let locator = s.dir.join("locator.bin");
    let log = trace_path("anon");
    let mut child = spawn_traced(
        &s,
        &log,
        &[
            "--enable-anonymous",
            "--signer",
            signer.to_str().unwrap(),
            "--post",
            "hello",
            "--write-locator",
            locator.to_str().unwrap(),
        ],
    );
    let session = login(&mut child);
    assert!((session.command)("op=status").contains("profile=anonymous-only"));
    // A read of an unknown persona must be refused locally, not dialed.
    let unknown = "mininet://bdyqfsaxytk6ptedgdhxuvorrt5guvtmqhfdyenyb6d3i7vylwxnhdta.mininet.alt/";
    let r = (session.command)(&format!("op=read&link={}", encode_component(unknown)));
    assert!(!r.starts_with("HTTP/1.1 200"), "{r}");
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    let text = std::fs::read_to_string(&log).unwrap();
    let bad = egress_violations(&text);
    assert!(
        bad.is_empty(),
        "the anonymous node left loopback: {bad:?}\n{text}"
    );
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_running_node_withdraws_an_object_on_request_without_a_restart() {
    let _serial = serial();
    let host = mini_anon::OnionV3Endpoint::from_public_key([4; 32], 80)
        .unwrap()
        .hostname();
    let script = format!(
        "#!/bin/sh\nd=$(dirname \"$2\")\nmkdir -p \"$d/hidden-service\"\necho '{host}' > \"$d/hidden-service/hostname\"\nexec sleep 60\n"
    );
    let a = setup("runtime-withdraw", &script);
    let (root, signer) = (
        a.dir.join("cold/root.secret"),
        a.dir.join("hot/signer.secret"),
    );
    owner_tool(&[
        "create",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    let mut node = spawn(
        &a,
        &[
            "--enable-anonymous",
            "--signer",
            signer.to_str().unwrap(),
            "--post",
            "keep me",
            "--post",
            "withdraw me",
        ],
    );
    let session = login(&mut node);
    let posts: Vec<String> = session
        .info
        .iter()
        .filter(|(k, _)| k == "post")
        .map(|(_, v)| v.clone())
        .collect();
    assert_eq!(posts.len(), 2);
    let ids: Vec<String> = posts
        .iter()
        .map(|p| p.rsplit('/').next().unwrap().to_string())
        .collect();

    // What the public service lists, asked the way a remote reader would.
    let persona = {
        let secrets =
            mini_anon::SignerSecrets::from_bytes(&std::fs::read(&signer).unwrap()).unwrap();
        did_mini::Kel::from_bytes(&secrets.root_kel).unwrap().did()
    };
    let service = session.service.unwrap();
    let listing = || -> Vec<String> {
        use mini_bearer::Bearer;
        let stream = TcpStream::connect(("127.0.0.1", service)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut b = mini_bearer::TcpBearer::from_stream(stream).unwrap();
        b.send(
            &mini_anon::PublicReadRequest::ListApproved {
                persona: persona.clone(),
                after: None,
            }
            .to_bytes()
            .unwrap(),
        )
        .unwrap();
        match mini_anon::PublicReadResponse::from_bytes(&b.recv().unwrap()).unwrap() {
            mini_anon::PublicReadResponse::Approved { ids, .. } => {
                ids.iter().map(|i| i.as_str().to_string()).collect()
            }
            other => panic!("{other:?}"),
        }
    };
    let mut before = listing();
    before.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(before, want);

    // Withdraw one while the node runs.
    let out = owner_tool(&[
        "withdraw",
        "--state-dir",
        a.dir.join("state").to_str().unwrap(),
        "--object",
        &ids[1],
    ]);
    assert!(out.contains("requested:"), "{out}");
    let started = std::time::Instant::now();
    let mut after = listing();
    while after.contains(&ids[1]) && started.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
        after = listing();
    }
    assert_eq!(
        after,
        vec![ids[0].clone()],
        "withdrawn within {:?}",
        started.elapsed()
    );
    assert!(
        !a.dir
            .join("state/withdrawals")
            .join(format!("{}.withdraw", ids[1]))
            .exists(),
        "the request is consumed"
    );
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut node).success());

    // Durable: a restart does not bring it back, and re-posting is not needed.
    let mut again = spawn(
        &a,
        &["--enable-anonymous", "--signer", signer.to_str().unwrap()],
    );
    let s2 = login(&mut again);
    let after_restart: Vec<&String> = s2
        .info
        .iter()
        .filter(|(k, _)| k == "post")
        .map(|(_, v)| v)
        .collect();
    assert_eq!(after_restart, vec![&posts[0]]);
    assert!((s2.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut again).success());
    let _ = std::fs::remove_dir_all(&a.dir);
}

#[test]
fn a_running_node_adopts_a_replaced_publisher_and_refuses_a_replayed_signer_file() {
    let _serial = serial();
    let host = mini_anon::OnionV3Endpoint::from_public_key([4; 32], 80)
        .unwrap()
        .hostname();
    let script = format!(
        "#!/bin/sh\nd=$(dirname \"$2\")\nmkdir -p \"$d/hidden-service\"\necho '{host}' > \"$d/hidden-service/hostname\"\nexec sleep 60\n"
    );
    let a = setup("hot-recover", &script);
    let (root, signer) = (
        a.dir.join("cold/root.secret"),
        a.dir.join("hot/signer.secret"),
    );
    owner_tool(&[
        "create",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    let old_signer_file = std::fs::read(&signer).unwrap();
    let locator = a.dir.join("locator.bin");
    let mut node = spawn(
        &a,
        &[
            "--enable-anonymous",
            "--signer",
            signer.to_str().unwrap(),
            "--post",
            "hello",
            "--write-locator",
            locator.to_str().unwrap(),
        ],
    );
    let session = login(&mut node);
    let delegate_of = || {
        let bytes = std::fs::read(&locator).unwrap();
        let bundle = mini_anon::LocatorBundle::from_bytes(&bytes).unwrap();
        mini_anon::locator::ServiceLocatorV1::from_bytes(&bundle.locator)
            .unwrap()
            .delegate
    };
    let first = delegate_of();

    // The operator replaces the publisher offline and rewrites the signer file
    // in place. The running node adopts it and renews the locator at once.
    owner_tool(&[
        "replace-publisher",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    let started = std::time::Instant::now();
    while delegate_of() == first && started.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(200));
    }
    let second = delegate_of();
    assert_ne!(
        second, first,
        "the locator was not re-signed by the new publisher"
    );
    assert!((session.command)("op=status").contains("profile=anonymous-only"));

    // Replaying the old (revoked-publisher) file must not bring it back.
    std::fs::write(&signer, &old_signer_file).unwrap();
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(delegate_of(), second, "a replayed signer file was adopted");
    assert!((session.command)("op=status").contains("profile=anonymous-only"));
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut node).success());
    let err = stderr_of(&mut node);
    assert!(err.contains("adopted a replaced signer"), "{err}");
    assert!(err.contains("signer file refused"), "{err}");
    let _ = std::fs::remove_dir_all(&a.dir);
}

#[test]
fn the_node_waits_for_tor_to_report_bootstrap_and_a_stalled_bootstrap_is_a_bounded_error() {
    let _serial = serial();
    // Bootstraps after a delay: the node must not announce a usable profile
    // (nor print its launch URL) before Tor says 100%.
    let slow = "#!/bin/sh\nlog=\"$(dirname \"$2\")/tor.log\"\n\
                echo 'Dec 03 10:00:01.000 [notice] Bootstrapped 10% (conn): Connecting' >> \"$log\"\n\
                sleep 2\n\
                echo 'Dec 03 10:00:03.000 [notice] Bootstrapped 100% (done): Done' >> \"$log\"\n\
                exec sleep 60\n";
    let s = setup("bootstrap-ok", slow);
    let started = std::time::Instant::now();
    let mut child = spawn(&s, &["--enable-anonymous", "--require-bootstrap"]);
    let session = login(&mut child);
    assert!(
        started.elapsed() >= Duration::from_millis(1800),
        "the node announced itself before Tor bootstrapped ({:?})",
        started.elapsed()
    );
    assert!(session
        .info
        .iter()
        .any(|(k, v)| k == "tor" && v == "bootstrapped"));
    assert!((session.command)("op=status").contains("profile=anonymous-only"));
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    let _ = std::fs::remove_dir_all(&s.dir);

    // Never gets past 50%: a bounded error that says where it stalled, and no
    // surviving Tor.
    let pid_file = std::env::temp_dir().join(format!("mini-anon-stall-pid-{}", std::process::id()));
    let stall = format!(
        "#!/bin/sh\necho $$ > '{}'\nlog=\"$(dirname \"$2\")/tor.log\"\n\
         echo '[notice] Bootstrapped 50% (loading_descriptors): Loading' >> \"$log\"\nexec sleep 60\n",
        pid_file.display()
    );
    let s = setup("bootstrap-stall", &stall);
    let mut child = spawn(
        &s,
        &[
            "--enable-anonymous",
            "--require-bootstrap",
            "--tor-bootstrap-timeout-ms",
            "1500",
        ],
    );
    let status = wait_exit(&mut child);
    assert!(!status.success());
    let err = stderr_of(&mut child);
    assert!(err.contains("stalled at 50%"), "{err}");
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    for _ in 0..50 {
        if !alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !alive(pid),
        "a Tor that never bootstrapped must not be left running"
    );
    let _ = std::fs::remove_dir_all(&s.dir);

    // Without the flag nothing changes: no log is needed.
    let s = setup("bootstrap-off", "#!/bin/sh\nexec sleep 60\n");
    let mut child = spawn(&s, &["--enable-anonymous"]);
    let session = login(&mut child);
    assert!(session.info.iter().all(|(k, _)| k != "tor"));
    assert!((session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut child).success());
    let _ = std::fs::remove_dir_all(&s.dir);
}

// ---------------------------------------------------------------------------
// Real-network rehearsal: two nodes, two real Tor clients, one onion service.
//
// Run by a person on a machine that has a `tor` binary and outbound access to
// the Tor network; it is `#[ignore]`d and also skips itself unless
// `MININET_REAL_TOR_BIN` names the binary:
//
//   MININET_REAL_TOR_BIN=/usr/bin/tor \
//     cargo test -p mini-anon --test node_binary real_tor -- --ignored --nocapture
//
// It checks what the stand-in tests cannot: that Tor really bootstraps (the
// node waits for `Bootstrapped 100%`), that the hosted onion service becomes
// reachable, and that a second node reads a signed post across the real
// network and verifies it. Descriptor propagation can take minutes, so the read
// is retried for up to ten. It makes no claim about anonymity: it is a
// functional rehearsal, not a measurement.
// ---------------------------------------------------------------------------

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
#[ignore = "needs a real tor binary and network access: set MININET_REAL_TOR_BIN"]
fn real_tor_two_nodes_publish_and_read_across_the_actual_network() {
    let Some(tor) = std::env::var_os("MININET_REAL_TOR_BIN").map(PathBuf::from) else {
        eprintln!("skipped: set MININET_REAL_TOR_BIN to a tor executable");
        return;
    };
    let _serial = serial();
    let digest = mini_crypto::HashAlgorithm::Blake3.digest(&std::fs::read(&tor).unwrap());
    let digest: [u8; 32] = digest.as_slice().try_into().unwrap();
    let mk = |name: &str| {
        let dir =
            std::env::temp_dir().join(format!("mini-anon-real-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Setup {
            dir,
            tor: tor.clone(),
            digest,
            // Never used for a real run; kept only so the struct is complete.
            socks: TcpListener::bind("127.0.0.1:0").unwrap(),
        }
    };
    let (a, b) = (mk("publisher"), mk("reader"));
    let (root, signer) = (
        a.dir.join("cold/root.secret"),
        a.dir.join("hot/signer.secret"),
    );
    owner_tool(&[
        "create",
        "--root",
        root.to_str().unwrap(),
        "--signer",
        signer.to_str().unwrap(),
    ]);
    let locator = a.dir.join("locator.bin");
    let slow = [
        "--require-bootstrap",
        "--tor-bootstrap-timeout-ms",
        "300000",
        "--tor-ready-timeout-ms",
        "180000",
    ];

    let t0 = std::time::Instant::now();
    let mut publisher = spawn_with_socks(
        &a,
        free_port(),
        &[
            &slow[..],
            &[
                "--enable-anonymous",
                "--signer",
                signer.to_str().unwrap(),
                "--post",
                "hello across the real network",
                "--write-locator",
                locator.to_str().unwrap(),
            ],
        ]
        .concat(),
    );
    let pub_session = login(&mut publisher);
    eprintln!(
        "publisher bootstrapped and signed a locator after {:?}",
        t0.elapsed()
    );
    assert!(pub_session
        .info
        .iter()
        .any(|(k, v)| k == "tor" && v == "bootstrapped"));
    let post_link = pub_session
        .info
        .iter()
        .find(|(k, _)| k == "post")
        .unwrap()
        .1
        .clone();

    let mut reader = spawn_with_socks(
        &b,
        free_port(),
        &[
            &slow[..],
            &["--enable-anonymous", "--contact", locator.to_str().unwrap()],
        ]
        .concat(),
    );
    let rd = login(&mut reader);
    eprintln!("reader bootstrapped after {:?}", t0.elapsed());

    // The onion service must publish its descriptor before it can be reached.
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    let mut last = String::new();
    let mut ok = false;
    while std::time::Instant::now() < deadline {
        last = (rd.command)(&format!("op=read&link={}", encode_component(&post_link)));
        if last.starts_with("HTTP/1.1 200") && last.contains("hello across the real network") {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(10));
    }
    eprintln!("first successful read after {:?}", t0.elapsed());
    assert!((rd.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut reader).success());
    assert!((pub_session.command)("op=stop").contains("\"stopped\":true"));
    assert!(wait_exit(&mut publisher).success());
    assert!(
        ok,
        "the post was not readable over the real network in 10 minutes: {last}"
    );
    let _ = std::fs::remove_dir_all(&a.dir);
    let _ = std::fs::remove_dir_all(&b.dir);
}
