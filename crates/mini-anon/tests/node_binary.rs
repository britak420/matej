//! Runs the real `mini-anon-node` binary against a stand-in `tor` (a script
//! that just sleeps), then drives the loopback page like a browser would:
//! launch token, cookie, CSRF, status, stop. This proves the wiring and the
//! shutdown path; it proves nothing about real Tor.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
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

#[test]
fn the_node_binary_starts_offline_serves_the_page_and_stops_on_request() {
    let dir = std::env::temp_dir().join(format!("mini-anon-bin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // A stand-in tor: no shell features beyond exec; it only needs to exist,
    // match its pinned digest, and be killable.
    let tor = dir.join("fake-tor");
    let script = "#!/bin/sh\nexec sleep 60\n";
    std::fs::write(&tor, script).unwrap();
    std::fs::set_permissions(&tor, std::fs::Permissions::from_mode(0o755)).unwrap();
    let digest = mini_crypto::HashAlgorithm::Blake3.digest(script.as_bytes());

    let (ui, svc, socks) = (free_port(), free_port(), free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .args([
            "--state-dir",
            dir.join("state").to_str().unwrap(),
            "--tor-bin",
            tor.to_str().unwrap(),
            "--tor-blake3",
            &hex(&digest),
            "--network-id",
            &hex(&[7u8; 32]),
            "--socks-port",
            &socks.to_string(),
            "--service-port",
            &svc.to_string(),
            "--ui-port",
            &ui.to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut lines = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    lines.read_line(&mut first).unwrap();
    let url = first
        .trim()
        .strip_prefix("launch: ")
        .expect(&first)
        .to_string();
    assert!(url.starts_with(&format!("http://127.0.0.1:{ui}/bootstrap?t=")));
    let token = url.split("t=").nth(1).unwrap();

    // Bootstrap: cookie issued, token burned.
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
        .unwrap();

    let command = |body: &str| {
        http(
            ui,
            &format!(
                "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nOrigin: http://127.0.0.1:{ui}\r\n\
                 Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    // A fresh node is offline with nothing loaded or published.
    let status = command("op=status");
    assert!(
        status.contains("profile=offline stopped=false contacts=0 published=0"),
        "{status}"
    );
    // A forged-origin command is refused even with a valid session.
    let forged = http(
        ui,
        &format!(
            "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{ui}\r\nOrigin: http://evil.example\r\n\
             Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nop=stop"
        ),
    );
    assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");

    assert!(command("op=stop").contains("\"stopped\":true"));
    // The process exits on its own after stop.
    let mut exited = None;
    for _ in 0..150 {
        if let Some(status) = child.try_wait().unwrap() {
            exited = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let exited = exited.unwrap_or_else(|| {
        let _ = child.kill();
        panic!("node did not exit after stop");
    });
    assert!(exited.success(), "{exited:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_binary_refuses_to_start_with_a_swapped_tor_binary_or_missing_options() {
    let dir = std::env::temp_dir().join(format!("mini-anon-bin2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let tor = dir.join("fake-tor");
    std::fs::write(&tor, "#!/bin/sh\nexec sleep 60\n").unwrap();
    std::fs::set_permissions(&tor, std::fs::Permissions::from_mode(0o755)).unwrap();

    let wrong = Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .args([
            "--state-dir",
            dir.join("s").to_str().unwrap(),
            "--tor-bin",
            tor.to_str().unwrap(),
            "--tor-blake3",
            &hex(&[0u8; 32]),
            "--network-id",
            &hex(&[7u8; 32]),
            "--socks-port",
            "9150",
            "--service-port",
            "7777",
            "--ui-port",
            "7778",
        ])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("could not start tor"));

    let missing = Command::new(env!("CARGO_BIN_EXE_mini-anon-node"))
        .arg("--state-dir")
        .arg(dir.join("s"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing required option"));
    let _ = std::fs::remove_dir_all(dir);
}
