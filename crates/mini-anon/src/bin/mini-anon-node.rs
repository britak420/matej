//! `mini-anon-node` — runs the anonymous public node.
//!
//! Wires the pieces `mini-anon` provides: a supervised Tor client, the
//! loopback public-read service the hidden service forwards to, and the
//! loopback browser adapter. It starts **offline** unless `--enable-anonymous`
//! is given, prints a single-use launch URL, and runs until the owner presses
//! "Stop node" in the page.
//!
//! While offline it starts **nothing** that touches the network: no Tor, no
//! hidden service, no public listener. Enabling anonymous networking starts
//! Tor, waits for its SOCKS port, and stops the whole node if Tor later exits.
//!
//! What it does not do (see D-0570): it does not build or publish an export
//! view (the owner's tooling calls `AnonNode::publish`), it has no live-Tor
//! test, it applies no OS egress rules, and it makes no anonymity claim.
//! Supervising Tor is Unix-only here.

use std::io::Write;
use std::net::TcpListener;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mini_anon::adapter::{serve_loopback, Adapter};
use mini_anon::{
    serve_public, AnonNode, HiddenServicePorts, LocatorBundle, NetworkProfile, ReadBudget,
    TorConfig, TorProcess, TorProvider, MAX_BUNDLE_BYTES,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.is_ascii() {
        return Err("expected 64 hex characters".into());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "bad hex".to_string())?;
    }
    Ok(out)
}

struct Args {
    state_dir: PathBuf,
    tor_bin: PathBuf,
    tor_blake3: [u8; 32],
    network_id: [u8; 32],
    socks_port: u16,
    service_port: u16,
    ui_port: u16,
    contacts: Vec<PathBuf>,
    enable_anonymous: bool,
    ready_timeout: Duration,
}

fn absolute(path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{path}: {e}"))
}

/// Read a contact bundle, never more than the decoder's own limit plus one
/// byte, so a huge file or an endless FIFO cannot exhaust memory.
fn read_bundle(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .take(MAX_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(format!("{}: contact file is too large", path.display()));
    }
    Ok(bytes)
}

fn parse(args: &[String]) -> Result<Args, String> {
    let (mut state_dir, mut tor_bin, mut tor_blake3, mut network_id) = (None, None, None, None);
    let (mut socks, mut service, mut ui) = (None, None, None);
    let mut contacts = Vec::new();
    let mut enable = false;
    let mut ready_ms = 60_000u64;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().cloned().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            // Tor's configuration needs absolute paths, so resolve here rather
            // than fail later with an opaque error.
            "--state-dir" => state_dir = Some(absolute(&value()?)?),
            "--tor-bin" => tor_bin = Some(absolute(&value()?)?),
            "--tor-blake3" => tor_blake3 = Some(hex32(&value()?)?),
            "--network-id" => network_id = Some(hex32(&value()?)?),
            "--socks-port" => socks = Some(value()?.parse::<u16>().map_err(|e| e.to_string())?),
            "--service-port" => service = Some(value()?.parse::<u16>().map_err(|e| e.to_string())?),
            "--ui-port" => ui = Some(value()?.parse::<u16>().map_err(|e| e.to_string())?),
            "--contact" => contacts.push(PathBuf::from(value()?)),
            "--tor-ready-timeout-ms" => {
                ready_ms = value()?.parse::<u64>().map_err(|e| e.to_string())?
            }
            "--enable-anonymous" => enable = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    let need = |name: &str| format!("missing required option {name}");
    Ok(Args {
        state_dir: state_dir.ok_or_else(|| need("--state-dir"))?,
        tor_bin: tor_bin.ok_or_else(|| need("--tor-bin"))?,
        tor_blake3: tor_blake3.ok_or_else(|| need("--tor-blake3"))?,
        network_id: network_id.ok_or_else(|| need("--network-id"))?,
        socks_port: socks.ok_or_else(|| need("--socks-port"))?,
        service_port: service.ok_or_else(|| need("--service-port"))?,
        ui_port: ui.ok_or_else(|| need("--ui-port"))?,
        contacts,
        enable_anonymous: enable,
        ready_timeout: Duration::from_millis(ready_ms),
    })
}

/// Bind a loopback listener on `port` (0 = pick one), never on `avoid`: Tor's
/// SOCKS port must stay free for Tor, and with port 0 the kernel can hand back
/// that very number. Collided listeners are held until a different port is
/// found so the kernel cannot return the same one again.
fn bind_avoiding(port: u16, avoid: u16) -> Result<TcpListener, String> {
    let mut held = Vec::new();
    for _ in 0..16 {
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        let got = listener.local_addr().map_err(|e| e.to_string())?.port();
        if got != avoid {
            return Ok(listener);
        }
        if port != 0 {
            return Err(format!("port {port} is the SOCKS port"));
        }
        held.push(listener);
    }
    Err("could not find a free port distinct from the SOCKS port".into())
}

fn run(args: Args) -> Result<(), String> {
    // The provider only remembers a loopback address; nothing is dialed or
    // started until the broker grants a read, and offline it never does.
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, args.socks_port));
    let provider = TorProvider::new(socks).map_err(|e| e.to_string())?;

    let mut node = AnonNode::new(
        args.network_id,
        args.state_dir.join("node"),
        provider,
        now_ms,
    )
    .map_err(|e| e.to_string())?;
    for path in &args.contacts {
        let bytes = read_bundle(path)?;
        let bundle = LocatorBundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
        node.add_contact(&bundle)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let (view, policy) = (node.view_slot(), node.policy());
    let ui = bind_avoiding(args.ui_port, args.socks_port)?;

    // Only an explicit opt-in starts Tor, the hidden service and the public
    // listener. An offline node performs no network activity at all.
    let mut tor: Option<Arc<Mutex<TorProcess>>> = None;
    let shutdown = Arc::new(AtomicBool::new(false));
    let failure: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut threads = Vec::new();
    if args.enable_anonymous {
        // Bind the public listener first so a requested port of 0 resolves to
        // the real port Tor must forward to.
        let service = bind_avoiding(args.service_port, args.socks_port)?;
        let service_port = service.local_addr().map_err(|e| e.to_string())?.port();
        let mut process = TorProcess::spawn(&TorConfig {
            tor_binary: args.tor_bin.clone(),
            tor_binary_blake3: args.tor_blake3,
            data_dir: args.state_dir.join("tor"),
            socks_port: args.socks_port,
            hidden_service: Some(HiddenServicePorts {
                virtual_port: 80,
                local_port: service_port,
            }),
        })
        .map_err(|e| format!("could not start tor: {e}"))?;
        process
            .wait_ready(args.ready_timeout)
            .map_err(|e| format!("tor is not usable: {e}"))?;
        let process = Arc::new(Mutex::new(process));
        node.set_profile(NetworkProfile::AnonymousOnly);

        println!("service: {service_port}");
        {
            let (view, policy, flag, failure) =
                (view, policy.clone(), shutdown.clone(), failure.clone());
            threads.push(std::thread::spawn(move || {
                // If the public service dies the onion service can no longer
                // answer, so the whole node stops instead of reporting a
                // profile it no longer has.
                if let Err(e) = serve_public(
                    &service,
                    &view,
                    &policy,
                    ReadBudget::default(),
                    now_ms,
                    &flag,
                ) {
                    if let Ok(mut f) = failure.lock() {
                        f.get_or_insert(format!("the public service failed: {e}"));
                    }
                    policy.stop();
                }
            }));
        }
        // If Tor dies later the node stops rather than reporting a working
        // anonymous profile it no longer has.
        {
            let (process, policy, flag, failure) = (
                process.clone(),
                policy.clone(),
                shutdown.clone(),
                failure.clone(),
            );
            threads.push(std::thread::spawn(move || {
                while !flag.load(Ordering::SeqCst) {
                    let alive = process.lock().map(|mut p| p.is_running()).unwrap_or(false);
                    if !alive {
                        eprintln!("mini-anon-node: tor exited; stopping the node");
                        if let Ok(mut f) = failure.lock() {
                            f.get_or_insert("tor exited while the node was running".to_string());
                        }
                        policy.stop();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }));
        }
        tor = Some(process);
    }

    let ui_port = ui.local_addr().map_err(|e| e.to_string())?.port();
    let mut adapter = Adapter::new(node, ui_port).map_err(|e| e.to_string())?;
    let launch = adapter.launch_url(now_ms()).map_err(|e| e.to_string())?;
    println!("launch: {launch}");
    std::io::stdout().flush().map_err(|e| e.to_string())?;

    let result = serve_loopback(&ui, &mut adapter, now_ms, || policy.is_stopped());
    shutdown.store(true, Ordering::SeqCst);
    for t in threads {
        let _ = t.join();
    }
    if let Some(process) = tor {
        if let Ok(mut p) = process.lock() {
            p.stop(); // kills the supervised tor process
        }
    }
    if let Some(reason) = failure.lock().ok().and_then(|f| f.clone()) {
        return Err(reason);
    }
    result.map_err(|e| e.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "mini-anon-node --state-dir DIR --tor-bin PATH --tor-blake3 HEX64 --network-id HEX64 \
             --socks-port N --service-port N --ui-port N [--contact FILE]... [--enable-anonymous] [--tor-ready-timeout-ms N]\n\
             Starts offline unless --enable-anonymous. Prints a single-use launch URL. No anonymity \
             is claimed; unaudited; no live-Tor test."
        );
        return;
    }
    match parse(&args).and_then(run) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("mini-anon-node: {e}");
            std::process::exit(2);
        }
    }
}
