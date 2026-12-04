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
//! Key-free by default. With `--signer FILE` the process holds the persona's
//! **publisher** device keys (never the root: that stays with the offline
//! `mini-anon-owner` tool) and can sign `--post` texts and, with
//! `--write-locator`, a service locator for the onion address Tor created.
//! Approved posts are kept in `STATE/published` (signed objects plus an
//! append-only approval log), so a restart serves the same objects with the
//! same ids; `--withdraw ID` removes one for good (it can never be approved
//! again). The signer file is **plaintext seeds in an owner-only directory**,
//! a development store, not a vault.
//!
//! What it does not do (see D-0570): no live-Tor test, no OS egress rules,
//! contacts load only at start, no vault or URI handlers, and it makes no
//! anonymity claim. Supervising Tor is Unix-only here.

use std::io::Write;
use std::net::TcpListener;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mini_anon::adapter::{serve_loopback, Adapter};
use mini_anon::maintenance::{
    apply_withdrawals, refresh_approved, renew_locator, withdrawal_dir, RENEW_INTERVAL,
};
use mini_anon::owner::{OwnerAuthority, PublicPostRequest, SignerReload, SignerSlot};
use mini_anon::publication::PublicationStore;
use mini_anon::RetirementBundle;
use mini_anon::VerifiedInbox;
use mini_anon::{
    serve_public, AnonNode, HiddenServicePorts, LocatorBundle, MininetLink, NetworkProfile,
    OnionV3Endpoint, PersonaLabel, ReadBudget, TorConfig, TorProcess, TorProvider,
    MAX_BUNDLE_BYTES, MAX_RETIREMENT_BUNDLE_BYTES,
};

/// How long a published export and a written locator stay valid.
const PUBLISH_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Most `--post` options.
const MAX_POSTS: usize = 64;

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
    inbox: Option<PathBuf>,
    enable_anonymous: bool,
    ready_timeout: Duration,
    /// Wait for Tor's own `Bootstrapped 100%` before treating it as ready.
    require_bootstrap: bool,
    bootstrap_timeout: Duration,
    /// The publisher-only signer file, if this process may sign posts and a
    /// locator. Without it the node holds no keys.
    signer: Option<PathBuf>,
    posts: Vec<String>,
    withdraw: Vec<String>,
    retirements: Vec<PathBuf>,
    /// Retirement proofs this node *offers* to readers (the root's
    /// endorsements, produced by the offline tool).
    serve_retirements: Vec<PathBuf>,
    write_locator: Option<PathBuf>,
}

fn absolute(path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{path}: {e}"))
}

/// Read a contact bundle, never more than the decoder's own limit plus one
/// byte, so a huge file or an endless FIFO cannot exhaust memory.
fn read_bundle(path: &std::path::Path) -> Result<Vec<u8>, String> {
    read_public_file(path, MAX_BUNDLE_BYTES)
}

fn read_public_file(path: &std::path::Path, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{}: contact file is too large", path.display()));
    }
    Ok(bytes)
}

/// Wait for Tor to write the hidden service's hostname file.
fn wait_hostname(path: &std::path::Path, timeout: Duration) -> Result<String, String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match std::fs::read_to_string(path) {
            Ok(text) if !text.trim().is_empty() => return Ok(text),
            _ if std::time::Instant::now() >= deadline => {
                return Err(format!("tor did not write {}", path.display()))
            }
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Read the retirement proofs this node offers to readers.
fn load_served(paths: &[PathBuf]) -> Result<Vec<RetirementBundle>, String> {
    paths
        .iter()
        .map(|path| {
            let bytes = read_public_file(path, MAX_RETIREMENT_BUNDLE_BYTES)?;
            RetirementBundle::from_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
        })
        .collect()
}

fn parse(args: &[String]) -> Result<Args, String> {
    let (mut state_dir, mut tor_bin, mut tor_blake3, mut network_id) = (None, None, None, None);
    let (mut socks, mut service, mut ui) = (None, None, None);
    let mut contacts = Vec::new();
    let mut inbox = None;
    let mut enable = false;
    let mut ready_ms = 60_000u64;
    let (mut require_bootstrap, mut bootstrap_ms) = (false, 180_000u64);
    let (mut signer, mut posts, mut write_locator) = (None, Vec::new(), None);
    let (mut withdraw, mut retirements) = (Vec::new(), Vec::new());
    let mut serve_retirements = Vec::new();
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
            "--inbox" => inbox = Some(absolute(&value()?)?),
            "--tor-ready-timeout-ms" => {
                ready_ms = value()?.parse::<u64>().map_err(|e| e.to_string())?
            }
            "--enable-anonymous" => enable = true,
            "--require-bootstrap" => require_bootstrap = true,
            "--tor-bootstrap-timeout-ms" => {
                bootstrap_ms = value()?.parse::<u64>().map_err(|e| e.to_string())?
            }
            "--signer" => signer = Some(absolute(&value()?)?),
            "--withdraw" => withdraw.push(value()?),
            "--retirement" => retirements.push(PathBuf::from(value()?)),
            "--serve-retirement" => serve_retirements.push(PathBuf::from(value()?)),
            "--post" => posts.push(value()?),
            "--write-locator" => write_locator = Some(absolute(&value()?)?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    let need = |name: &str| format!("missing required option {name}");
    if (!posts.is_empty() || write_locator.is_some()) && signer.is_none() {
        return Err("--post and --write-locator need --signer".into());
    }
    if write_locator.is_some() && !enable {
        return Err(
            "--write-locator needs --enable-anonymous (the onion address comes from Tor)".into(),
        );
    }
    if posts.len() > MAX_POSTS {
        return Err("too many --post options".into());
    }
    Ok(Args {
        state_dir: state_dir.ok_or_else(|| need("--state-dir"))?,
        tor_bin: tor_bin.ok_or_else(|| need("--tor-bin"))?,
        tor_blake3: tor_blake3.ok_or_else(|| need("--tor-blake3"))?,
        network_id: network_id.ok_or_else(|| need("--network-id"))?,
        socks_port: socks.ok_or_else(|| need("--socks-port"))?,
        service_port: service.ok_or_else(|| need("--service-port"))?,
        ui_port: ui.ok_or_else(|| need("--ui-port"))?,
        contacts,
        inbox,
        enable_anonymous: enable,
        ready_timeout: Duration::from_millis(ready_ms),
        require_bootstrap,
        bootstrap_timeout: Duration::from_millis(bootstrap_ms),
        signer,
        posts,
        withdraw,
        retirements,
        serve_retirements,
        write_locator,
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

/// One owner for everything that must be torn down: on *every* exit path,
/// normal or error, Tor is stopped first (so nothing keeps the network open
/// while workers wind down), then the workers are told to stop and joined.
#[derive(Default)]
struct Cleanup {
    tor: Option<Arc<Mutex<TorProcess>>>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(tor) = self.tor.take() {
            if let Ok(mut p) = tor.lock() {
                p.stop();
            }
        }
        self.shutdown.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    // The provider only remembers a loopback address; nothing is dialed or
    // started until the broker grants a read, and offline it never does.
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, args.socks_port));
    let provider = TorProvider::new(socks).map_err(|e| e.to_string())?;

    let node = Arc::new(
        AnonNode::new(
            args.network_id,
            args.state_dir.join("node"),
            provider,
            now_ms,
        )
        .map_err(|e| e.to_string())?,
    );
    for path in &args.contacts {
        let bytes = read_bundle(path)?;
        let bundle = LocatorBundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
        node.add_contact(&bundle)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    for path in &args.retirements {
        let bytes = read_public_file(path, MAX_RETIREMENT_BUNDLE_BYTES)?;
        let bundle = RetirementBundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
        node.add_retirement(bundle.manifest, &bundle.publisher_kel)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    // Optional operator-controlled inbox: contacts are verified and pinned
    // through AnonNode before they become usable. Retirement proofs follow
    // contacts, and neither input can open a network route without a grant.
    let mut inbox = match &args.inbox {
        Some(dir) => {
            let mut watcher =
                VerifiedInbox::open(dir).map_err(|e| format!("inbox {}: {e}", dir.display()))?;
            let counts = watcher
                .sync(&node)
                .map_err(|e| format!("inbox initial import: {e}"))?;
            if counts.rejected > 0 {
                eprintln!(
                    "mini-anon-node: {} inbox records rejected; they will be retried",
                    counts.rejected
                );
            }
            Some(watcher)
        }
        None => None,
    };
    // Publication is durable: approved objects and the approval log live in
    // the state directory, so a restart serves the same objects with the same
    // ids, and a withdrawn id stays withdrawn.
    let store = Arc::new(
        PublicationStore::open(&args.state_dir.join("published"))
            .map_err(|e| format!("publication store: {e}"))?,
    );
    for id in &args.withdraw {
        let id = mini_anon::ObjectId::parse(id).map_err(|e| format!("--withdraw {id}: {e}"))?;
        store.withdraw(&id).map_err(|e| e.to_string())?;
    }
    // Retirement proofs offered to readers: read at start, and again whenever
    // the node renews (so a freshly issued endorsement is picked up without a
    // restart).
    let served_retirements = Arc::new(load_served(&args.serve_retirements)?);
    // The signer is the only place keys exist in this process, and only the
    // publisher's. It is used by the two steps below and nothing else; the
    // node and the browser adapter never see it.
    let signer = match &args.signer {
        Some(path) => Some(Arc::new(
            SignerSlot::open(path).map_err(|e| format!("signer: {e}"))?,
        )),
        None => None,
    };
    if let Some(signer) = &signer {
        for text in &args.posts {
            let post = signer
                .compose_public_post(PublicPostRequest {
                    text: text.clone(),
                    timestamp_ms: now_ms(),
                })
                .map_err(|e| e.to_string())?;
            store.approve(&post).map_err(|e| e.to_string())?;
        }
    }
    let approved = store.load_approved().map_err(|e| e.to_string())?;
    let persona = match (&signer, approved.first()) {
        (Some(s), _) => Some(s.persona()),
        (None, Some(o)) => Some(o.author_human.clone()),
        (None, None) => None,
    };
    if let Some(persona) = &persona {
        let label = PersonaLabel::from_did(persona).map_err(|e| e.to_string())?;
        println!(
            "persona: {}",
            MininetLink {
                persona: label.clone(),
                object: None
            }
            .to_link()
        );
        for o in &approved {
            println!(
                "post: {}",
                MininetLink {
                    persona: label.clone(),
                    object: Some(o.id().clone())
                }
                .to_link()
            );
        }
        // The owner's explicit, durable approval list is exactly what is served.
        if !approved.is_empty() {
            node.replace_published(persona, approved, PUBLISH_TTL_MS)
                .map_err(|e| e.to_string())?;
        }
    }
    let ui = bind_avoiding(args.ui_port, args.socks_port)?;
    let ui_port = ui.local_addr().map_err(|e| e.to_string())?.port();

    // Only an explicit opt-in starts Tor, the hidden service and the public
    // listener. An offline node performs no network activity at all.
    let mut cleanup = Cleanup::default();
    let failure: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut renewal_endpoint: Option<OnionV3Endpoint> = None;
    if args.enable_anonymous {
        // Bind the public listener first so a requested port of 0 resolves to
        // the real port Tor must forward to, and so it is listening before
        // the onion service can be published.
        let service = bind_avoiding(args.service_port, args.socks_port)?;
        let service_port = service.local_addr().map_err(|e| e.to_string())?.port();
        let process = TorProcess::spawn(&TorConfig {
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
        // Owned by the cleanup guard from this moment: any later failure
        // stops it.
        let process = Arc::new(Mutex::new(process));
        cleanup.tor = Some(process.clone());
        process
            .lock()
            .map_err(|_| "tor handle poisoned".to_string())?
            .wait_ready(args.ready_timeout)
            .map_err(|e| format!("tor is not usable: {e}"))?;
        // A listening SOCKS port only shows Tor started. With
        // `--require-bootstrap` the node also waits for Tor to report that it
        // has bootstrapped, so "anonymous-only" is not announced before the
        // network is usable. (A hosted onion service being *reachable* is only
        // shown by a remote read; see the real-Tor rehearsal test.)
        if args.require_bootstrap {
            process
                .lock()
                .map_err(|_| "tor handle poisoned".to_string())?
                .wait_bootstrapped(args.bootstrap_timeout)
                .map_err(|e| format!("tor is not ready: {e}"))?;
            println!("tor: bootstrapped");
        }
        // The onion address is whatever Tor created: read it from the helper,
        // never from the command line, then let the owner's authority sign a
        // locator for it.
        if let (Some(authority), Some(path)) = (&signer, &args.write_locator) {
            let host = wait_hostname(
                &args.state_dir.join("tor/hidden-service/hostname"),
                args.ready_timeout,
            )?;
            let endpoint = OnionV3Endpoint::parse(host.trim(), 80)
                .map_err(|e| format!("tor produced an unusable onion address: {e}"))?;
            let now = now_ms();
            let bundle = renew_locator(
                authority.as_ref(),
                args.network_id,
                endpoint.clone(),
                path,
                now,
                PUBLISH_TTL_MS,
            )
            .map_err(|e| format!("{}: {e}", path.display()))?;
            // Offer the fresh locator and any retirement proofs to readers
            // through the public service, carried by the next published view.
            node.set_evidence(&bundle, &served_retirements)
                .map_err(|e| format!("evidence: {e}"))?;
            if let Some(persona) = &persona {
                if !store.approved_ids().map_err(|e| e.to_string())?.is_empty() {
                    refresh_approved(&node, &store, persona, PUBLISH_TTL_MS)
                        .map_err(|e| format!("publish: {e}"))?;
                }
            }
            renewal_endpoint = Some(endpoint);
            println!("locator: {}", path.display());
        }
        node.set_profile(NetworkProfile::AnonymousOnly);

        println!("service: {service_port}");
        {
            let (host, flag, failure, node) = (
                node.public_host(),
                cleanup.shutdown.clone(),
                failure.clone(),
                node.clone(),
            );
            cleanup.threads.push(std::thread::spawn(move || {
                // If the public service dies the onion service can no longer
                // answer, so the whole node stops instead of reporting a
                // profile it no longer has.
                if let Err(e) = serve_public(&service, &host, ReadBudget::default(), now_ms, &flag)
                {
                    if let Ok(mut f) = failure.lock() {
                        f.get_or_insert(format!("the public service failed: {e}"));
                    }
                    node.stop_all();
                }
            }));
        }
        // If Tor dies later the node stops rather than reporting a working
        // anonymous profile it no longer has.
        {
            let (process, flag, failure, node) = (
                process,
                cleanup.shutdown.clone(),
                failure.clone(),
                node.clone(),
            );
            cleanup.threads.push(std::thread::spawn(move || {
                while !flag.load(Ordering::SeqCst) {
                    let alive = process.lock().map(|mut p| p.is_running()).unwrap_or(false);
                    if !alive {
                        eprintln!("mini-anon-node: tor exited; stopping the node");
                        if let Ok(mut f) = failure.lock() {
                            f.get_or_insert("tor exited while the node was running".to_string());
                        }
                        node.stop_all();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }));
        }
    }

    // Withdrawals are applied while running: `mini-anon-owner withdraw` drops a
    // request file into STATE/withdrawals and this worker tombstones the object
    // in the durable journal and rebuilds the view without it, cutting any reply
    // still being sent from the old one. No key is involved, and it works while
    // the node is offline too.
    if let Some(persona) = &persona {
        let (node, shutdown, failure, store) = (
            node.clone(),
            cleanup.shutdown.clone(),
            failure.clone(),
            store.clone(),
        );
        let (dir, persona) = (withdrawal_dir(&args.state_dir), persona.clone());
        cleanup.threads.push(std::thread::spawn(move || {
            while !shutdown.load(Ordering::SeqCst) && !node.is_stopped() {
                if let Err(e) = apply_withdrawals(&dir, &node, &store, &persona, PUBLISH_TTL_MS) {
                    if let Ok(mut slot) = failure.lock() {
                        slot.get_or_insert(format!("withdrawal handling failed: {e}"));
                    }
                    node.stop_all();
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }));
    }

    // A public view expires after one day even if the Tor process remains
    // live. Renew approved bytes from the durable log, never from a cached
    // snapshot; with an online signer and an opted-in output file also issue
    // a new signed locator, using its durable monotonic sequence counter.
    // Renewal itself never dials a peer or discovers a contact.
    if args.enable_anonymous {
        if let Some(persona) = persona {
            let (node, shutdown, failure, store) = (
                node.clone(),
                cleanup.shutdown.clone(),
                failure.clone(),
                store.clone(),
            );
            let served_paths = args.serve_retirements.clone();
            let signer = signer.clone();
            let (network_id, locator_path, endpoint) = (
                args.network_id,
                args.write_locator.clone(),
                renewal_endpoint,
            );
            cleanup.threads.push(std::thread::spawn(move || {
                // Expiry is wall-clock time, so renewal is judged on the wall
                // clock too: a monotonic timer does not advance while the
                // machine sleeps, which would let a view and locator expire
                // unrenewed. A clock that moves backwards renews at once.
                let interval_ms = RENEW_INTERVAL.as_millis() as u64;
                let mut renewed_at = now_ms();
                let mut last_poll = std::time::Instant::now();
                let mut served = (*served_retirements).clone();
                while !shutdown.load(Ordering::SeqCst) && !node.is_stopped() {
                    // Follow the signer file: when the offline tool replaces
                    // a (possibly compromised) publisher, adopt the new one and
                    // renew at once, so the old publisher stops being the
                    // current signer and readers get a locator it did not sign.
                    let mut force = false;
                    if last_poll.elapsed() >= Duration::from_secs(2) {
                        last_poll = std::time::Instant::now();
                        if let Some(slot) = &signer {
                            match slot.reload_if_changed() {
                                Ok(SignerReload::Adopted) => {
                                    eprintln!("mini-anon-node: adopted a replaced signer");
                                    force = true;
                                }
                                Ok(SignerReload::Unchanged) => {}
                                Err(e) => eprintln!(
                                    "mini-anon-node: signer file refused ({e}); keeping the current signer"
                                ),
                            }
                        }
                    }
                    let now = now_ms();
                    if force || now < renewed_at || now - renewed_at >= interval_ms {
                        let outcome = (|| {
                            // New endorsements dropped into the served files
                            // are picked up now; an unreadable set keeps the
                            // last good one.
                            match load_served(&served_paths) {
                                Ok(list) => served = list,
                                Err(e) => eprintln!(
                                    "mini-anon-node: served retirements unchanged ({e})"
                                ),
                            }
                            // Renew the locator first so the refreshed view
                            // carries it.
                            if let (Some(authority), Some(path), Some(endpoint)) =
                                (&signer, &locator_path, &endpoint)
                            {
                                let bundle = renew_locator(
                                    authority.as_ref(),
                                    network_id,
                                    endpoint.clone(),
                                    path,
                                    now_ms(),
                                    PUBLISH_TTL_MS,
                                )?;
                                node.set_evidence(&bundle, &served)?;
                            }
                            refresh_approved(&node, &store, &persona, PUBLISH_TTL_MS)?;
                            Ok::<(), mini_anon::AnonError>(())
                        })();
                        if let Err(e) = outcome {
                            if let Ok(mut slot) = failure.lock() {
                                slot.get_or_insert(format!("anonymous renewal failed: {e}"));
                            }
                            node.stop_all();
                            return;
                        }
                        renewed_at = now_ms();
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }));
        }
    }

    // Poll the local handoff while the browser is running, including offline
    // mode. A damaged directory is a fatal operator/configuration failure;
    // individual malformed or stale records are rejected, not accepted.
    if let Some(mut watcher) = inbox.take() {
        let (node, shutdown, failure) = (node.clone(), cleanup.shutdown.clone(), failure.clone());
        cleanup.threads.push(std::thread::spawn(move || {
            let mut last_rejected = 0usize;
            while !shutdown.load(Ordering::SeqCst) && !node.is_stopped() {
                match watcher.sync(&node) {
                    Ok(counts) => {
                        if counts.rejected != last_rejected && counts.rejected > 0 {
                            eprintln!("mini-anon-node: {} inbox records rejected", counts.rejected);
                        }
                        last_rejected = counts.rejected;
                    }
                    Err(e) => {
                        if let Ok(mut slot) = failure.lock() {
                            slot.get_or_insert(format!("inbox scan failed: {e}"));
                        }
                        node.stop_all();
                        return;
                    }
                }
                for _ in 0..10 {
                    if shutdown.load(Ordering::SeqCst) || node.is_stopped() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }));
    }

    let adapter = Arc::new(Adapter::from_arc(node.clone(), ui_port).map_err(|e| e.to_string())?);
    let launch = adapter.launch_url(now_ms()).map_err(|e| e.to_string())?;
    println!("launch: {launch}");
    std::io::stdout().flush().map_err(|e| e.to_string())?;

    let result = serve_loopback(&ui, &adapter, now_ms, || node.is_stopped());
    // Tear everything down (Tor first) before reporting.
    drop(cleanup);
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
             --socks-port N --service-port N --ui-port N [--contact FILE]... [--signer FILE [--post TEXT]... [--write-locator FILE]] [--withdraw ID]... [--retirement FILE]... [--serve-retirement FILE]... [--inbox DIR] [--enable-anonymous] [--require-bootstrap [--tor-bootstrap-timeout-ms N]] [--tor-ready-timeout-ms N]\n\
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
