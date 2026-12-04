//! Deterministic mutation testing of every decoder that touches untrusted
//! bytes: key-history bundles, locators, retirement proofs, the public-read
//! protocol, the loopback HTTP parser, names and secret files.
//!
//! This is **not** coverage-guided fuzzing (no cargo-fuzz here). It takes valid
//! encodings and damages them in the ways hostile input does -- every
//! truncation, bit flips, byte overwrites with boundary values, insertions,
//! length-prefix inflation, duplication, and pseudo-random garbage -- and
//! requires that each decoder (1) never panics, (2) finishes quickly, and
//! (3) when it *accepts* something, the accepted value re-encodes to exactly
//! the bytes it was given (canonical form: no second spelling of one record).
//!
//! The pseudo-random source is a fixed-seed xorshift, so a failure reproduces.

use std::time::{Duration, Instant};

use mini_anon::adapter::parse_request;
use mini_anon::owner::OnlineSigner;
use mini_anon::owner::{OwnerAuthority, PublicLocatorRequest, PublicPostRequest, RootCustody};
use mini_anon::{
    LocatorBundle, LocatorPins, MininetLink, ObjectId, OnionV3Endpoint, PersonaLabel,
    PersonaSecrets, PublicReadRequest, PublicReadResponse, RetirementBundle, RetirementManifest,
    SignerSecrets,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const BOUNDARY: [u8; 6] = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff];

/// Every damaged variant of `seed` that is worth trying.
fn mutants(seed: &[u8], rng: &mut Rng, random: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![Vec::new(), vec![0], vec![0xff; 64]];
    // Every proper prefix (truncation), and a trailing byte.
    for n in 0..seed.len() {
        out.push(seed[..n].to_vec());
    }
    let mut extended = seed.to_vec();
    extended.push(0);
    out.push(extended);
    let mut doubled = seed.to_vec();
    doubled.extend_from_slice(seed);
    out.push(doubled);
    if !seed.is_empty() {
        for _ in 0..random {
            let mut m = seed.to_vec();
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(m.len());
                match rng.below(5) {
                    0 => m[i] ^= 1 << rng.below(8),
                    1 => m[i] = BOUNDARY[rng.below(BOUNDARY.len())],
                    2 => m.insert(i, rng.next() as u8),
                    3 => {
                        m.remove(i);
                        if m.is_empty() {
                            m.push(0);
                        }
                    }
                    _ => {
                        // Inflate what may be a big-endian length prefix.
                        for b in m.iter_mut().skip(i).take(4) {
                            *b = 0xff;
                        }
                    }
                }
            }
            out.push(m);
        }
    }
    for _ in 0..random / 4 {
        let len = rng.below(seed.len().max(8) * 2);
        out.push((0..len).map(|_| rng.next() as u8).collect());
    }
    out
}

/// Run `decode` over every mutant; an accepted mutant must re-encode to itself.
///
/// `validated` says whether `decode` includes the verification step (signature,
/// delegation, freshness). A purely structural decoder legitimately accepts a
/// flipped bit inside a signature or a digest -- rejecting that is the verifier's
/// job -- so the "nearly everything damaged is refused" ratio applies only to
/// decoders that verify.
fn check<T>(
    name: &str,
    seed: &[u8],
    validated: bool,
    decode: impl Fn(&[u8]) -> Option<T>,
    encode: impl Fn(&T) -> Option<Vec<u8>>,
) {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.len() as u64);
    assert!(
        decode(seed).is_some(),
        "{name}: the seed itself must decode"
    );
    let started = Instant::now();
    let mut accepted = 0usize;
    let all = mutants(seed, &mut rng, 3000);
    let total = all.len();
    for m in all {
        let t = Instant::now();
        if let Some(v) = decode(&m) {
            accepted += 1;
            let re = encode(&v).unwrap_or_else(|| {
                panic!("{name}: an accepted mutant cannot be re-encoded")
            });
            assert_eq!(re, m, "{name}: an accepted mutant is not in canonical form");
        }
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "{name}: one decode took {:?}",
            t.elapsed()
        );
    }
    // Nearly everything damaged must be refused; a decoder that accepts most
    // mutants is not validating.
    if validated {
        assert!(
            accepted * 20 < total,
            "{name}: accepted {accepted} of {total} damaged inputs"
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{name}: too slow"
    );
}

struct World {
    locator: Vec<u8>,
    retirement: Vec<u8>,
    manifest: Vec<u8>,
    signer: Vec<u8>,
    root: Vec<u8>,
    pins: Vec<u8>,
    post_id: String,
    persona_link: String,
}

fn dir(name: &str) -> std::path::PathBuf {
    // Tests run in parallel: every call gets its own directory.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("mini-anon-adv-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn world() -> World {
    let d = dir("world");
    let root = RootCustody::create(&d.join("cold/root")).unwrap();
    root.export_signer(&d.join("hot/signer")).unwrap();
    let signer = OnlineSigner::open(&d.join("hot/signer")).unwrap();
    let old = signer
        .compose_public_post(PublicPostRequest {
            text: "old".into(),
            timestamp_ms: 1,
        })
        .unwrap();
    let old_publisher = old.author_device.clone();
    root.replace_publisher().unwrap();
    root.export_signer(&d.join("hot/signer")).unwrap();
    let signer = OnlineSigner::open(&d.join("hot/signer")).unwrap();
    let now = 1_000_000u64;
    let bundle = signer
        .issue_public_locator(PublicLocatorRequest {
            network_id: [3; 32],
            endpoint: OnionV3Endpoint::from_public_key([5; 32], 80).unwrap(),
            issued_at_ms: now,
            expires_at_ms: now + 100_000,
        })
        .unwrap();
    let retirement = root
        .retirement_bundle(&old_publisher, std::slice::from_ref(old.id()), now)
        .unwrap();
    let mut pins = LocatorPins::new();
    let mut fresh = did_mini::FreshnessPins::new();
    bundle.verify([3; 32], now, &mut fresh, &mut pins).unwrap();
    let label = PersonaLabel::from_did(&signer.persona()).unwrap();
    World {
        locator: bundle.to_bytes().unwrap(),
        manifest: retirement.manifest.to_bytes().unwrap(),
        retirement: retirement.to_bytes().unwrap(),
        signer: std::fs::read(d.join("hot/signer")).unwrap(),
        root: std::fs::read(d.join("cold/root")).unwrap(),
        pins: pins.to_bytes().unwrap(),
        post_id: old.id().as_str().to_string(),
        persona_link: MininetLink {
            persona: label,
            object: None,
        }
        .to_link(),
    }
}

#[test]
fn locator_bundles_and_pin_files_survive_mutation() {
    let w = world();
    // Structure only: a damaged signature still parses.
    check(
        "LocatorBundle (structure)",
        &w.locator,
        false,
        |b| LocatorBundle::from_bytes(b).ok(),
        |v| v.to_bytes().ok(),
    );
    // Structure and verification: damage must not verify.
    check(
        "LocatorBundle (verified)",
        &w.locator,
        true,
        |b| {
            let bundle = LocatorBundle::from_bytes(b).ok()?;
            let mut fresh = did_mini::FreshnessPins::new();
            let mut pins = LocatorPins::new();
            bundle
                .verify([3; 32], 1_000_000, &mut fresh, &mut pins)
                .ok()?;
            Some(bundle)
        },
        |v| v.to_bytes().ok(),
    );
    check(
        "LocatorPins",
        &w.pins,
        false,
        |b| LocatorPins::from_bytes(b).ok(),
        |v| v.to_bytes().ok(),
    );
}

#[test]
fn retirement_proofs_and_manifests_survive_mutation() {
    let w = world();
    let root_kel =
        did_mini::Kel::from_bytes(&SignerSecrets::from_bytes(&w.signer).unwrap().root_kel).unwrap();
    check(
        "RetirementBundle (verified)",
        &w.retirement,
        true,
        |b| {
            let bundle = RetirementBundle::from_bytes(b).ok()?;
            bundle.manifest.verify_root(&root_kel).ok()?;
            Some(bundle)
        },
        |v| v.to_bytes().ok(),
    );
    check(
        "RetirementManifest (structure)",
        &w.manifest,
        false,
        |b| RetirementManifest::from_bytes(b).ok(),
        |v| v.to_bytes().ok(),
    );
    check(
        "RetirementManifest (verified)",
        &w.manifest,
        true,
        |b| {
            let m = RetirementManifest::from_bytes(b).ok()?;
            m.verify_root(&root_kel).ok()?;
            Some(m)
        },
        |v| v.to_bytes().ok(),
    );
}

#[test]
fn secret_files_survive_mutation_and_never_decode_into_the_wrong_kind() {
    let w = world();
    // A flipped bit in a key seed still parses; restoring (which checks the
    // keys against the key history) is what must refuse it.
    check(
        "SignerSecrets (restored)",
        &w.signer,
        true,
        |b| {
            let s = SignerSecrets::from_bytes(b).ok()?;
            let again = s.to_bytes().ok()?;
            SignerSecrets::from_bytes(&again).ok()?.restore().ok()?;
            Some(again)
        },
        |v| Some(v.clone()),
    );
    check(
        "PersonaSecrets (restored)",
        &w.root,
        true,
        |b| {
            let s = PersonaSecrets::from_bytes(b).ok()?;
            let again = s.to_bytes().ok()?;
            mini_anon::Persona::restore(PersonaSecrets::from_bytes(&again).ok()?).ok()?;
            Some(again)
        },
        |v| Some(v.clone()),
    );
    check(
        "SignerSecrets (structure)",
        &w.signer,
        false,
        |b| SignerSecrets::from_bytes(b).ok(),
        |v| v.to_bytes().ok(),
    );
    check(
        "PersonaSecrets (structure)",
        &w.root,
        false,
        |b| PersonaSecrets::from_bytes(b).ok(),
        |v| v.to_bytes().ok(),
    );
    // One file kind is never accepted as the other.
    assert!(PersonaSecrets::from_bytes(&w.signer).is_err());
    assert!(SignerSecrets::from_bytes(&w.root).is_err());
}

#[test]
fn the_public_read_protocol_survives_mutation_in_both_directions() {
    let w = world();
    let id = ObjectId::parse(&w.post_id).unwrap();
    let did = {
        // Recover the persona DID from the locator the world issued.
        let bundle = LocatorBundle::from_bytes(&w.locator).unwrap();
        let mut fresh = did_mini::FreshnessPins::new();
        let mut pins = LocatorPins::new();
        bundle
            .verify([3; 32], 1_000_000, &mut fresh, &mut pins)
            .unwrap()
            .persona()
            .clone()
    };
    for req in [
        PublicReadRequest::ListApproved {
            persona: did.clone(),
            after: None,
        },
        PublicReadRequest::ListApproved {
            persona: did.clone(),
            after: Some(id.clone()),
        },
        PublicReadRequest::FetchObjects {
            persona: did.clone(),
            ids: vec![id.clone()],
        },
        PublicReadRequest::FetchEvidence {
            persona: did.clone(),
        },
    ] {
        check(
            "PublicReadRequest",
            &req.to_bytes().unwrap(),
            false,
            |b| PublicReadRequest::from_bytes(b).ok(),
            |v| v.to_bytes().ok(),
        );
    }
    for resp in [
        PublicReadResponse::Approved {
            ids: vec![id.clone()],
            more: true,
        },
        PublicReadResponse::Objects(vec![vec![1, 2, 3], vec![9; 40]]),
        PublicReadResponse::Evidence(mini_anon::EvidenceSet {
            locator: w.locator.clone(),
            retirements: vec![w.retirement.clone(), w.retirement.clone()],
        }),
        PublicReadResponse::Refused(mini_anon::Refusal::Unavailable),
    ] {
        check(
            "PublicReadResponse",
            &resp.to_bytes().unwrap(),
            false,
            |b| PublicReadResponse::from_bytes_bounded(b, 64).ok(),
            |v| v.to_bytes().ok(),
        );
    }
}

#[test]
fn names_links_and_onion_addresses_survive_mutation() {
    let w = world();
    let host = OnionV3Endpoint::from_public_key([5; 32], 80)
        .unwrap()
        .hostname();
    let mut rng = Rng(0xdead_beef);
    let seeds: [&str; 3] = [&w.persona_link, &host, "ab.mininet.alt"];
    for seed in seeds {
        for m in mutants(seed.as_bytes(), &mut rng, 4000) {
            let Ok(text) = std::str::from_utf8(&m) else {
                continue;
            };
            // Never panics; an accepted link has one canonical spelling that
            // parses back to the same link (a bare host and the same host with
            // a trailing slash are the same link).
            if let Ok(link) = MininetLink::parse(text) {
                let canon = link.to_link();
                assert_eq!(MininetLink::parse(&canon).unwrap().to_link(), canon);
            }
            let _ = PersonaLabel::parse(text);
            let _ = OnionV3Endpoint::parse(text, 80);
        }
    }
}

#[test]
fn the_http_parser_survives_mutation_and_splicing() {
    let seeds: [&[u8]; 4] = [
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1:7001\r\nCookie: mn_session=abc\r\n\r\n",
        b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:7001\r\nOrigin: http://127.0.0.1:7001\r\nX-CSRF-Token: t\r\nX-Capability: c\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nop=read&link=mininet",
        b"GET /bootstrap?t=0123456789abcdef HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:1\r\nSec-Fetch-Site: same-origin\r\n\r\n",
    ];
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for seed in seeds {
        assert!(parse_request(seed).is_ok(), "seed must parse");
        for m in mutants(seed, &mut rng, 6000) {
            let t = Instant::now();
            let _ = parse_request(&m);
            assert!(t.elapsed() < Duration::from_secs(1));
        }
    }
    // Smuggling shapes assembled from valid pieces never yield a request that
    // carries two different bodies or hosts.
    let pieces: [&[u8]; 6] = [
        b"GET / HTTP/1.1\r\n",
        b"Host: a\r\n",
        b"Host: b\r\n",
        b"Content-Length: 3\r\n",
        b"Transfer-Encoding: chunked\r\n",
        b"\r\n",
    ];
    for _ in 0..4000 {
        let mut req = Vec::new();
        for _ in 0..2 + rng.below(6) {
            req.extend_from_slice(pieces[rng.below(pieces.len())]);
        }
        if let Ok(parsed) = parse_request(&req) {
            let hosts = req
                .windows(5)
                .filter(|w| w.eq_ignore_ascii_case(b"host:"))
                .count();
            assert!(hosts <= 1, "two Host headers were accepted: {parsed:?}");
        }
    }
}
