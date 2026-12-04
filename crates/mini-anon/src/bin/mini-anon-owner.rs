//! `mini-anon-owner` -- the **offline** persona-root tool.
//!
//! Holds the persona root secret, which the internet-facing `mini-anon-node`
//! never sees. Run it on a machine (or in a session) that is not running the
//! node, and carry only the public or publisher-level outputs across:
//!
//! * `create --root FILE --signer FILE` -- make a new persona and write the
//!   publisher-only signer file the node uses. Refuses to overwrite a root.
//! * `replace-publisher --root FILE --signer FILE` -- revoke the current
//!   publisher (for example after a suspected compromise), install a fresh
//!   one, and rewrite the signer file. The old device's keys are dropped.
//! * `retired --root FILE` -- list retired publisher ids.
//! * `withdraw --state-dir DIR --object ID` -- ask a *running* node to withdraw an
//!   approved object now (no root secret needed; it can only reduce disclosure).
//! * `endorse --root FILE --publisher DID --object ID... --out FILE` -- the
//!   root's signed endorsement of specific objects from a retired publisher,
//!   as a bundle readers load with `mini-anon-node --retirement`. Re-issue
//!   after a root key rotation.
//!
//! Key files are plaintext seeds in owner-only directories: a development
//! store, not a vault. No anonymity is claimed; unaudited.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mini_anon::owner::RootCustody;
use mini_anon::{MininetLink, ObjectId, PersonaLabel};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn absolute(path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{path}: {e}"))
}

struct Opts {
    root: Option<PathBuf>,
    signer: Option<PathBuf>,
    out: Option<PathBuf>,
    publisher: Option<String>,
    objects: Vec<String>,
    state_dir: Option<PathBuf>,
}

fn options(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        root: None,
        signer: None,
        out: None,
        publisher: None,
        objects: Vec::new(),
        state_dir: None,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().cloned().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--root" => o.root = Some(absolute(&value()?)?),
            "--signer" => o.signer = Some(absolute(&value()?)?),
            "--out" => o.out = Some(absolute(&value()?)?),
            "--publisher" => o.publisher = Some(value()?),
            "--object" => o.objects.push(value()?),
            "--state-dir" => o.state_dir = Some(absolute(&value()?)?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(o)
}

fn need<T>(v: Option<T>, name: &str) -> Result<T, String> {
    v.ok_or_else(|| format!("missing required option {name}"))
}

fn run(args: Vec<String>) -> Result<(), String> {
    let (cmd, rest) = args.split_first().ok_or("missing command")?;
    let o = options(rest)?;
    match cmd.as_str() {
        "create" => {
            let (root, signer) = (need(o.root, "--root")?, need(o.signer, "--signer")?);
            let custody = RootCustody::create(&root).map_err(|e| e.to_string())?;
            custody.export_signer(&signer).map_err(|e| e.to_string())?;
            let label = PersonaLabel::from_did(&custody.persona()).map_err(|e| e.to_string())?;
            println!(
                "persona: {}",
                MininetLink {
                    persona: label,
                    object: None
                }
                .to_link()
            );
            println!("root: {}", root.display());
            println!("signer: {}", signer.display());
        }
        "replace-publisher" => {
            let (root, signer) = (need(o.root, "--root")?, need(o.signer, "--signer")?);
            let custody = RootCustody::open(&root).map_err(|e| e.to_string())?;
            custody.replace_publisher().map_err(|e| e.to_string())?;
            custody.export_signer(&signer).map_err(|e| e.to_string())?;
            for did in custody.retired_publishers() {
                println!("retired: {}", did.as_str());
            }
            println!("signer: {}", signer.display());
        }
        "withdraw" => {
            let state = need(o.state_dir, "--state-dir")?;
            if o.objects.is_empty() {
                return Err("missing required option --object".into());
            }
            for s in &o.objects {
                let id = ObjectId::parse(s).map_err(|e| format!("{s}: {e}"))?;
                let path = mini_anon::request_withdrawal(&state, &id).map_err(|e| e.to_string())?;
                println!("requested: {}", path.display());
            }
        }
        "retired" => {
            let custody = RootCustody::open(&need(o.root, "--root")?).map_err(|e| e.to_string())?;
            for did in custody.retired_publishers() {
                println!("retired: {}", did.as_str());
            }
        }
        "endorse" => {
            let root = need(o.root, "--root")?;
            let out = need(o.out, "--out")?;
            let publisher = need(o.publisher, "--publisher")?;
            let publisher = mini_anon::Did::parse(&publisher).map_err(|e| e.to_string())?;
            let ids = o
                .objects
                .iter()
                .map(|s| ObjectId::parse(s).map_err(|e| format!("{s}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            let custody = RootCustody::open(&root).map_err(|e| e.to_string())?;
            let bundle = custody
                .retirement_bundle(&publisher, &ids, now_ms())
                .map_err(|e| e.to_string())?;
            let bytes = bundle.to_bytes().map_err(|e| e.to_string())?;
            write_public_file(&out, &bytes)?;
            println!("endorsement: {}", out.display());
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

fn write_public_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "mini-anon-owner create --root FILE --signer FILE\n\
             mini-anon-owner replace-publisher --root FILE --signer FILE\n\
             mini-anon-owner retired --root FILE\n\
             mini-anon-owner withdraw --state-dir DIR --object ID...\n\
             mini-anon-owner endorse --root FILE --publisher DID --object ID... --out FILE\n\
             Offline persona-root tool. Plaintext key files; no anonymity claimed; unaudited."
        );
        return;
    }
    if let Err(e) = run(args) {
        eprintln!("mini-anon-owner: {e}");
        std::process::exit(2);
    }
}
