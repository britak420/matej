//! `mini release ...` — publish, attest, and verify governed releases.
//! Thin wrapper over `mini_forge::release`/`attest`/`verify_governed_release`,
//! matching `crate::repo`'s existing pattern of collapsing a multi-object
//! sequence (here: publish the artifact via `mini_media`, then create the
//! release object) into one command.

use std::path::Path;

use mini_forge::{
    attest, list_releases, release, verify_governed_release, ReleasePolicy, VerifiedRelease,
    ADOPTION_MIN_ATTESTATIONS, ADOPTION_MIN_TIMELOCK_MS,
};
use mini_media::assemble;
use mini_objects::ObjectId;

use crate::error::{CliError, Result};
use crate::json::{CommandResult, JsonValue};
use crate::project as project_alias;
use crate::sequence;
use crate::store::open_store;

fn parse_hex32(s: &str, field: &str) -> Result<[u8; 32]> {
    if s.len() != 64 {
        return Err(CliError::Usage(format!(
            "{field} must be 64 hex characters (32 bytes), got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let byte_str = std::str::from_utf8(chunk).map_err(|_| bad_hex(field))?;
        out[i] = u8::from_str_radix(byte_str, 16).map_err(|_| bad_hex(field))?;
    }
    Ok(out)
}

fn bad_hex(field: &str) -> CliError {
    CliError::Usage(format!("{field} is not valid hex"))
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `mini release create <project> --branch <b> --version <v> --commit
/// <id> --artifact <path> --recipe-digest <hex>`
#[allow(clippy::too_many_arguments)]
pub fn create(
    home: &Path,
    store_path: &Path,
    project_ref: &str,
    branch: &str,
    version: &str,
    commit_ref: &str,
    artifact_path: &Path,
    recipe_digest_hex: &str,
) -> Result<CommandResult> {
    let identity = crate::identity::load_or_init(home)?;
    let mut store = open_store(store_path)?;
    let human = identity.human_did();

    let project_id = project_alias::resolve(home, project_ref)?;
    let commit_id = ObjectId::parse(commit_ref).map_err(|e| CliError::Object(e.to_string()))?;
    let bytes = std::fs::read(artifact_path).map_err(|e| CliError::Io(e.to_string()))?;
    let recipe_digest = parse_hex32(recipe_digest_hex, "--recipe-digest")?;

    let seq = sequence::next(home, store_path)?;
    let manifest = mini_media::publish_media(
        &mut store,
        &human,
        &identity.device,
        "application/octet-stream",
        &bytes,
        sequence::now_ms(),
        seq,
    )
    .map_err(|e| CliError::Media(e.to_string()))?;

    let seq = sequence::next(home, store_path)?;
    let obj = release(
        &mut store,
        &human,
        &identity.device,
        version,
        &project_id,
        branch,
        &commit_id,
        &manifest.id,
        manifest.digest,
        recipe_digest,
        sequence::now_ms(),
        seq,
    )
    .map_err(|e| CliError::Forge(e.to_string()))?;

    Ok(CommandResult::new(format!(
        "release {version:?} created: {}",
        obj.id().as_str()
    ))
    .field("release_id", JsonValue::str(obj.id().as_str()))
    .field("version", JsonValue::str(version))
    .field("artifact_digest", JsonValue::str(hex(&manifest.digest))))
}

/// `mini release attest <release-id> --artifact-digest <hex>`
pub fn attest_release(
    home: &Path,
    store_path: &Path,
    release_ref: &str,
    artifact_digest_hex: &str,
) -> Result<CommandResult> {
    let identity = crate::identity::load_or_init(home)?;
    let mut store = open_store(store_path)?;
    let release_id = ObjectId::parse(release_ref).map_err(|e| CliError::Object(e.to_string()))?;
    let digest = parse_hex32(artifact_digest_hex, "--artifact-digest")?;

    let seq = sequence::next(home, store_path)?;
    let obj = attest(
        &mut store,
        &identity.human_did(),
        &identity.device,
        &release_id,
        digest,
        sequence::now_ms(),
        seq,
    )
    .map_err(|e| CliError::Forge(e.to_string()))?;

    Ok(
        CommandResult::new(format!("attestation recorded: {}", obj.id().as_str()))
            .field("attestation_id", JsonValue::str(obj.id().as_str()))
            .field("release_id", JsonValue::str(release_id.as_str())),
    )
}

/// Shared core of `mini release verify` and `mini installer stage`: neither
/// re-derives governance/attestation/timelock trust from a bare release id
/// alone -- both go through the same real `verify_governed_release` check
/// and get back the same [`VerifiedRelease`].
#[allow(clippy::too_many_arguments)]
pub fn verified_release(
    home: &Path,
    store_path: &Path,
    release_ref: &str,
    project_ref: &str,
    branch: &str,
    min_attestations: Option<u32>,
    timelock_ms: Option<u64>,
    now_ms: Option<u64>,
) -> Result<VerifiedRelease> {
    let identity = crate::identity::load_or_init(home)?;
    let store = open_store(store_path)?;
    let oracle = crate::store::build_oracle(home, &identity)?;

    let release_id = ObjectId::parse(release_ref).map_err(|e| CliError::Object(e.to_string()))?;
    let project_id = project_alias::resolve(home, project_ref)?;
    let policy = ReleasePolicy {
        min_attestations: min_attestations.unwrap_or(ADOPTION_MIN_ATTESTATIONS),
        timelock_ms: timelock_ms.unwrap_or(ADOPTION_MIN_TIMELOCK_MS),
        now_ms: now_ms.unwrap_or_else(sequence::now_ms),
    };

    verify_governed_release(&store, &oracle, &release_id, &project_id, branch, &policy)
        .map_err(|e| CliError::Forge(e.to_string()))
}

/// `mini release verify <release-id> <project> --branch <b>
/// [--min-attestations N] [--timelock-ms N] [--now-ms N]`
#[allow(clippy::too_many_arguments)]
pub fn verify(
    home: &Path,
    store_path: &Path,
    release_ref: &str,
    project_ref: &str,
    branch: &str,
    min_attestations: Option<u32>,
    timelock_ms: Option<u64>,
    now_ms: Option<u64>,
) -> Result<CommandResult> {
    let verified = verified_release(
        home,
        store_path,
        release_ref,
        project_ref,
        branch,
        min_attestations,
        timelock_ms,
        now_ms,
    )?;

    Ok(CommandResult::new(format!(
        "verified: release {} version {:?}, {} independent attester(s), artifact digest {}",
        verified.id.as_str(),
        verified.version,
        verified.attesters,
        hex(&verified.artifact.digest)
    ))
    .field("release_id", JsonValue::str(verified.id.as_str()))
    .field("version", JsonValue::str(&verified.version))
    .field("attesters", JsonValue::num(verified.attesters as u64))
    .field(
        "artifact_digest",
        JsonValue::str(hex(&verified.artifact.digest)),
    ))
}

/// `mini release fetch <release-id> <project> --branch <b> --output <path>`.
///
/// Fetch is deliberately adoption-safe: it runs the complete governed release
/// verification first, then assembles the content-addressed artifact and
/// creates the destination file without overwriting an existing path.
#[allow(clippy::too_many_arguments)]
pub fn fetch(
    home: &Path,
    store_path: &Path,
    release_ref: &str,
    project_ref: &str,
    branch: &str,
    output: &Path,
    min_attestations: Option<u32>,
    timelock_ms: Option<u64>,
    now_ms: Option<u64>,
) -> Result<CommandResult> {
    let verified = verified_release(
        home,
        store_path,
        release_ref,
        project_ref,
        branch,
        min_attestations,
        timelock_ms,
        now_ms,
    )?;
    let store = open_store(store_path)?;
    let bytes = assemble(&store, &verified.artifact).map_err(|e| CliError::Media(e.to_string()))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|e| CliError::Io(e.to_string()))?;
    use std::io::Write;
    file.write_all(&bytes)
        .map_err(|e| CliError::Io(e.to_string()))?;

    Ok(CommandResult::new(format!(
        "verified release {} fetched to {}",
        verified.id.as_str(),
        output.display()
    ))
    .field("release_id", JsonValue::str(verified.id.as_str()))
    .field(
        "output",
        JsonValue::str(output.to_string_lossy().into_owned()),
    )
    .field("bytes", JsonValue::num(bytes.len() as u64))
    .field(
        "artifact_digest",
        JsonValue::str(hex(&verified.artifact.digest)),
    ))
}

/// `mini release retrieve <release-id> <project> --branch <b> --peer
/// <host:port> [--peer <host:port> ...] [--accept-union] --output <path>`.
///
/// Retrieval is intentionally two-phase: a peer transfers one bounded,
/// content-addressed evidence closure, then this device runs the same
/// governed verification as local fetch before creating the output file.
/// Nothing is activated and an existing output is never overwritten.
///
/// One peer cannot prove the governance history it served is complete (a
/// responder can withhold a later chain entry or one side of a fork). Giving
/// `--peer` more than once asks each peer for the same release and compares
/// what each served (D-0562, #435): if every peer served the same closure the
/// result is `corroborated`; if any served less than another, the command
/// fails closed and names the short peer unless `--accept-union` is given, in
/// which case governed verification runs on the union. A single peer is
/// reported as `single-peer-unverified`, never as complete.
#[allow(clippy::too_many_arguments)]
pub fn retrieve(
    home: &Path,
    store_path: &Path,
    release_ref: &str,
    project_ref: &str,
    branch: &str,
    peers: &[String],
    accept_union: bool,
    output: &Path,
    min_attestations: Option<u32>,
    timelock_ms: Option<u64>,
    now_ms: Option<u64>,
) -> Result<CommandResult> {
    use crate::corroboration::{assess, Completeness, PeerClosure};

    if peers.is_empty() {
        return Err(CliError::Usage("--peer required".to_string()));
    }
    // A repeated endpoint is one source consulted twice. Refuse it rather than
    // let it look like corroboration. (Two different spellings of the same
    // host cannot be detected here; choosing independent peers is the owner's
    // responsibility, see D-0562.)
    let mut seen = std::collections::HashSet::new();
    for peer in peers {
        if !seen.insert(peer.trim()) {
            return Err(CliError::Usage(format!(
                "--peer {peer} is given more than once; corroboration needs distinct peers"
            )));
        }
    }
    let release_id = ObjectId::parse(release_ref).map_err(|e| CliError::Object(e.to_string()))?;
    let mut closures = Vec::with_capacity(peers.len());
    let mut received = 0usize;
    let mut accepted = 0usize;
    for peer in peers {
        // Every object from every peer is verified before it is stored, so a
        // later failure or disagreement never leaves unverified data behind.
        let transfer = crate::sync::retrieve_release(home, store_path, peer, &release_id)?;
        received += transfer.report.ingest.received;
        accepted += transfer.report.ingest.accepted;
        closures.push(PeerClosure {
            peer: peer.clone(),
            closure: transfer.closure,
        });
    }
    let completeness = assess(&closures);
    let union_objects = closures
        .iter()
        .flat_map(|c| c.closure.iter())
        .collect::<std::collections::HashSet<_>>()
        .len();
    let withheld: Vec<String> = match &completeness {
        Completeness::Disagree(shortfalls) => shortfalls
            .iter()
            .map(|s| {
                format!(
                    "{} lacked {} of {} objects",
                    s.peer, s.missing, union_objects
                )
            })
            .collect(),
        _ => Vec::new(),
    };
    if !withheld.is_empty() && !accept_union {
        return Err(CliError::Sync(format!(
            "peers disagree about the release closure ({}). Verified objects from every peer \
             are kept in the store, but no output was written. Either retrieve from the peers \
             individually, or re-run with --accept-union to run governed verification on the \
             union. Agreement is a completeness signal, not a proof",
            withheld.join("; ")
        )));
    }
    let verified = verified_release(
        home,
        store_path,
        release_ref,
        project_ref,
        branch,
        min_attestations,
        timelock_ms,
        now_ms,
    )?;
    let store = open_store(store_path)?;
    let bytes = assemble(&store, &verified.artifact).map_err(|e| CliError::Media(e.to_string()))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|e| CliError::Io(e.to_string()))?;
    use std::io::Write;
    file.write_all(&bytes)
        .map_err(|e| CliError::Io(e.to_string()))?;

    Ok(CommandResult::new(format!(
        "verified release {} retrieved from {} to {} ({})",
        verified.id.as_str(),
        peers.join(", "),
        output.display(),
        match (&completeness, accept_union) {
            (Completeness::SinglePeerUnverified, _) =>
                "one peer: completeness of the governance history is not verified".to_string(),
            (Completeness::Corroborated, _) =>
                format!("{} peers served the same closure", peers.len()),
            (Completeness::Disagree(_), _) =>
                format!("peers disagreed, union accepted: {}", withheld.join("; ")),
        }
    ))
    .field("release_id", JsonValue::str(verified.id.as_str()))
    .field("peer", JsonValue::str(&peers[0]))
    .field("peers", JsonValue::strs(peers.iter().cloned()))
    .field("peers_queried", JsonValue::num(peers.len() as u64))
    .field("completeness", JsonValue::str(completeness.label()))
    .field("withheld", JsonValue::strs(withheld.iter().cloned()))
    .field("selected_objects", JsonValue::num(union_objects as u64))
    .field("received_objects", JsonValue::num(received as u64))
    .field("accepted_objects", JsonValue::num(accepted as u64))
    .field(
        "output",
        JsonValue::str(output.to_string_lossy().into_owned()),
    )
    .field("bytes", JsonValue::num(bytes.len() as u64))
    .field(
        "artifact_digest",
        JsonValue::str(hex(&verified.artifact.digest)),
    ))
}

/// `mini release serve --addr <host:port>` — serve exactly one native release
/// retrieval request, then exit. This is a user-invoked peer service, not a
/// daemon, automatic update channel, or canonical authority.
pub fn serve(store_path: &Path, addr: &str) -> Result<CommandResult> {
    let report = crate::sync::serve_release(store_path, addr)?;
    Ok(CommandResult::new(format!(
        "served release {} to {} ({} selected objects)",
        report.release_id, report.peer, report.selected
    ))
    .field("release_id", JsonValue::str(report.release_id))
    .field("peer", JsonValue::str(report.peer))
    .field("selected_objects", JsonValue::num(report.selected as u64)))
}

/// `mini release list <project> --branch <b>` -- the transparency log is
/// the object store itself (D-0070); this just prints it.
pub fn list(
    home: &Path,
    store_path: &Path,
    project_ref: &str,
    branch: &str,
) -> Result<CommandResult> {
    let store = open_store(store_path)?;
    let project_id = project_alias::resolve(home, project_ref)?;
    let releases =
        list_releases(&store, &project_id, branch).map_err(|e| CliError::Forge(e.to_string()))?;
    let ids: Vec<String> = releases
        .iter()
        .map(|o| o.id().as_str().to_string())
        .collect();
    let human = if releases.is_empty() {
        format!("no releases recorded for {project_ref:?} / {branch}")
    } else {
        let mut out = String::new();
        for id in &ids {
            out.push_str(&format!("{id}\n"));
        }
        out
    };
    Ok(CommandResult::new(human).field("release_ids", JsonValue::strs(ids)))
}
