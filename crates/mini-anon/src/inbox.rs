//! Owner-controlled, bounded local import of public locator and retirement bundles.
//!
//! Beta readers may receive a new signed locator or a root-signed retirement
//! endorsement while the node is running. This directory is an **out-of-band**
//! handoff, not network discovery: it does not dial peers, perform DNS, or
//! introduce a route around the broker.
//!
//! Files ending in ".contact" are locator bundles; files ending in
//! ".retirement" are retirement bundles. Contacts are processed first so a
//! retirement file may arrive in the same scan. Only fully verified records
//! become usable. Files which failed verification are retried on the next scan,
//! allowing an endorsement to follow an updated contact. Successful identical
//! inputs are skipped. The node's rollback/KEL pins remain authoritative.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use mini_crypto::HashAlgorithm;

use crate::{
    AnonError, AnonNode, AnonymousConnector, LocatorBundle, Result, RetirementBundle,
    MAX_BUNDLE_BYTES, MAX_RETIREMENT_BUNDLE_BYTES,
};

/// Hard ceiling on recognized files per scan, so an input directory cannot
/// cause unbounded work during startup or while the node is online.
pub const MAX_INBOX_FILES: usize = 128;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InboxStats {
    pub contacts: usize,
    pub retirements: usize,
    pub rejected: usize,
}

/// A local directory explicitly opted into by the operator. Nothing is
/// imported from the browser, public service, or arbitrary remote responses.
#[derive(Debug)]
pub struct VerifiedInbox {
    dir: PathBuf,
    accepted: BTreeMap<PathBuf, [u8; 32]>,
    /// Inputs that failed verification: the digest and the scan at which to
    /// look at that exact content again. Unchanged content is not re-verified
    /// every scan (that is repeated hostile-input CPU), but is retried after a
    /// delay so a retirement that arrived before its contact can still land.
    rejected: BTreeMap<PathBuf, ([u8; 32], u64)>,
    scan: u64,
}

/// Scans to wait before re-verifying content that was rejected.
pub const REJECTED_RETRY_SCANS: u64 = 12;

fn check_directory(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return Err(AnonError::CapabilityDenied);
    }
    Ok(())
}

#[cfg(unix)]
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn private_dir(_path: &Path) -> Result<()> {
    Ok(())
}

/// An existing directory the operator pointed us at is **not** ours to
/// re-permission (it could be a home directory). It is accepted only if nobody
/// but its owner can write to it, since anyone who can write here can feed the
/// node contacts.
#[cfg(unix)]
fn require_not_shared_writable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata(path)?.permissions().mode() & 0o022 != 0 {
        return Err(AnonError::CapabilityDenied);
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_not_shared_writable(_path: &Path) -> Result<()> {
    Ok(())
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(AnonError::CapabilityDenied);
    }
    if meta.len() > limit as u64 {
        return Err(AnonError::LimitExceeded);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(AnonError::LimitExceeded);
    }
    Ok(bytes)
}

impl VerifiedInbox {
    /// Create (or open) the local inbox. The caller must pass an absolute path
    /// and keep write access restricted to trusted local operator workflows.
    pub fn open(dir: &Path) -> Result<Self> {
        if !dir.is_absolute() {
            return Err(AnonError::Malformed);
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if !meta.file_type().is_dir() || meta.file_type().is_symlink() => {
                return Err(AnonError::CapabilityDenied);
            }
            Ok(_) => require_not_shared_writable(dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                mini_durable::create_dir_all(dir)?;
                private_dir(dir)?;
            }
            Err(e) => return Err(e.into()),
        }
        check_directory(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            accepted: BTreeMap::new(),
            rejected: BTreeMap::new(),
            scan: 0,
        })
    }

    /// Check only recognized regular files. Import authentic key histories
    /// through the node's durable evidence transaction; never bypass it.
    ///
    /// An invalid file is counted as rejected, not treated as an empty record,
    /// and is retried in later scans. A directory-level I/O failure is fatal
    /// (the caller should not silently claim its inbox is healthy).
    pub fn sync<C: AnonymousConnector>(&mut self, node: &AnonNode<C>) -> Result<InboxStats> {
        check_directory(&self.dir)?;
        self.scan += 1;
        let mut contacts = Vec::new();
        let mut retirements = Vec::new();
        let mut scanned = 0usize;
        for entry in std::fs::read_dir(&self.dir)? {
            scanned += 1;
            if scanned > MAX_INBOX_FILES {
                return Err(AnonError::LimitExceeded);
            }
            let path = entry?.path();
            match path.extension().and_then(|e| e.to_str()) {
                Some("contact") => contacts.push(path),
                Some("retirement") => retirements.push(path),
                _ => continue, // includes temporary files still being written
            }
        }
        contacts.sort();
        retirements.sort();
        let mut stats = InboxStats::default();
        for (paths, retirement) in [(&contacts, false), (&retirements, true)] {
            for path in paths {
                let max = if retirement {
                    MAX_RETIREMENT_BUNDLE_BYTES
                } else {
                    MAX_BUNDLE_BYTES
                };
                let bytes = match read_bounded(path, max) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        stats.rejected += 1;
                        continue;
                    }
                };
                let digest = HashAlgorithm::Blake3.digest(&bytes);
                if self.accepted.get(path) == Some(&digest) {
                    continue;
                }
                if let Some((seen, retry_at)) = self.rejected.get(path) {
                    if *seen == digest && self.scan < *retry_at {
                        stats.rejected += 1;
                        continue;
                    }
                }
                let imported = if retirement {
                    RetirementBundle::from_bytes(&bytes).and_then(|bundle| {
                        node.add_retirement(bundle.manifest, &bundle.publisher_kel)
                    })
                } else {
                    LocatorBundle::from_bytes(&bytes).and_then(|bundle| node.add_contact(&bundle))
                };
                if imported.is_ok() {
                    self.rejected.remove(path);
                    self.accepted.insert(path.clone(), digest);
                    if retirement {
                        stats.retirements += 1;
                    } else {
                        stats.contacts += 1;
                    }
                } else {
                    stats.rejected += 1;
                    self.rejected
                        .insert(path.clone(), (digest, self.scan + REJECTED_RETRY_SCANS));
                }
            }
        }
        // A removed file can later return with identical bytes; importing it
        // again is harmless, and keeps the cache bounded to the live entries.
        let live = |path: &PathBuf| contacts.contains(path) || retirements.contains(path);
        self.accepted.retain(|path, _| live(path));
        self.rejected.retain(|path, _| live(path));
        Ok(stats)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use did_mini::{Capabilities, Controller};

    use super::*;
    use crate::locator::{ServiceLocatorV1, ServiceRole};
    use crate::profile::{AnonymousReadSession, NetworkBroker, RouteGrant};
    use crate::{OnionV3Endpoint, VerifiedServiceLocator};

    const NET: [u8; 32] = [8; 32];
    const NOW: u64 = 1_000_000;
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn clock() -> u64 {
        NOW
    }
    fn dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mini-anon-inbox-{name}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ))
    }

    struct NoNetwork;
    impl AnonymousConnector for NoNetwork {
        fn connect_public(
            &self,
            _broker: &NetworkBroker,
            _grant: &RouteGrant,
            _locator: &VerifiedServiceLocator,
            _now_ms: u64,
        ) -> Result<AnonymousReadSession> {
            Err(AnonError::ProfileDenied)
        }
    }

    fn contact(seq: u64) -> LocatorBundle {
        let mut root = Controller::incept_single_from_seeds(&[11; 32], &[12; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&root.did(), &[13; 32], &[14; 32]).unwrap();
        root.delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let endpoint = OnionV3Endpoint::from_public_key([15; 32], 80).unwrap();
        let record = ServiceLocatorV1::issue(
            NET,
            &root.did(),
            &delegate,
            ServiceRole::PublicRead,
            1,
            endpoint,
            seq,
            NOW - 100,
            NOW + 100_000,
        )
        .unwrap();
        LocatorBundle::new(&record, &root.kel(), &delegate.kel()).unwrap()
    }

    #[test]
    fn imports_durable_contacts_while_running_and_refuses_a_rollback() {
        let state = dir("contacts");
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        let file = state.join("inbox/a.contact");
        std::fs::write(&file, contact(1).to_bytes().unwrap()).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().contacts, 1);
        assert_eq!(node.contact_count(), 1);
        assert_eq!(inbox.sync(&node).unwrap().contacts, 0);
        std::fs::write(&file, contact(2).to_bytes().unwrap()).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().contacts, 1);
        std::fs::write(&file, contact(1).to_bytes().unwrap()).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().rejected, 1);
        assert_eq!(node.contact_count(), 1);
        drop(node);
        // New process, fresh cache: the durable pin still rejects seq 1.
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().rejected, 1);
        std::fs::write(&file, contact(3).to_bytes().unwrap()).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().contacts, 1);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn imports_retirement_proof_after_current_contact_in_the_same_scan() {
        use mini_objects::{ObjectBuilder, ObjectType, Payload};

        let state = dir("retirement");
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut persona = crate::Persona::create().unwrap();
        let original = persona.publisher_kel().unwrap();
        let old_post = ObjectBuilder::new(ObjectType::POST)
            .timestamp_ms(NOW)
            .payload(Payload::Public(b"old content".to_vec()))
            .sign(&persona.did(), persona.publisher().unwrap())
            .unwrap();
        persona.revoke_publisher().unwrap();
        persona.replace_publisher().unwrap();
        let record = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            persona.publisher().unwrap(),
            ServiceRole::PublicRead,
            1,
            OnionV3Endpoint::from_public_key([20; 32], 80).unwrap(),
            1,
            NOW - 100,
            NOW + 100_000,
        )
        .unwrap();
        let locator = LocatorBundle::new(
            &record,
            &persona.root_kel(),
            &persona.publisher_kel().unwrap(),
        )
        .unwrap();
        let retired = persona
            .retirement_bundle(&original.did(), &[old_post.id().clone()], NOW)
            .unwrap();

        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        // Alphabetical filename order is intentionally inverted. Contacts
        // must always be verified before retirement endorsements.
        std::fs::write(state.join("inbox/z.contact"), locator.to_bytes().unwrap()).unwrap();
        std::fs::write(
            state.join("inbox/a.retirement"),
            retired.to_bytes().unwrap(),
        )
        .unwrap();
        let stats = inbox.sync(&node).unwrap();
        assert_eq!(stats.contacts, 1);
        assert_eq!(stats.retirements, 1);
        assert_eq!(stats.rejected, 0);
        assert_eq!(inbox.sync(&node).unwrap().contacts, 0);
        drop(node);
        // Historical proofs are deliberately reloaded from operator files on
        // restart; only key and locator freshness pins are independently durable.
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        let stats = inbox.sync(&node).unwrap();
        assert_eq!(stats.contacts, 1);
        assert_eq!(stats.retirements, 1);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn unchanged_rejected_content_is_not_reverified_every_scan_but_lands_after_the_delay() {
        use mini_objects::{ObjectBuilder, ObjectType, Payload};

        let state = dir("backoff");
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut persona = crate::Persona::create().unwrap();
        let original = persona.publisher_kel().unwrap();
        let old_post = ObjectBuilder::new(ObjectType::POST)
            .timestamp_ms(NOW)
            .payload(Payload::Public(b"old".to_vec()))
            .sign(&persona.did(), persona.publisher().unwrap())
            .unwrap();
        persona.revoke_publisher().unwrap();
        persona.replace_publisher().unwrap();
        let record = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            persona.publisher().unwrap(),
            ServiceRole::PublicRead,
            1,
            OnionV3Endpoint::from_public_key([21; 32], 80).unwrap(),
            1,
            NOW - 100,
            NOW + 100_000,
        )
        .unwrap();
        let locator = LocatorBundle::new(
            &record,
            &persona.root_kel(),
            &persona.publisher_kel().unwrap(),
        )
        .unwrap();
        let retired = persona
            .retirement_bundle(&original.did(), &[old_post.id().clone()], NOW)
            .unwrap();

        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        // The endorsement arrives *before* its contact: rejected, once.
        std::fs::write(
            state.join("inbox/a.retirement"),
            retired.to_bytes().unwrap(),
        )
        .unwrap();
        assert_eq!(inbox.sync(&node).unwrap().rejected, 1);
        // The contact now arrives and lands at once, but the endorsement
        // (identical bytes, rejected a moment ago) is not re-verified yet.
        std::fs::write(state.join("inbox/z.contact"), locator.to_bytes().unwrap()).unwrap();
        let stats = inbox.sync(&node).unwrap();
        assert_eq!((stats.contacts, stats.retirements), (1, 0));
        // After the retry delay it is looked at again and imported.
        let mut landed = 0;
        for _ in 0..REJECTED_RETRY_SCANS {
            landed += inbox.sync(&node).unwrap().retirements;
        }
        assert_eq!(landed, 1, "the endorsement must land after the delay");
        // Replacing the file's content is judged immediately, not delayed.
        std::fs::write(state.join("inbox/b.retirement"), b"junk").unwrap();
        assert_eq!(inbox.sync(&node).unwrap().rejected, 1);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn an_existing_directory_is_never_repermissioned_and_a_shared_writable_one_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let state = dir("perms");
        std::fs::create_dir_all(&state).unwrap();
        // Pre-existing, owner-write-only: accepted, permissions untouched
        // (we must not chmod a directory we did not create, such as a home).
        let mine = state.join("existing");
        std::fs::create_dir(&mine).unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o755)).unwrap();
        VerifiedInbox::open(&mine).unwrap();
        assert_eq!(
            std::fs::metadata(&mine).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // Writable by group or others: anyone there could feed contacts.
        for mode in [0o775, 0o777, 0o757] {
            let shared = state.join(format!("shared{mode:o}"));
            std::fs::create_dir(&shared).unwrap();
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                VerifiedInbox::open(&shared).unwrap_err(),
                AnonError::CapabilityDenied,
                "{mode:o}"
            );
        }
        // A directory we create ourselves is private.
        let fresh = state.join("fresh");
        VerifiedInbox::open(&fresh).unwrap();
        assert_eq!(
            std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn oversized_and_noncanonical_inputs_never_create_contacts() {
        let state = dir("bounds");
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        std::fs::write(state.join("inbox/garbage.contact"), b"bad").unwrap();
        let big = std::fs::File::create(state.join("inbox/big.contact")).unwrap();
        big.set_len((MAX_BUNDLE_BYTES + 1) as u64).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().rejected, 2);
        assert_eq!(node.contact_count(), 0);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    #[cfg(unix)]
    fn a_symlink_is_not_accepted_as_an_inbox_file_or_directory() {
        use std::os::unix::fs::symlink;
        let state = dir("link");
        std::fs::create_dir_all(&state).unwrap();
        symlink(&state, state.join("alias")).unwrap();
        assert!(VerifiedInbox::open(&state.join("alias")).is_err());
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        std::fs::write(state.join("valid"), contact(1).to_bytes().unwrap()).unwrap();
        symlink(state.join("valid"), state.join("inbox/link.contact")).unwrap();
        assert_eq!(inbox.sync(&node).unwrap().rejected, 1);
        assert_eq!(node.contact_count(), 0);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn excessive_unrecognized_files_are_bounded_too() {
        let state = dir("unknown");
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        for n in 0..=MAX_INBOX_FILES {
            std::fs::write(state.join(format!("inbox/{n:04}.ignored")), b"ignored").unwrap();
        }
        assert_eq!(inbox.sync(&node).unwrap_err(), AnonError::LimitExceeded);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn a_directory_with_too_many_candidates_fails_closed() {
        let state = dir("many");
        let node = AnonNode::new(NET, state.join("node"), NoNetwork, clock).unwrap();
        let mut inbox = VerifiedInbox::open(&state.join("inbox")).unwrap();
        for n in 0..=MAX_INBOX_FILES {
            std::fs::write(state.join(format!("inbox/{n:04}.contact")), b"x").unwrap();
        }
        assert_eq!(inbox.sync(&node).unwrap_err(), AnonError::LimitExceeded);
        drop(node);
        let _ = std::fs::remove_dir_all(&state);
    }
}
