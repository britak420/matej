//! Durable publication state.
//!
//! The owner's approvals must survive a restart *without changing object ids*
//! and without resurrecting what was withdrawn. The store keeps two things in
//! an owner-only directory:
//!
//! * `objects/<id>` -- the canonical bytes of every object ever approved;
//! * `approvals.log` -- an append-only log of `+<id>` (approve) and `-<id>`
//!   (withdraw) lines.
//!
//! The effective approval list is every id whose latest operation is `+`. A
//! withdrawal is a tombstone: an id that was ever withdrawn cannot be approved
//! again, so a restart (or a mistaken replay of the same post) can never
//! quietly republish it. To publish the same words again the owner signs a new
//! object, which has a new id.
//!
//! Not here: encryption at rest, or any claim about deletion of the object
//! bytes from disk (the bytes of a withdrawn object are removed, the tombstone
//! stays).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use mini_objects::{Object, ObjectId, Payload};

use crate::export::{MAX_EXPORT_OBJECTS, MAX_EXPORT_OBJECT_BYTES};
use crate::{AnonError, Result};

const LOG: &str = "approvals.log";
/// Longest approvals log read (ids are ~50 bytes; this is generous).
const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;

/// The durable approval list and the signed objects behind it.
#[derive(Debug)]
pub struct PublicationStore {
    dir: PathBuf,
    /// One local owner at a time: serialized approval transactions prevent an
    /// independent process from overwriting a withdrawal tombstone.
    _lock: std::fs::File,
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

impl PublicationStore {
    /// Open (creating if needed) the store at `dir`.
    pub fn open(dir: &Path) -> Result<Self> {
        mini_durable::create_dir_all(&dir.join("objects"))?;
        private_dir(dir)?;
        private_dir(&dir.join("objects"))?;
        let lock = mini_durable::try_lock_exclusive(&dir.join("publication.lock"))
            .map_err(|_| AnonError::Io("another writer holds this publication store".into()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            _lock: lock,
        })
    }

    fn object_path(&self, id: &ObjectId) -> Result<PathBuf> {
        // Ids are validated base58btc multibase: alphanumeric, so the name
        // cannot escape the directory.
        ObjectId::parse(id.as_str()).map_err(|_| AnonError::Malformed)?;
        Ok(self.dir.join("objects").join(id.as_str()))
    }

    /// Every operation in the log, in order.
    fn log(&self) -> Result<Vec<(bool, ObjectId)>> {
        use std::io::Read;
        let path = self.dir.join(LOG);
        let mut text = String::new();
        match std::fs::File::open(&path) {
            Ok(f) => {
                f.take(MAX_LOG_BYTES + 1).read_to_string(&mut text)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        }
        if text.len() as u64 > MAX_LOG_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        // A nonempty transaction log must terminate with a complete record.
        // `lines()` otherwise accepts a truncated last line as valid evidence.
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(AnonError::Truncated);
        }
        text.lines()
            .map(|line| {
                let (op, id) = line.split_at_checked(1).ok_or(AnonError::Malformed)?;
                let approve = match op {
                    "+" => true,
                    "-" => false,
                    _ => return Err(AnonError::Malformed),
                };
                Ok((
                    approve,
                    ObjectId::parse(id).map_err(|_| AnonError::Malformed)?,
                ))
            })
            .collect()
    }

    fn append(&self, approve: bool, id: &ObjectId) -> Result<()> {
        // Reconstruct from the one bounded, validated read. A second read with
        // `unwrap_or_default` could silently discard a valid withdrawal log
        // after any intervening read failure, resurrecting approved content.
        let mut text = String::new();
        for (old_approve, old_id) in self.log()? {
            text.push(if old_approve { '+' } else { '-' });
            text.push_str(old_id.as_str());
            text.push('\n');
        }
        let needed = 2usize.saturating_add(id.as_str().len());
        if text.len().saturating_add(needed) > MAX_LOG_BYTES as usize {
            return Err(AnonError::LimitExceeded);
        }
        text.push(if approve { '+' } else { '-' });
        text.push_str(id.as_str());
        text.push('\n');
        mini_durable::atomic_replace(&self.dir.join(LOG), text.as_bytes())?;
        Ok(())
    }

    /// Ids that were ever withdrawn.
    fn withdrawn(&self) -> Result<std::collections::BTreeSet<String>> {
        Ok(self
            .log()?
            .into_iter()
            .filter(|(approve, _)| !approve)
            .map(|(_, id)| id.as_str().to_string())
            .collect())
    }

    /// Approve `object` for publication: store its exact bytes, then record
    /// the approval. Refuses a withdrawn id, a non-public payload, and
    /// anything over the export limits.
    pub fn approve(&self, object: &Object) -> Result<()> {
        object
            .verify_integrity(object.id())
            .map_err(|e| AnonError::Object(e.to_string()))?;
        if !matches!(object.payload, Payload::Public(_)) {
            return Err(AnonError::NotApproved);
        }
        let bytes = object.to_bytes();
        if bytes.len() > MAX_EXPORT_OBJECT_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        if self.withdrawn()?.contains(object.id().as_str()) {
            return Err(AnonError::Withdrawn);
        }
        if self.approved_ids()?.len() >= MAX_EXPORT_OBJECTS
            && !self.approved_ids()?.contains(object.id())
        {
            return Err(AnonError::LimitExceeded);
        }
        // Object bytes first, so a crash can leave an unreferenced file but
        // never an approval without its object.
        mini_durable::atomic_replace(&self.object_path(object.id())?, &bytes)?;
        self.append(true, object.id())
    }

    /// Withdraw an object: tombstone it and remove its bytes. Idempotent.
    pub fn withdraw(&self, id: &ObjectId) -> Result<()> {
        let path = self.object_path(id)?;
        // A crash after journaling but before the request file is removed
        // causes a retry. The tombstone is durable already, so don't grow
        // the approval log on every retry of the same withdrawal.
        if !self.withdrawn()?.contains(id.as_str()) {
            self.append(false, id)?;
        }
        match mini_durable::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The effective approved ids (latest op `+`, never withdrawn), sorted.
    pub fn approved_ids(&self) -> Result<Vec<ObjectId>> {
        let mut state: BTreeSet<String> = BTreeSet::new();
        let mut tombstones: BTreeSet<String> = BTreeSet::new();
        for (approve, id) in self.log()? {
            let id = id.as_str().to_string();
            if approve {
                if !tombstones.contains(&id) {
                    state.insert(id);
                }
            } else {
                state.remove(&id);
                tombstones.insert(id);
            }
        }
        state
            .into_iter()
            .map(|id| ObjectId::parse(&id).map_err(|_| AnonError::Malformed))
            .collect()
    }

    /// Load the approved objects, verifying each file still hashes to its id.
    /// A missing or altered file is an error, never a silent omission.
    pub fn load_approved(&self) -> Result<Vec<Object>> {
        use std::io::Read;
        let mut out = Vec::new();
        for id in self.approved_ids()? {
            let mut bytes = Vec::new();
            std::fs::File::open(self.object_path(&id)?)?
                .take(MAX_EXPORT_OBJECT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_EXPORT_OBJECT_BYTES {
                return Err(AnonError::LimitExceeded);
            }
            let object =
                Object::from_bytes(&bytes).map_err(|e| AnonError::Object(e.to_string()))?;
            object
                .verify_integrity(&id)
                .map_err(|e| AnonError::Object(e.to_string()))?;
            out.push(object);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use did_mini::{Capabilities, Controller};
    use mini_objects::{ObjectBuilder, ObjectType};

    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mini-anon-pub-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn post(text: &str, encrypted: bool) -> Object {
        let mut persona = Controller::incept_single_from_seeds(&[91; 32], &[92; 32]).unwrap();
        let dev = Controller::incept_device_single_from_seeds(&persona.did(), &[93; 32], &[94; 32])
            .unwrap();
        persona
            .delegate_device(&dev.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let payload = if encrypted {
            Payload::Encrypted(text.as_bytes().to_vec())
        } else {
            Payload::Public(text.as_bytes().to_vec())
        };
        ObjectBuilder::new(ObjectType::POST)
            .timestamp_ms(7)
            .payload(payload)
            .sign(&persona.did(), &dev)
            .unwrap()
    }

    #[test]
    fn approvals_survive_a_restart_with_their_original_ids() {
        let d = dir("restart");
        let a = post("first", false);
        let b = post("second", false);
        {
            let store = PublicationStore::open(&d).unwrap();
            store.approve(&a).unwrap();
            store.approve(&b).unwrap();
            store.approve(&a).unwrap(); // idempotent
        }
        let store = PublicationStore::open(&d).unwrap();
        let loaded = store.load_approved().unwrap();
        let mut ids: Vec<&ObjectId> = loaded.iter().map(Object::id).collect();
        ids.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        let mut want = vec![a.id(), b.id()];
        want.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        assert_eq!(ids, want, "the same ids, not re-signed copies");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_withdrawal_is_a_tombstone_that_a_restart_cannot_undo() {
        let d = dir("withdraw");
        let a = post("secret regret", false);
        let b = post("keep", false);
        let store = PublicationStore::open(&d).unwrap();
        store.approve(&a).unwrap();
        store.approve(&b).unwrap();
        store.withdraw(a.id()).unwrap();
        let first_tombstone = std::fs::read(d.join("approvals.log")).unwrap();
        store.withdraw(a.id()).unwrap(); // idempotent, including on disk
        assert_eq!(
            std::fs::read(d.join("approvals.log")).unwrap(),
            first_tombstone,
            "a repeated request must not append an unlimited number of tombstones"
        );
        assert_eq!(store.approved_ids().unwrap(), vec![b.id().clone()]);
        assert!(!d.join("objects").join(a.id().as_str()).exists());
        // Re-approving the identical object is refused, before and after a restart.
        assert_eq!(store.approve(&a).unwrap_err(), AnonError::Withdrawn);
        drop(store);
        let store = PublicationStore::open(&d).unwrap();
        assert_eq!(store.approve(&a).unwrap_err(), AnonError::Withdrawn);
        let loaded = store.load_approved().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id(), b.id());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_second_writer_cannot_overwrite_a_live_publication_store() {
        let d = dir("exclusive");
        let store = PublicationStore::open(&d).unwrap();
        let other = PublicationStore::open(&d).unwrap_err();
        assert!(other.to_string().contains("another writer"), "{other}");
        let post = post("approved", false);
        store.approve(&post).unwrap();
        drop(store);
        let reopened = PublicationStore::open(&d).unwrap();
        assert_eq!(reopened.approved_ids().unwrap(), vec![post.id().clone()]);
        drop(reopened);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_torn_last_log_record_is_refused_before_any_new_transaction() {
        let d = dir("torn");
        let store = PublicationStore::open(&d).unwrap();
        let a = post("unpublish me", false);
        store.approve(&a).unwrap();
        store.withdraw(a.id()).unwrap();
        let path = d.join("approvals.log");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.pop(); // A partial last record is not a committed tombstone.
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(store.approved_ids().unwrap_err(), AnonError::Truncated);
        assert!(store.approve(&a).is_err());
        assert!(store.withdraw(a.id()).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn private_payloads_corruption_and_a_damaged_log_are_refused() {
        let d = dir("bad");
        let store = PublicationStore::open(&d).unwrap();
        assert_eq!(
            store.approve(&post("x", true)).unwrap_err(),
            AnonError::NotApproved
        );
        let a = post("ok", false);
        store.approve(&a).unwrap();
        // A tampered object file is an error, not a silent skip.
        let path = d.join("objects").join(a.id().as_str());
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert!(store.load_approved().is_err());
        // A missing file likewise.
        std::fs::remove_file(&path).unwrap();
        assert!(store.load_approved().is_err());
        // A malformed log line fails closed.
        std::fs::write(d.join("approvals.log"), b"?nonsense\n").unwrap();
        assert!(store.approved_ids().is_err());
        // ...and stops further changes rather than being appended to.
        assert!(store.withdraw(a.id()).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
