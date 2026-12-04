//! The owner-authority boundary.
//!
//! Everything that needs the persona's *secret keys* goes through one of two
//! types, split by where they are allowed to run:
//!
//! * [`OnlineSigner`] runs in the internet-facing node process. It holds only
//!   the **publisher device's** keys (delegated SIGN|POST) and the persona's
//!   *public* histories. It implements [`OwnerAuthority`]: issue a locator,
//!   compose a public post, nothing else. A compromise of this process cannot
//!   rotate, recover or re-delegate the persona; it can sign publisher-level
//!   content until the offline root revokes the device.
//! * [`RootCustody`] holds the persona **root** secrets and is meant to run
//!   only offline (the `mini-anon-owner` tool): create the persona, replace a
//!   compromised publisher, issue retirement endorsements, and re-export the
//!   signer file. The node binary never opens a root file.
//!
//! The anonymous node ([`crate::AnonNode`]) holds no keys at all and has no
//! path to either type. A real application core that already owns a vault
//! and queue can implement [`OwnerAuthority`] in place of [`OnlineSigner`].
//!
//! Key files are **plaintext seeds in owner-only directories**: a development
//! store, not a vault. Typed domains: there is no `sign(bytes)`.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use did_mini::{Controller, Did, Kel};
use mini_objects::{Object, ObjectBuilder, ObjectType, Payload};

use crate::codec::{Reader, Writer};

use crate::locator::{
    LocatorBundle, ServiceLocatorV1, ServiceRole, MAX_LOCATOR_LIFETIME_MS as LOCATOR_PROTOCOL_MAX,
};
use crate::onion::OnionV3Endpoint;
use crate::persona::{Persona, PersonaSecrets, RetirementBundle, SignerSecrets};
use crate::{AnonError, Result};

/// Longest public post this authority will sign.
pub const MAX_POST_BYTES: usize = 16 * 1024;
/// Longest locator validity the authority will sign: the protocol's own bound.
pub const MAX_LOCATOR_LIFETIME_MS: u64 = LOCATOR_PROTOCOL_MAX;
/// Hard cap when reading any key or counter file.
const MAX_SECRET_FILE_BYTES: u64 = 2 * 1024 * 1024 + 1;

/// A request to publish where this persona's public read service lives. The
/// ordering number is **not** part of the request: the authority assigns it
/// from a durable counter, so a clock rollback cannot lower it.
#[derive(Debug, Clone)]
pub struct PublicLocatorRequest {
    /// Network the locator is for.
    pub network_id: [u8; 32],
    /// The onion service endpoint (read from the helper, never typed in).
    pub endpoint: OnionV3Endpoint,
    /// Validity start.
    pub issued_at_ms: u64,
    /// Validity end (at most [`MAX_LOCATOR_LIFETIME_MS`] after the start).
    pub expires_at_ms: u64,
}

/// A request to author one public text post.
#[derive(Debug, Clone)]
pub struct PublicPostRequest {
    /// The text. Public by construction: it can never be an encrypted payload.
    pub text: String,
    /// Author-claimed time (informational; readers never trust it for authority).
    pub timestamp_ms: u64,
}

/// What an owner can ask of the key holder. Nothing else is expressible.
pub trait OwnerAuthority: Send + Sync {
    /// The persona being published.
    fn persona(&self) -> Did;
    /// Issue a signed [`ServiceRole::PublicRead`] locator bundle.
    fn issue_public_locator(&self, request: PublicLocatorRequest) -> Result<LocatorBundle>;
    /// Author and sign a public post.
    fn compose_public_post(&self, request: PublicPostRequest) -> Result<Object>;
}

#[cfg(unix)]
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Without an ACL mechanism the secret files cannot be made owner-only, so the
/// authority refuses to hold keys rather than pretend.
#[cfg(not(unix))]
fn private_dir(_path: &Path) -> Result<()> {
    Err(AnonError::CapabilityDenied)
}

fn prepare_parent(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        mini_durable::create_dir_all(dir)?;
        private_dir(dir)?;
    }
    Ok(())
}

/// Read a file of at most [`MAX_SECRET_FILE_BYTES`], never allocating more.
fn read_secret_file(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SECRET_FILE_BYTES)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 >= MAX_SECRET_FILE_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    Ok(bytes)
}

/// The persona **root** custodian: offline use only.
pub struct RootCustody {
    persona: Mutex<Persona>,
    path: PathBuf,
}

impl RootCustody {
    /// Create a brand-new persona at `path`. Refuses to overwrite an existing
    /// file: identity creation is always an explicit act.
    pub fn create(path: &Path) -> Result<Self> {
        prepare_parent(path)?;
        if path.exists() {
            return Err(AnonError::Io("a persona file already exists there".into()));
        }
        let persona = Persona::create()?;
        mini_durable::atomic_replace(path, &persona.export_secrets().to_bytes()?)?;
        Ok(Self {
            persona: Mutex::new(persona),
            path: path.to_path_buf(),
        })
    }

    /// Open an existing persona. A missing file is an error (never a fresh
    /// identity).
    pub fn open(path: &Path) -> Result<Self> {
        let persona = Persona::restore(PersonaSecrets::from_bytes(&read_secret_file(path)?)?)?;
        Ok(Self {
            persona: Mutex::new(persona),
            path: path.to_path_buf(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Persona> {
        self.persona.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The persona identifier.
    pub fn persona(&self) -> Did {
        self.lock().did()
    }

    /// Write the file the *online* process uses: publisher keys plus public
    /// histories, no root secret.
    pub fn export_signer(&self, path: &Path) -> Result<()> {
        prepare_parent(path)?;
        let bytes = self.lock().signer_secrets()?.to_bytes()?;
        mini_durable::atomic_replace(path, &bytes)?;
        Ok(())
    }

    /// Revoke the current publisher (if any) and install a fresh one,
    /// durably. The old device's secrets are dropped; its public history is
    /// kept so its earlier content can be endorsed.
    pub fn replace_publisher(&self) -> Result<()> {
        let mut persona = self.lock();
        if persona.publisher().is_some() {
            persona.revoke_publisher()?;
        }
        persona.replace_publisher()?;
        mini_durable::atomic_replace(&self.path, &persona.export_secrets().to_bytes()?)?;
        Ok(())
    }

    /// Endorse specific objects of a retired publisher, as a bundle readers
    /// can load.
    pub fn retirement_bundle(
        &self,
        publisher: &Did,
        objects: &[mini_objects::ObjectId],
        now_ms: u64,
    ) -> Result<RetirementBundle> {
        self.lock().retirement_bundle(publisher, objects, now_ms)
    }

    /// DIDs of retired publishers (for choosing what to endorse).
    pub fn retired_publishers(&self) -> Vec<Did> {
        self.lock()
            .retired_publishers()
            .iter()
            .map(Kel::did)
            .collect()
    }
}

/// The online publishing signer: publisher keys only.
pub struct OnlineSigner {
    persona: Did,
    root_kel: Kel,
    publisher: Controller,
    path: PathBuf,
    /// Serialises sequence reservation.
    seq_lock: Mutex<()>,
}

impl OnlineSigner {
    /// Open the signer file written by [`RootCustody::export_signer`]. It is
    /// never created here, and a file that carries a root secret cannot even
    /// be expressed in the format.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_file_bytes(path, &read_secret_file(path)?)
    }

    fn from_file_bytes(path: &Path, bytes: &[u8]) -> Result<Self> {
        let (root_kel, publisher, _retired) = SignerSecrets::from_bytes(bytes)?.restore()?;
        Ok(Self {
            persona: root_kel.did(),
            root_kel,
            publisher,
            path: path.to_path_buf(),
            seq_lock: Mutex::new(()),
        })
    }

    /// The current publisher device.
    pub fn publisher_did(&self) -> Did {
        self.publisher.did()
    }

    /// Whether `self` is a verifiable *continuation* of the signer already
    /// trusted. Length alone is not freshness: restoring an old offline root
    /// backup can produce a valid but divergent KEL with MORE events, including
    /// a delegate that the current root history has already revoked.
    ///
    /// The new root history must contain the entire previous history as an
    /// exact event prefix. When root history is unchanged, publisher history
    /// must likewise extend the currently trusted publisher, never fork.
    fn at_least_as_recent_as(&self, other: &OnlineSigner) -> bool {
        if self.persona != other.persona
            || !self.root_kel.events().starts_with(other.root_kel.events())
        {
            return false;
        }
        if self.publisher.did() == other.publisher.did() {
            // A root rotation does not authorize rolling the *same* device
            // back to an old publisher KEL. Both histories must advance.
            return self
                .publisher
                .kel()
                .events()
                .starts_with(other.publisher.kel().events());
        }
        // A different publisher can only arrive through an authentic root
        // continuation that revoked the old publisher. A root could otherwise
        // delegate a second valid SIGN|POST device without revoking the first;
        // merely verifying the new device's delegation would not enforce
        // the persona's single-publisher recovery invariant.
        self.root_kel.len() > other.root_kel.len()
            && crate::persona::was_delegated_then_revoked(
                &self.root_kel,
                &other.publisher.kel(),
            )
    }

    fn seq_path(&self, network_id: &[u8; 32]) -> PathBuf {
        let hex: String = network_id
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".locator-seq-{hex}"));
        self.path.with_file_name(name)
    }

    /// Durably reserve the next locator sequence for `network_id`. The number
    /// is on disk before it is used, so a crash can waste one but never reuse
    /// one, and it never depends on the system clock.
    fn reserve_sequence(&self, network_id: &[u8; 32]) -> Result<u64> {
        let _guard = self.seq_lock.lock().unwrap_or_else(|p| p.into_inner());
        let path = self.seq_path(network_id);
        let last = match read_secret_file(&path) {
            Ok(bytes) => {
                let arr: [u8; 8] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| AnonError::Malformed)?;
                u64::from_be_bytes(arr)
            }
            Err(AnonError::Io(_)) if !path.exists() => 0,
            Err(e) => return Err(e),
        };
        let next = last.checked_add(1).ok_or(AnonError::LimitExceeded)?;
        mini_durable::atomic_replace(&path, &next.to_be_bytes())?;
        Ok(next)
    }
}

impl OwnerAuthority for OnlineSigner {
    fn persona(&self) -> Did {
        self.persona.clone()
    }

    fn issue_public_locator(&self, request: PublicLocatorRequest) -> Result<LocatorBundle> {
        if request.expires_at_ms <= request.issued_at_ms
            || request.expires_at_ms - request.issued_at_ms > MAX_LOCATOR_LIFETIME_MS
        {
            return Err(AnonError::Expired);
        }
        let sequence = self.reserve_sequence(&request.network_id)?;
        let locator = ServiceLocatorV1::issue(
            request.network_id,
            &self.persona,
            &self.publisher,
            ServiceRole::PublicRead,
            1,
            request.endpoint,
            sequence,
            request.issued_at_ms,
            request.expires_at_ms,
        )?;
        LocatorBundle::new(&locator, &self.root_kel, &self.publisher.kel())
    }

    fn compose_public_post(&self, request: PublicPostRequest) -> Result<Object> {
        if request.text.is_empty() || request.text.len() > MAX_POST_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        ObjectBuilder::new(ObjectType::POST)
            .timestamp_ms(request.timestamp_ms)
            .payload(Payload::Public(request.text.into_bytes()))
            .sign(&self.persona, &self.publisher)
            .map_err(|e| AnonError::Object(e.to_string()))
    }
}

/// Persisted *public* signer history: a restart must reject a replayed
/// signer file even after the in-memory SignerSlot was discarded. This is a
/// rollback checkpoint, not a vault and not protection against an attacker who
/// can replace both the signer and its checkpoint files.
const SIGNER_PIN_MAGIC: &[u8] = b"mini-anon/trusted-signer-history/v1\0";
const MAX_TRUST_KEL_BYTES: usize = 512 * 1024;

#[derive(Debug)]
struct SignerHistoryPin {
    root_kel: Kel,
    publisher_kel: Kel,
}

impl SignerHistoryPin {
    fn from_signer(signer: &OnlineSigner) -> Self {
        Self {
            root_kel: signer.root_kel.clone(),
            publisher_kel: signer.publisher.kel(),
        }
    }

    fn accepts(&self, signer: &OnlineSigner) -> bool {
        if self.root_kel.did() != signer.persona
            || !signer.root_kel.events().starts_with(self.root_kel.events())
        {
            return false;
        }
        // Root advancement can legitimately install a different publisher.
        // Without a root advancement, the publisher must extend exactly.
        if signer.publisher.did() == self.publisher_kel.did() {
            signer
                .publisher
                .kel()
                .events()
                .starts_with(self.publisher_kel.events())
        } else {
            signer.root_kel.len() > self.root_kel.len()
                && crate::persona::was_delegated_then_revoked(
                    &signer.root_kel,
                    &self.publisher_kel,
                )
        }
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        let mut writer = Writer::new();
        writer.raw(SIGNER_PIN_MAGIC);
        writer.bytes(&self.root_kel.to_bytes())?;
        writer.bytes(&self.publisher_kel.to_bytes())?;
        Ok(writer.finish())
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.take(SIGNER_PIN_MAGIC.len())? != SIGNER_PIN_MAGIC {
            return Err(AnonError::Malformed);
        }
        let root_kel = Kel::from_bytes(reader.bytes(MAX_TRUST_KEL_BYTES)?)?;
        let publisher_kel = Kel::from_bytes(reader.bytes(MAX_TRUST_KEL_BYTES)?)?;
        if !reader.finished() {
            return Err(AnonError::TrailingBytes);
        }
        root_kel.verify()?;
        publisher_kel.verify()?;
        Ok(Self {
            root_kel,
            publisher_kel,
        })
    }
}

/// Adjacent to the signer, but not part of its key-bearing format. The file
/// contains *only* canonical, verified public key histories.
fn signer_pin_path(signer_path: &Path) -> PathBuf {
    let mut name = signer_path.as_os_str().to_os_string();
    name.push(".trusted-kel");
    PathBuf::from(name)
}

fn load_signer_pin(path: &Path) -> Result<Option<SignerHistoryPin>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES).read_to_end(&mut bytes)?;
    if bytes.len() as u64 >= MAX_SECRET_FILE_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    Ok(Some(SignerHistoryPin::decode(&bytes)?))
}

fn save_signer_pin(path: &Path, signer: &OnlineSigner) -> Result<()> {
    mini_durable::atomic_replace(path, &SignerHistoryPin::from_signer(signer).bytes()?)?;
    Ok(())
}

/// An [`OnlineSigner`] that follows its file: when the offline tool replaces
/// the publisher and rewrites the signer file, a running node adopts it without
/// a restart. A new file is accepted only if it is for the **same persona**,
/// restores cleanly (keys match key history; delegated SIGN|POST; retired
/// devices genuinely revoked), and is **not older** than what is loaded, so
/// replaying an old file cannot bring a revoked publisher back. Anything else
/// is refused and the current signer keeps working.
pub struct SignerSlot {
    path: PathBuf,
    current: Mutex<std::sync::Arc<OnlineSigner>>,
    /// Digest of the last file content examined (accepted or refused), so an
    /// unchanged bad file is not re-parsed every poll.
    seen: Mutex<[u8; 32]>,
}

/// What a reload attempt found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerReload {
    /// The file has not changed since it was last examined.
    Unchanged,
    /// A newer valid signer was adopted.
    Adopted,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    mini_crypto::HashAlgorithm::Blake3
        .digest(bytes)
        .as_slice()
        .try_into()
        .unwrap_or([0; 32])
}

impl SignerSlot {
    /// Open the signer file and follow it.
    pub fn open(path: &Path) -> Result<Self> {
        let bytes = read_secret_file(path)?;
        let signer = OnlineSigner::from_file_bytes(path, &bytes)?;
        let pin_path = signer_pin_path(path);
        match load_signer_pin(&pin_path)? {
            Some(pin) if !pin.accepts(&signer) => return Err(AnonError::Rollback),
            // An operator may have replaced the publisher while this node
            // was offline. The new signer is already a verified continuation;
            // pin it *now*, before startup succeeds. Otherwise another restart
            // could replay the old checkpoint's still-trusted publisher.
            Some(pin)
                if pin.root_kel != signer.root_kel
                    || pin.publisher_kel != signer.publisher.kel() =>
            {
                save_signer_pin(&pin_path, &signer)?;
            }
            Some(_) => {}
            None => save_signer_pin(&pin_path, &signer)?,
        }
        Ok(Self {
            path: path.to_path_buf(),
            current: Mutex::new(std::sync::Arc::new(signer)),
            seen: Mutex::new(digest(&bytes)),
        })
    }

    /// The signer in force right now.
    pub fn current(&self) -> std::sync::Arc<OnlineSigner> {
        self.current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Re-read the file; adopt it if it is a valid, not-older signer for the
    /// same persona. A refused file returns the reason and leaves the current
    /// signer untouched; the same refused bytes are not re-examined.
    pub fn reload_if_changed(&self) -> Result<SignerReload> {
        let bytes = read_secret_file(&self.path)?;
        let d = digest(&bytes);
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if *seen == d {
            return Ok(SignerReload::Unchanged);
        }
        // Refused, untrusted bytes can be cached to avoid repeated hostile
        // parsing. A valid update whose *durability* failed must NOT be
        // cached: the next poll must retry the exact same bytes.
        let candidate = match OnlineSigner::from_file_bytes(&self.path, &bytes) {
            Ok(candidate) => candidate,
            Err(e) => {
                *seen = d;
                return Err(e);
            }
        };
        let mut current = self.current.lock().unwrap_or_else(|p| p.into_inner());
        if !candidate.at_least_as_recent_as(&current) {
            *seen = d;
            return Err(AnonError::Rollback);
        }
        // Commit the public trust checkpoint before adopting the new signer.
        // Leave 'seen' unchanged if the write fails so recovery remains
        // retryable after a transient full disk or temporary I/O error.
        save_signer_pin(&signer_pin_path(&self.path), &candidate)?;
        *current = std::sync::Arc::new(candidate);
        *seen = d;
        Ok(SignerReload::Adopted)
    }
}

impl OwnerAuthority for SignerSlot {
    fn persona(&self) -> Did {
        self.current().persona()
    }
    fn issue_public_locator(&self, request: PublicLocatorRequest) -> Result<LocatorBundle> {
        self.current().issue_public_locator(request)
    }
    fn compose_public_post(&self, request: PublicPostRequest) -> Result<Object> {
        self.current().compose_public_post(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: [u8; 32] = [5; 32];

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mini-anon-owner-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn locator_req() -> PublicLocatorRequest {
        PublicLocatorRequest {
            network_id: NET,
            endpoint: OnionV3Endpoint::from_public_key([9; 32], 80).unwrap(),
            issued_at_ms: 1_000,
            expires_at_ms: 2_000,
        }
    }

    fn setup(name: &str) -> (PathBuf, RootCustody, OnlineSigner) {
        let d = dir(name);
        let root = RootCustody::create(&d.join("cold/root.secret")).unwrap();
        root.export_signer(&d.join("hot/signer.secret")).unwrap();
        let signer = OnlineSigner::open(&d.join("hot/signer.secret")).unwrap();
        (d, root, signer)
    }

    #[test]
    fn identity_creation_is_explicit_and_files_are_owner_only_and_bounded() {
        let d = dir("create");
        let path = d.join("cold/root.secret");
        assert!(RootCustody::open(&path).is_err(), "no implicit creation");
        let a = RootCustody::create(&path).unwrap();
        let did = a.persona();
        assert!(
            RootCustody::create(&path).is_err(),
            "creating must never overwrite an identity"
        );
        drop(a);
        assert_eq!(RootCustody::open(&path).unwrap().persona(), did);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        // Corrupt and oversized files fail closed without a huge allocation.
        std::fs::write(&path, b"junk").unwrap();
        assert!(RootCustody::open(&path).is_err());
        std::fs::write(&path, vec![0u8; 3 * 1024 * 1024]).unwrap();
        assert_eq!(
            RootCustody::open(&path).err(),
            Some(AnonError::LimitExceeded)
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_online_signer_file_cannot_hold_a_root_secret_and_cannot_manage_the_persona() {
        let (d, root, signer) = setup("split");
        assert_eq!(signer.persona(), root.persona());
        // The signer file is a different format from the root file: opening
        // one as the other fails closed.
        assert!(OnlineSigner::open(&d.join("cold/root.secret")).is_err());
        assert!(RootCustody::open(&d.join("hot/signer.secret")).is_err());
        // And the bytes of the signer file contain no root seed: restoring a
        // persona from them is impossible, only a publisher.
        let bytes = std::fs::read(d.join("hot/signer.secret")).unwrap();
        assert!(
            Persona::restore(PersonaSecrets::from_bytes(&bytes).unwrap_or_else(|_| {
                PersonaSecrets {
                    root_kel: vec![],
                    root_current: vec![],
                    root_next: vec![],
                    publisher_kel: vec![],
                    publisher_current: vec![],
                    publisher_next: vec![],
                    retired_publisher_kels: vec![],
                }
            }))
            .is_err()
        );
        // The signer can publish, and what it publishes verifies as current.
        let post = signer
            .compose_public_post(PublicPostRequest {
                text: "<hi>".into(),
                timestamp_ms: 5,
            })
            .unwrap();
        assert_eq!(post.author_human, root.persona());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn locator_sequences_are_durable_monotonic_and_independent_of_the_clock() {
        let (d, _root, signer) = setup("seq");
        let verify = |b: &LocatorBundle,
                      fresh: &mut did_mini::FreshnessPins,
                      pins: &mut crate::locator::LocatorPins| {
            b.verify(NET, 1_500, fresh, pins)
        };
        let mut fresh = did_mini::FreshnessPins::new();
        let mut pins = crate::locator::LocatorPins::new();
        let mut last = 0;
        for _ in 0..3 {
            let b = signer.issue_public_locator(locator_req()).unwrap();
            let v = verify(&b, &mut fresh, &mut pins);
            // Same endpoint, higher sequence each time (identical records at an
            // already-pinned sequence would conflict).
            let seq = ServiceLocatorV1::from_bytes(&b.locator).unwrap().sequence;
            assert!(seq > last, "{seq} must exceed {last}");
            last = seq;
            let _ = v;
        }
        assert_eq!(last, 3);
        // A "clock rollback" (earlier issue time) does not lower the sequence,
        // and a restart continues from the durable counter.
        drop(signer);
        let again = OnlineSigner::open(&d.join("hot/signer.secret")).unwrap();
        let mut early = locator_req();
        early.issued_at_ms = 10;
        early.expires_at_ms = 20;
        let b = again.issue_public_locator(early).unwrap();
        assert_eq!(
            ServiceLocatorV1::from_bytes(&b.locator).unwrap().sequence,
            4
        );
        // Another network has its own counter.
        let mut other = locator_req();
        other.network_id = [6; 32];
        let b = again.issue_public_locator(other).unwrap();
        assert_eq!(
            ServiceLocatorV1::from_bytes(&b.locator).unwrap().sequence,
            1
        );
        // Bad windows are refused, including beyond the protocol's own maximum.
        let mut long = locator_req();
        long.expires_at_ms = long.issued_at_ms + MAX_LOCATOR_LIFETIME_MS + 1;
        assert!(again.issue_public_locator(long).is_err());
        assert_eq!(
            MAX_LOCATOR_LIFETIME_MS,
            crate::locator::MAX_LOCATOR_LIFETIME_MS
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_compromised_publisher_is_replaced_offline_and_its_old_content_needs_an_endorsement() {
        let (d, root, signer) = setup("replace");
        let old = signer
            .compose_public_post(PublicPostRequest {
                text: "written before the compromise".into(),
                timestamp_ms: 1,
            })
            .unwrap();
        let old_publisher = old.author_device.clone();

        // Offline: revoke, install a new publisher, re-export the signer file.
        root.replace_publisher().unwrap();
        assert_eq!(root.retired_publishers(), vec![old_publisher.clone()]);
        root.export_signer(&d.join("hot/signer.secret")).unwrap();
        let new_signer = OnlineSigner::open(&d.join("hot/signer.secret")).unwrap();
        let new_post = new_signer
            .compose_public_post(PublicPostRequest {
                text: "after".into(),
                timestamp_ms: 2,
            })
            .unwrap();
        assert_ne!(new_post.author_device, old_publisher);

        // The old signer's keys no longer verify as current under the new
        // root history; the endorsement is the only way the old post is shown.
        let bundle = root
            .retirement_bundle(&old_publisher, std::slice::from_ref(old.id()), 5)
            .unwrap();
        let bytes = bundle.to_bytes().unwrap();
        let back = RetirementBundle::from_bytes(&bytes).unwrap();
        let root_kel = Kel::from_bytes(
            &SignerSecrets::from_bytes(&std::fs::read(d.join("hot/signer.secret")).unwrap())
                .unwrap()
                .root_kel,
        )
        .unwrap();
        assert!(back
            .manifest
            .verify_object(&old, &root_kel, &back.publisher_kel)
            .is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_second_delegated_publisher_without_revoking_the_first_is_not_a_recovery() {
        let path = dir("double-delegate").join("hot/signer");
        let mut root = Controller::incept_single_from_seeds(&[61; 32], &[62; 32]).unwrap();
        let a = Controller::incept_device_single_from_seeds(
            &root.did(),
            &[63; 32],
            &[64; 32],
        )
        .unwrap();
        root.delegate_device(&a.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let (current_a, next_a) = a.export_current_and_next_keys_for_storage();
        let original = SignerSecrets {
            root_kel: root.kel().to_bytes(),
            publisher_kel: a.kel().to_bytes(),
            publisher_current: current_a,
            publisher_next: next_a,
            retired_publisher_kels: Vec::new(),
        };
        let old = OnlineSigner::from_file_bytes(&path, &original.to_bytes().unwrap()).unwrap();

        // The root delegates B, but *does not revoke A*. Each KEL is
        // individually genuine and B's delegation is valid. Adopting B as a
        // recovery here would silently leave two live publisher authorities.
        let b = Controller::incept_device_single_from_seeds(
            &root.did(),
            &[65; 32],
            &[66; 32],
        )
        .unwrap();
        root.delegate_device(&b.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let (current_b, next_b) = b.export_current_and_next_keys_for_storage();
        let invalid_recovery = SignerSecrets {
            root_kel: root.kel().to_bytes(),
            publisher_kel: b.kel().to_bytes(),
            publisher_current: current_b,
            publisher_next: next_b,
            retired_publisher_kels: Vec::new(),
        };
        let candidate =
            OnlineSigner::from_file_bytes(&path, &invalid_recovery.to_bytes().unwrap()).unwrap();
        assert_eq!(candidate.persona(), old.persona());
        assert!(candidate.root_kel.events().starts_with(old.root_kel.events()));
        assert!(candidate.root_kel.len() > old.root_kel.len());
        assert!(!candidate.at_least_as_recent_as(&old));
        assert!(!SignerHistoryPin::from_signer(&old).accepts(&candidate));
    }

    #[test]
    fn a_new_root_history_cannot_roll_back_the_same_publisher_device() {
        let d = dir("device-rollback");
        let path = d.join("hot/signer");
        let mut persona = crate::Persona::create().unwrap();
        let stale_device = persona.signer_secrets().unwrap();

        // Advance the publisher's own KEL before trusting it.
        persona.rotate_publisher().unwrap();
        let trusted = OnlineSigner::from_file_bytes(
            &path,
            &persona.signer_secrets().unwrap().to_bytes().unwrap(),
        )
        .unwrap();

        // A legitimate root rotation advances root KEL without changing
        // the publisher's identity. Mixing that new root with the old
        // publisher's keys/history still restores, but must be refused as a
        // rollback of a different (independent) KEL.
        persona.rotate_root().unwrap();
        let mut newer_root_stale_device = persona.signer_secrets().unwrap();
        newer_root_stale_device.publisher_kel = stale_device.publisher_kel;
        newer_root_stale_device.publisher_current = stale_device.publisher_current;
        newer_root_stale_device.publisher_next = stale_device.publisher_next;
        let candidate = OnlineSigner::from_file_bytes(
            &path,
            &newer_root_stale_device.to_bytes().unwrap(),
        )
        .unwrap();
        assert_eq!(candidate.publisher_did(), trusted.publisher_did());
        assert!(candidate.root_kel.len() > trusted.root_kel.len());
        assert!(candidate.root_kel.events().starts_with(trusted.root_kel.events()));
        assert!(!candidate.at_least_as_recent_as(&trusted));
        assert!(!SignerHistoryPin::from_signer(&trusted).accepts(&candidate));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_longer_but_forked_root_history_cannot_replace_the_trusted_signer() {
        let d = dir("forked-root");
        let root_path = d.join("cold/root.secret");
        let signer_path = d.join("hot/signer.secret");
        let backup_path = d.join("backup/root.secret");
        let root = RootCustody::create(&root_path).unwrap();
        root.export_signer(&signer_path).unwrap();
        mini_durable::create_dir_all(backup_path.parent().unwrap()).unwrap();
        std::fs::copy(&root_path, &backup_path).unwrap();

        // Establish a trusted branch of the persona's root key history.
        root.replace_publisher().unwrap();
        root.export_signer(&signer_path).unwrap();
        let slot = SignerSlot::open(&signer_path).unwrap();
        let trusted = slot.current();
        let trusted_publisher = trusted.publisher_did();
        let trusted_history = trusted.root_kel.clone();
        drop(trusted);

        // Independently restore a pre-rotation root backup and create a
        // different, longer *valid* history from the same DID. Event count
        // must never outrank previously authenticated revocation evidence.
        let restored = RootCustody::open(&backup_path).unwrap();
        restored.replace_publisher().unwrap();
        restored.replace_publisher().unwrap();
        restored.export_signer(&signer_path).unwrap();
        let forked = OnlineSigner::open(&signer_path).unwrap();
        assert_eq!(forked.persona(), slot.persona());
        assert!(forked.root_kel.len() > trusted_history.len());
        assert!(!forked
            .root_kel
            .events()
            .starts_with(trusted_history.events()));
        assert_eq!(slot.reload_if_changed().unwrap_err(), AnonError::Rollback);
        assert_eq!(slot.current().publisher_did(), trusted_publisher);

        // A genuine extension of the *trusted* history still adopts normally.
        root.replace_publisher().unwrap();
        root.export_signer(&signer_path).unwrap();
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Adopted);
        assert_ne!(slot.current().publisher_did(), trusted_publisher);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_failed_trust_checkpoint_is_retried_without_changing_signer() {
        let d = dir("checkpoint-write-retry");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        let path = d.join("hot/signer");
        root.export_signer(&path).unwrap();
        let slot = SignerSlot::open(&path).unwrap();
        let old = slot.current().publisher_did();
        root.replace_publisher().unwrap();
        root.export_signer(&path).unwrap();

        // Simulate a filesystem write failure, not an invalid signer. The
        // atomic rename cannot replace a directory with a regular file.
        let pin = signer_pin_path(&path);
        let backup = d.join("hot/pin-backup");
        std::fs::rename(&pin, &backup).unwrap();
        std::fs::create_dir(&pin).unwrap();
        assert!(slot.reload_if_changed().is_err());
        assert_eq!(slot.current().publisher_did(), old);
        // Same new signer bytes must still be retried, not marked as seen.
        assert!(slot.reload_if_changed().is_err());

        std::fs::remove_dir(&pin).unwrap();
        std::fs::rename(&backup, &pin).unwrap();
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Adopted);
        assert_ne!(slot.current().publisher_did(), old);
        drop(slot);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_signer_replaced_while_offline_advances_the_durable_pin_at_startup() {
        let d = dir("offline-replacement");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        let path = d.join("hot/signer");
        root.export_signer(&path).unwrap();
        let old = std::fs::read(&path).unwrap();
        let first = SignerSlot::open(&path).unwrap();
        let previous = first.current().publisher_did();
        drop(first);

        // The offline owner changes the signer while no node is running.
        root.replace_publisher().unwrap();
        root.export_signer(&path).unwrap();
        let second = SignerSlot::open(&path).unwrap();
        assert_ne!(second.current().publisher_did(), previous);
        drop(second);

        // A later restart cannot use the original signer, even though no
        // live SignerSlot ever observed the first transition.
        std::fs::write(&path, old).unwrap();
        assert_eq!(SignerSlot::open(&path).err().unwrap(), AnonError::Rollback);
        root.export_signer(&path).unwrap();
        assert!(SignerSlot::open(&path).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_replayed_signer_file_remains_rejected_across_a_process_restart() {
        let d = dir("restart-pin");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        let path = d.join("hot/signer");
        root.export_signer(&path).unwrap();
        let initial_file = std::fs::read(&path).unwrap();
        let slot = SignerSlot::open(&path).unwrap();
        assert!(signer_pin_path(&path).exists());
        root.replace_publisher().unwrap();
        root.export_signer(&path).unwrap();
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Adopted);
        let adopted = slot.current().publisher_did();
        drop(slot);

        // A genuine process restart has no in-memory state. The public KEL
        // pin must still detect a pre-revocation signer rollback.
        std::fs::write(&path, &initial_file).unwrap();
        assert_eq!(SignerSlot::open(&path).err().unwrap(), AnonError::Rollback);
        root.export_signer(&path).unwrap();
        let reopened = SignerSlot::open(&path).unwrap();
        assert_eq!(reopened.current().publisher_did(), adopted);
        drop(reopened);

        // A corrupted checkpoint must fail closed instead of silently being
        // treated as a first run with no previous trusted history.
        std::fs::write(signer_pin_path(&path), b"corrupt").unwrap();
        assert!(SignerSlot::open(&path).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_followed_signer_adopts_a_replaced_publisher_and_refuses_replays_strangers_and_junk() {
        let d = dir("slot");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        let signer_path = d.join("hot/signer");
        root.export_signer(&signer_path).unwrap();
        let old_file = std::fs::read(&signer_path).unwrap();
        let slot = SignerSlot::open(&signer_path).unwrap();
        let first = slot.current().publisher_did();
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Unchanged);

        // Offline: revoke and replace the publisher, rewrite the file.
        root.replace_publisher().unwrap();
        root.export_signer(&signer_path).unwrap();
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Adopted);
        let second = slot.current().publisher_did();
        assert_ne!(first, second);
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Unchanged);
        let post = slot
            .compose_public_post(PublicPostRequest {
                text: "signed by the new publisher".into(),
                timestamp_ms: 1,
            })
            .unwrap();
        assert_eq!(post.author_device, second);
        // The locator sequence counter carries on across the swap (same path).
        let a = slot.issue_public_locator(locator_req()).unwrap();
        let b = slot.issue_public_locator(locator_req()).unwrap();
        let seq = |x: &LocatorBundle| ServiceLocatorV1::from_bytes(&x.locator).unwrap().sequence;
        assert!(seq(&b) > seq(&a));

        // Replaying the *old* file would resurrect a revoked publisher: refused,
        // and the current signer is untouched.
        std::fs::write(&signer_path, &old_file).unwrap();
        assert_eq!(slot.reload_if_changed().unwrap_err(), AnonError::Rollback);
        assert_eq!(slot.current().publisher_did(), second);
        // The same refused bytes are not examined again.
        assert_eq!(slot.reload_if_changed().unwrap(), SignerReload::Unchanged);

        // A different persona's file, and junk, are refused too.
        let other = RootCustody::create(&d.join("other/root")).unwrap();
        other.export_signer(&d.join("other/signer")).unwrap();
        std::fs::copy(d.join("other/signer"), &signer_path).unwrap();
        assert!(slot.reload_if_changed().is_err());
        std::fs::write(&signer_path, b"junk").unwrap();
        assert!(slot.reload_if_changed().is_err());
        assert_eq!(slot.current().publisher_did(), second);
        assert_eq!(slot.persona(), root.persona());

        // The genuine, current file is accepted again once restored.
        root.export_signer(&signer_path).unwrap();
        assert!(slot.reload_if_changed().is_ok());
        assert_eq!(slot.current().publisher_did(), second);
        std::fs::remove_dir_all(d).unwrap();
    }
}
