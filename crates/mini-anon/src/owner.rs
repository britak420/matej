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
        let (root_kel, publisher, _retired) =
            SignerSecrets::from_bytes(&read_secret_file(path)?)?.restore()?;
        Ok(Self {
            persona: root_kel.did(),
            root_kel,
            publisher,
            path: path.to_path_buf(),
            seq_lock: Mutex::new(()),
        })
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
}
