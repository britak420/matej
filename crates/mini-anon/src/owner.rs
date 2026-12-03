//! The owner-authority boundary.
//!
//! Everything that needs the persona's *secret keys* goes through
//! [`OwnerAuthority`]: it can issue a service locator and compose a public
//! post, and nothing else. The anonymous node ([`crate::AnonNode`]) never
//! holds keys and has no path to this trait, so a key-free reader stays
//! key-free; only code that is explicitly handed an authority (the binary,
//! when the owner passes `--owner`) can sign.
//!
//! The trait is the seam for the application core: a core that already owns
//! the owner's vault, durable queue and stop policy can implement
//! [`OwnerAuthority`] and the node needs no change. [`PersonaAuthority`] is
//! the standalone implementation used until then. It keeps the persona's
//! secrets as **plaintext seeds in an owner-only file** — that is a
//! development store, not a vault, and it is the first thing to replace.
//!
//! Typed domains: the two operations are fixed request types. There is no
//! `sign(bytes)`.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use did_mini::Did;
use mini_objects::{Object, ObjectBuilder, ObjectType, Payload};

use crate::locator::{LocatorBundle, ServiceLocatorV1, ServiceRole};
use crate::onion::OnionV3Endpoint;
use crate::persona::{Persona, PersonaSecrets};
use crate::{AnonError, Result};

/// Longest public post this authority will sign.
pub const MAX_POST_BYTES: usize = 16 * 1024;
/// Longest locator validity the authority will sign.
pub const MAX_LOCATOR_LIFETIME_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// A request to publish where this persona's public read service lives.
#[derive(Debug, Clone)]
pub struct PublicLocatorRequest {
    /// Network the locator is for.
    pub network_id: [u8; 32],
    /// The onion service endpoint (read from the helper, never typed in).
    pub endpoint: OnionV3Endpoint,
    /// Monotonic sequence; readers refuse a lower one.
    pub sequence: u64,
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

/// Standalone authority over one persona, persisted to an owner-only file.
pub struct PersonaAuthority {
    persona: Mutex<Persona>,
    path: PathBuf,
}

#[cfg(unix)]
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Without an ACL mechanism the secret file cannot be made owner-only, so the
/// authority refuses to hold keys rather than pretend.
#[cfg(not(unix))]
fn private_dir(_path: &Path) -> Result<()> {
    Err(AnonError::CapabilityDenied)
}

impl PersonaAuthority {
    /// Load the persona stored at `path`, or (with `create`) make a fresh one
    /// and store it. A missing file without `create` is an error, so a typo
    /// cannot silently mint a new identity.
    pub fn open(path: &Path, create: bool) -> Result<Self> {
        if let Some(dir) = path.parent() {
            mini_durable::create_dir_all(dir)?;
            private_dir(dir)?;
        }
        let persona = match std::fs::read(path) {
            Ok(bytes) => Persona::restore(PersonaSecrets::from_bytes(&bytes)?)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                let persona = Persona::create()?;
                mini_durable::atomic_replace(path, &persona.export_secrets().to_bytes()?)?;
                persona
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            persona: Mutex::new(persona),
            path: path.to_path_buf(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Persona> {
        self.persona.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn save(&self, persona: &Persona) -> Result<()> {
        mini_durable::atomic_replace(&self.path, &persona.export_secrets().to_bytes()?)?;
        Ok(())
    }

    /// Revoke the compromised publisher and install a fresh one, durably.
    /// Content the old publisher signed stays attributable only through a
    /// [`crate::RetirementManifest`] the owner issues with
    /// [`Self::endorse_retired_content`].
    pub fn replace_publisher(&self) -> Result<()> {
        let mut persona = self.lock();
        if persona.publisher().is_some() {
            persona.revoke_publisher()?;
        }
        persona.replace_publisher()?;
        self.save(&persona)
    }

    /// Endorse specific objects of a retired publisher (see
    /// [`crate::RetirementManifest`]).
    pub fn endorse_retired_content(
        &self,
        publisher: &Did,
        objects: &[mini_objects::ObjectId],
        now_ms: u64,
    ) -> Result<crate::RetirementManifest> {
        self.lock()
            .endorse_retired_content(publisher, objects, now_ms)
    }
}

impl OwnerAuthority for PersonaAuthority {
    fn persona(&self) -> Did {
        self.lock().did()
    }

    fn issue_public_locator(&self, request: PublicLocatorRequest) -> Result<LocatorBundle> {
        if request.expires_at_ms <= request.issued_at_ms
            || request.expires_at_ms - request.issued_at_ms > MAX_LOCATOR_LIFETIME_MS
        {
            return Err(AnonError::Expired);
        }
        let persona = self.lock();
        // A root-only persona has nobody to sign as: refuse, never fall back
        // to the root key.
        let publisher = persona.publisher().ok_or(AnonError::CapabilityDenied)?;
        let locator = ServiceLocatorV1::issue(
            request.network_id,
            &persona.did(),
            publisher,
            ServiceRole::PublicRead,
            1,
            request.endpoint,
            request.sequence,
            request.issued_at_ms,
            request.expires_at_ms,
        )?;
        LocatorBundle::new(&locator, &persona.root_kel(), &publisher.kel())
    }

    fn compose_public_post(&self, request: PublicPostRequest) -> Result<Object> {
        if request.text.is_empty() || request.text.len() > MAX_POST_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let persona = self.lock();
        let publisher = persona.publisher().ok_or(AnonError::CapabilityDenied)?;
        ObjectBuilder::new(ObjectType::POST)
            .timestamp_ms(request.timestamp_ms)
            .payload(Payload::Public(request.text.into_bytes()))
            .sign(&persona.did(), publisher)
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

    fn locator_req(seq: u64) -> PublicLocatorRequest {
        PublicLocatorRequest {
            network_id: NET,
            endpoint: OnionV3Endpoint::from_public_key([9; 32], 80).unwrap(),
            sequence: seq,
            issued_at_ms: 1_000,
            expires_at_ms: 2_000,
        }
    }

    #[test]
    fn a_typo_cannot_mint_a_new_identity_and_the_persona_survives_a_restart() {
        let d = dir("open");
        let path = d.join("owner/persona.secret");
        assert!(
            PersonaAuthority::open(&path, false).is_err(),
            "no create flag"
        );
        let a = PersonaAuthority::open(&path, true).unwrap();
        let did = a.persona();
        drop(a);
        // Reopening without `create` loads the same identity.
        let b = PersonaAuthority::open(&path, false).unwrap();
        assert_eq!(b.persona(), did);
        // A corrupt file is an error, never a fresh persona.
        std::fs::write(&path, b"junk").unwrap();
        assert!(PersonaAuthority::open(&path, true).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn issued_locators_verify_and_posts_are_public_signed_and_bounded() {
        let d = dir("issue");
        let a = PersonaAuthority::open(&d.join("p"), true).unwrap();
        let bundle = a.issue_public_locator(locator_req(3)).unwrap();
        let mut fresh = did_mini::FreshnessPins::new();
        let mut pins = crate::locator::LocatorPins::new();
        let v = bundle.verify(NET, 1_500, &mut fresh, &mut pins).unwrap();
        assert_eq!(*v.persona(), a.persona());
        // Bad windows are refused.
        let mut bad = locator_req(1);
        bad.expires_at_ms = bad.issued_at_ms;
        assert!(a.issue_public_locator(bad).is_err());
        let mut long = locator_req(1);
        long.expires_at_ms = long.issued_at_ms + MAX_LOCATOR_LIFETIME_MS + 1;
        assert!(a.issue_public_locator(long).is_err());

        let post = a
            .compose_public_post(PublicPostRequest {
                text: "<hello>".into(),
                timestamp_ms: 10,
            })
            .unwrap();
        assert_eq!(post.author_human, a.persona());
        assert!(matches!(post.payload, Payload::Public(_)));
        for text in [String::new(), "x".repeat(MAX_POST_BYTES + 1)] {
            assert!(a
                .compose_public_post(PublicPostRequest {
                    text,
                    timestamp_ms: 1
                })
                .is_err());
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn replacing_a_publisher_is_durable_and_a_root_only_persona_signs_nothing() {
        let d = dir("replace");
        let path = d.join("p");
        let a = PersonaAuthority::open(&path, true).unwrap();
        let old_post = a
            .compose_public_post(PublicPostRequest {
                text: "old".into(),
                timestamp_ms: 1,
            })
            .unwrap();
        let old_publisher = old_post.author_device.clone();
        a.replace_publisher().unwrap();
        // The new publisher signs; the old object no longer verifies as current.
        let new_post = a
            .compose_public_post(PublicPostRequest {
                text: "new".into(),
                timestamp_ms: 2,
            })
            .unwrap();
        assert_ne!(new_post.author_device, old_publisher);
        // Durable: a reopened authority has the new publisher and the old
        // one's history, and can endorse the old content.
        drop(a);
        let b = PersonaAuthority::open(&path, false).unwrap();
        let m = b
            .endorse_retired_content(&old_publisher, std::slice::from_ref(old_post.id()), 5)
            .unwrap();
        assert_eq!(m.objects, vec![old_post.id().clone()]);
        // Root-only: simulate by revoking directly.
        {
            let mut p = b.lock();
            p.revoke_publisher().unwrap();
        }
        assert_eq!(
            b.issue_public_locator(locator_req(1)).unwrap_err(),
            AnonError::CapabilityDenied
        );
        assert_eq!(
            b.compose_public_post(PublicPostRequest {
                text: "x".into(),
                timestamp_ms: 1
            })
            .unwrap_err(),
            AnonError::CapabilityDenied
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
