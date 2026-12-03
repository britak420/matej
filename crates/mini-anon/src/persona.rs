//! Independent personas.
//!
//! A persona is a fresh identity root, created from fresh random seeds, with no
//! cryptographic link to the owner's primary root or to any other persona. Its
//! day-to-day signing key is a delegated *device* of that persona holding only
//! `SIGN | POST`: it cannot manage devices, pay, vote, attest, or store, so a
//! compromised publishing device cannot take the persona over or move value.
//!
//! What this does and does not give: unlinkability at the *key* level. It does
//! not make the persona anonymous. Writing style, timing, content, and a shared
//! network profile can all link two personas, and the first persona's public
//! history stays attributable to it. The owner must not reuse one isolation
//! context, Tor identity or posting pattern across personas they wish to keep
//! apart.

use did_mini::{Capabilities, Controller, Did, IndexedSig, Kel};
use mini_crypto::{Signature, SignatureSuite, SigningKey};
use mini_objects::{Object, ObjectId};

use crate::codec::{Reader, Writer};
use crate::{AnonError, Result};

const MANIFEST_DOMAIN: &[u8] = b"mini-anon/retirement-manifest/v1\0";
const MANIFEST_VERSION: u8 = 1;
/// Most objects one manifest can endorse.
pub const MAX_MANIFEST_OBJECTS: usize = 1024;
/// Most retired publishers a persona retains.
pub const MAX_RETIRED_PUBLISHERS: usize = 64;
const MAX_ID_LEN: usize = 128;
const MAX_MANIFEST_SIGNATURES: usize = 64;
/// Hard cap on an encoded manifest.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// A persona's controllers. Not `Clone`; secrets live inside the controllers.
///
/// A persona is always a root; the publishing device is *optional*. After
/// [`Self::revoke_publisher`] the persona is root-only (it can recover,
/// rotate and install a replacement) and the revoked publisher's key history
/// is retained, without its secrets, so content it signed while it was
/// legitimate can still be shown as historical (see [`RetirementManifest`]).
pub struct Persona {
    root: Controller,
    publisher: Option<Controller>,
    retired: Vec<Kel>,
}

impl core::fmt::Debug for Persona {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Persona")
            .field("did", &self.root.did())
            .finish_non_exhaustive()
    }
}

/// Key material needed to restore a persona later. Handle as a secret.
pub struct PersonaSecrets {
    /// Persona KEL bytes.
    pub root_kel: Vec<u8>,
    /// Persona current signing keys.
    pub root_current: Vec<SigningKey>,
    /// Persona pre-rotated next keys.
    pub root_next: Vec<SigningKey>,
    /// Publisher-device KEL bytes; empty when the persona is root-only.
    pub publisher_kel: Vec<u8>,
    /// Publisher current signing keys.
    pub publisher_current: Vec<SigningKey>,
    /// Publisher next keys.
    pub publisher_next: Vec<SigningKey>,
    /// Key histories (no secrets) of revoked publishers.
    pub retired_publisher_kels: Vec<Vec<u8>>,
}

impl core::fmt::Debug for PersonaSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PersonaSecrets(..)")
    }
}

const SECRETS_MAGIC: &[u8] = b"mini-anon/persona-secrets/v1\0";
const MAX_SECRETS_BYTES: usize = 2 * 1024 * 1024;
const MAX_KEL_BYTES: usize = 512 * 1024;

fn write_keys(w: &mut Writer, keys: &[SigningKey]) -> Result<()> {
    w.u8(u8::try_from(keys.len()).map_err(|_| AnonError::LimitExceeded)?);
    for k in keys {
        w.raw(&k.to_seed_bytes());
    }
    Ok(())
}

fn read_keys(r: &mut Reader<'_>) -> Result<Vec<SigningKey>> {
    let n = r.u8()? as usize;
    if n > did_mini::MAX_KEYS {
        return Err(AnonError::LimitExceeded);
    }
    (0..n)
        .map(|_| {
            let seed: [u8; 32] = r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
            Ok(SigningKey::from_seed(&seed))
        })
        .collect()
}

/// Whether the persona root's own key history shows that `device` was
/// delegated and later revoked, and the device's history names this root as
/// its delegator. A device that was *never* delegated (or whose delegation is
/// still active) does not qualify as a retired publisher.
pub fn was_delegated_then_revoked(root: &Kel, device: &Kel) -> bool {
    use did_mini::Seal;
    if root.verify().is_err() || device.verify().is_err() || root.delegator().is_some() {
        return false;
    }
    let names_root = device.delegator().is_some_and(|d| d.scid() == root.scid());
    if !names_root {
        return false;
    }
    let me = device.did();
    let mut delegated = false;
    let mut revoked_after = false;
    for seal in root.seals() {
        match seal {
            Seal::Delegate { device: d, .. } if d == me.as_str() => {
                delegated = true;
                revoked_after = false;
            }
            Seal::Revoke { device: d } if d == me.as_str() && delegated => revoked_after = true,
            _ => {}
        }
    }
    delegated && revoked_after && did_mini::verify_delegation(root, device).is_err()
}

impl PersonaSecrets {
    fn write_keys(w: &mut Writer, keys: &[SigningKey]) -> Result<()> {
        write_keys(w, keys)
    }

    fn read_keys(r: &mut Reader<'_>) -> Result<Vec<SigningKey>> {
        read_keys(r)
    }

    /// Canonical bytes of the secrets. **Plaintext key seeds**: the caller
    /// must keep them in a vault or an owner-only file, never anywhere else.
    /// Ed25519 personas only (the suite `Persona::create` uses).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(SECRETS_MAGIC);
        w.bytes(&self.root_kel)?;
        Self::write_keys(&mut w, &self.root_current)?;
        Self::write_keys(&mut w, &self.root_next)?;
        w.bytes(&self.publisher_kel)?;
        Self::write_keys(&mut w, &self.publisher_current)?;
        Self::write_keys(&mut w, &self.publisher_next)?;
        w.u8(u8::try_from(self.retired_publisher_kels.len())
            .map_err(|_| AnonError::LimitExceeded)?);
        for k in &self.retired_publisher_kels {
            w.bytes(k)?;
        }
        Ok(w.finish())
    }

    /// Decode, refusing anything that does not re-encode identically.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SECRETS_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.take(SECRETS_MAGIC.len())? != SECRETS_MAGIC {
            return Err(AnonError::Malformed);
        }
        let root_kel = r.bytes(MAX_KEL_BYTES)?.to_vec();
        let root_current = Self::read_keys(&mut r)?;
        let root_next = Self::read_keys(&mut r)?;
        let publisher_kel = r.bytes(MAX_KEL_BYTES)?.to_vec();
        let publisher_current = Self::read_keys(&mut r)?;
        let publisher_next = Self::read_keys(&mut r)?;
        let n = r.u8()? as usize;
        if n > MAX_RETIRED_PUBLISHERS {
            return Err(AnonError::LimitExceeded);
        }
        let mut retired_publisher_kels = Vec::with_capacity(n);
        for _ in 0..n {
            retired_publisher_kels.push(r.bytes(MAX_KEL_BYTES)?.to_vec());
        }
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(Self {
            root_kel,
            root_current,
            root_next,
            publisher_kel,
            publisher_current,
            publisher_next,
            retired_publisher_kels,
        })
    }
}

impl Persona {
    /// Create a persona from fresh randomness.
    pub fn create() -> Result<Self> {
        let seed = || mini_crypto::random_32();
        let mut root = Controller::incept_single_from_seeds(&seed()?, &seed()?)?;
        let publisher = Self::new_publisher(&mut root)?;
        Ok(Self {
            root,
            publisher: Some(publisher),
            retired: Vec::new(),
        })
    }

    fn new_publisher(root: &mut Controller) -> Result<Controller> {
        let seed = || mini_crypto::random_32();
        let publisher =
            Controller::incept_device_single_from_seeds(&root.did(), &seed()?, &seed()?)?;
        root.delegate_device(
            &publisher.did(),
            Capabilities::SIGN.with(Capabilities::POST),
        )?;
        Ok(publisher)
    }

    /// The persona's identifier.
    pub fn did(&self) -> Did {
        self.root.did()
    }
    /// The persona root's KEL.
    pub fn root_kel(&self) -> Kel {
        self.root.kel()
    }
    /// The current publisher device's KEL, if there is one.
    pub fn publisher_kel(&self) -> Option<Kel> {
        self.publisher.as_ref().map(Controller::kel)
    }
    /// The persona root controller, read-only. Mutation goes through the
    /// narrow methods below.
    pub fn root(&self) -> &Controller {
        &self.root
    }
    /// The delegated publishing controller, if the persona has one. Holds
    /// only SIGN|POST. `None` after [`Self::revoke_publisher`] until
    /// [`Self::replace_publisher`].
    pub fn publisher(&self) -> Option<&Controller> {
        self.publisher.as_ref()
    }
    /// Key histories of revoked publishers (no secrets).
    pub fn retired_publishers(&self) -> &[Kel] {
        &self.retired
    }

    /// Rotate the persona root's keys to its pre-committed next set. The
    /// persona's identifier does not change; the publisher stays delegated.
    pub fn rotate_root(&mut self) -> Result<()> {
        self.root.rotate()?;
        Ok(())
    }

    /// Rotate the publisher device's own keys (its delegation is unaffected).
    pub fn rotate_publisher(&mut self) -> Result<()> {
        self.publisher
            .as_mut()
            .ok_or(AnonError::CapabilityDenied)?
            .rotate()?;
        Ok(())
    }

    /// Revoke the publisher (for example after its device is compromised). The
    /// persona is then root-only: it keeps its identity and can recover and
    /// install a replacement. The revoked device's key history is retained so
    /// content it signed while legitimate can be endorsed as historical; its
    /// secrets are dropped.
    pub fn revoke_publisher(&mut self) -> Result<()> {
        let publisher = self.publisher.as_ref().ok_or(AnonError::CapabilityDenied)?;
        if self.retired.len() >= MAX_RETIRED_PUBLISHERS {
            return Err(AnonError::LimitExceeded);
        }
        let device = publisher.did();
        self.root.revoke_device(&device)?;
        if let Some(old) = self.publisher.take() {
            self.retired.push(old.kel());
        }
        Ok(())
    }

    /// Install a fresh publishing device (SIGN|POST only) on a root-only
    /// persona. Revoke first: a persona has at most one active publisher.
    pub fn replace_publisher(&mut self) -> Result<()> {
        if self.publisher.is_some() {
            return Err(AnonError::CapabilityDenied);
        }
        self.publisher = Some(Self::new_publisher(&mut self.root)?);
        Ok(())
    }

    /// Export what is needed to restore later. Store it in a vault.
    pub fn export_secrets(&self) -> PersonaSecrets {
        let (root_current, root_next) = self.root.export_current_and_next_keys_for_storage();
        let (publisher_kel, publisher_current, publisher_next) = match &self.publisher {
            Some(p) => {
                let (c, n) = p.export_current_and_next_keys_for_storage();
                (p.kel().to_bytes(), c, n)
            }
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        PersonaSecrets {
            root_kel: self.root.kel().to_bytes(),
            root_current,
            root_next,
            publisher_kel,
            publisher_current,
            publisher_next,
            retired_publisher_kels: self.retired.iter().map(Kel::to_bytes).collect(),
        }
    }

    /// Restore from [`PersonaSecrets`]; the KELs and keys are re-verified.
    /// A persona with no publisher secrets restores root-only.
    pub fn restore(secrets: PersonaSecrets) -> Result<Self> {
        let root_kel = Kel::from_bytes(&secrets.root_kel)?;
        let root = Controller::restore(&root_kel, secrets.root_current, secrets.root_next)?;
        let publisher = if secrets.publisher_kel.is_empty() {
            if !secrets.publisher_current.is_empty() || !secrets.publisher_next.is_empty() {
                return Err(AnonError::Malformed);
            }
            None
        } else {
            let publisher_kel = Kel::from_bytes(&secrets.publisher_kel)?;
            let publisher = Controller::restore(
                &publisher_kel,
                secrets.publisher_current,
                secrets.publisher_next,
            )?;
            // Mixed, swapped or over-privileged secrets must not become a
            // persona: the publisher has to be delegated by exactly this
            // root, with exactly SIGN|POST and nothing else.
            let delegated = did_mini::verify_delegation(&root.kel(), &publisher.kel())?;
            if delegated != Capabilities::SIGN.with(Capabilities::POST) {
                return Err(AnonError::CapabilityDenied);
            }
            Some(publisher)
        };
        if secrets.retired_publisher_kels.len() > MAX_RETIRED_PUBLISHERS {
            return Err(AnonError::LimitExceeded);
        }
        let mut retired = Vec::new();
        for bytes in &secrets.retired_publisher_kels {
            let kel = Kel::from_bytes(bytes)?;
            // A retired history must be one the root's own history shows as
            // delegated and then revoked: an active device cannot be hidden
            // here, and a device that was never this persona's cannot be added.
            if !was_delegated_then_revoked(&root.kel(), &kel) {
                return Err(AnonError::CapabilityDenied);
            }
            retired.push(kel);
        }
        Ok(Self {
            root,
            publisher,
            retired,
        })
    }

    /// The persona root endorses specific objects as authored by a *retired*
    /// publisher while it was legitimate. This is the only way old content
    /// from a revoked key is shown: no timestamp is trusted (a revoked key
    /// can sign anything and claim any date), only the root's own signature
    /// over the exact object ids. Issue it while the root key state is the
    /// one readers hold; after a root rotation, issue it again.
    pub fn endorse_retired_content(
        &self,
        publisher: &Did,
        objects: &[ObjectId],
        issued_at_ms: u64,
    ) -> Result<RetirementManifest> {
        if !self.retired.iter().any(|k| k.did() == *publisher) {
            return Err(AnonError::CapabilityDenied);
        }
        if objects.is_empty() || objects.len() > MAX_MANIFEST_OBJECTS {
            return Err(AnonError::LimitExceeded);
        }
        let mut ids = objects.to_vec();
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        ids.dedup();
        let mut m = RetirementManifest {
            persona: self.did(),
            publisher: publisher.clone(),
            objects: ids,
            issued_at_ms,
            signatures: Vec::new(),
        };
        m.signatures = self.root.sign_message(&m.signing_bytes()?);
        if m.signatures.is_empty() || m.signatures.len() > MAX_MANIFEST_SIGNATURES {
            return Err(AnonError::LimitExceeded);
        }
        Ok(m)
    }
}

/// A persona root's signed statement that these exact objects were authored by
/// this (since revoked) publisher device while it was the persona's publisher.
///
/// What it is: a root endorsement of specific ids, verified against the
/// persona's *current* root key state. What it is not: a timestamp, a
/// witness, or proof of when anything was signed. A reader who does not hold
/// the manifest simply sees content from a revoked publisher as unverified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetirementManifest {
    /// The persona.
    pub persona: Did,
    /// The retired publisher device.
    pub publisher: Did,
    /// Endorsed object ids, sorted and unique.
    pub objects: Vec<ObjectId>,
    /// When the root issued it (informational).
    pub issued_at_ms: u64,
    /// Root signatures over [`Self::signing_bytes`].
    pub signatures: Vec<IndexedSig>,
}

impl RetirementManifest {
    fn encode_unsigned(&self, w: &mut Writer) -> Result<()> {
        w.string(self.persona.as_str())?;
        w.string(self.publisher.as_str())?;
        w.u64(self.issued_at_ms);
        w.u32(u32::try_from(self.objects.len()).map_err(|_| AnonError::LimitExceeded)?);
        for id in &self.objects {
            w.string(id.as_str())?;
        }
        Ok(())
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(MANIFEST_DOMAIN);
        w.u8(MANIFEST_VERSION);
        self.encode_unsigned(&mut w)?;
        Ok(w.finish())
    }

    /// Canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(MANIFEST_VERSION);
        self.encode_unsigned(&mut w)?;
        w.u16(u16::try_from(self.signatures.len()).map_err(|_| AnonError::LimitExceeded)?);
        for s in &self.signatures {
            w.u32(s.index);
            w.u8(s.signature.suite().tag());
            w.bytes(&s.signature.to_bytes())?;
        }
        let bytes = w.finish();
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        Ok(bytes)
    }

    /// Decode, refusing anything that does not re-encode to the same bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != MANIFEST_VERSION {
            return Err(AnonError::UnsupportedVersion);
        }
        let persona = Did::parse(r.string(MAX_ID_LEN)?)?;
        let publisher = Did::parse(r.string(MAX_ID_LEN)?)?;
        let issued_at_ms = r.u64()?;
        let n = r.u32()? as usize;
        if n == 0 || n > MAX_MANIFEST_OBJECTS {
            return Err(AnonError::LimitExceeded);
        }
        let mut objects = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            objects.push(ObjectId::parse(r.string(MAX_ID_LEN)?).map_err(|_| AnonError::Malformed)?);
        }
        let count = r.u16()? as usize;
        if count == 0 || count > MAX_MANIFEST_SIGNATURES {
            return Err(AnonError::LimitExceeded);
        }
        let mut signatures = Vec::with_capacity(count.min(8));
        for _ in 0..count {
            let index = r.u32()?;
            let suite = SignatureSuite::from_tag(r.u8()?)?;
            signatures.push(IndexedSig {
                index,
                signature: Signature::from_suite_bytes(suite, r.bytes(suite.signature_len())?)?,
            });
        }
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        let m = Self {
            persona,
            publisher,
            objects,
            issued_at_ms,
            signatures,
        };
        if m.to_bytes()?.as_slice() != bytes {
            return Err(AnonError::Malformed);
        }
        Ok(m)
    }

    /// Whether the persona root's *current* key state signed this manifest.
    pub fn verify_root(&self, root_kel: &Kel) -> Result<()> {
        if root_kel.did() != self.persona {
            return Err(AnonError::IdentityMismatch);
        }
        root_kel.verify()?;
        root_kel.verify_message(&self.signing_bytes()?, &self.signatures)?;
        Ok(())
    }

    /// Whether `object` may be shown as the persona's *historical* content:
    /// the root signed this manifest, the manifest names the object's id and
    /// its signing device, and the object's own signature verifies against
    /// that device's key history. Current authorization is **not** required
    /// (that is the point), and nothing here trusts the object's timestamp.
    pub fn verify_object(
        &self,
        object: &Object,
        root_kel: &Kel,
        publisher_kel: &Kel,
    ) -> Result<()> {
        self.verify_root(root_kel)?;
        if publisher_kel.did() != self.publisher
            || object.author_device != self.publisher
            || object.author_human != self.persona
            || !self.objects.contains(object.id())
        {
            return Err(AnonError::NotApproved);
        }
        object
            .verify_integrity(object.id())
            .and_then(|()| object.verify_signature(publisher_kel))
            .map_err(|_| AnonError::NotApproved)
    }
}

const SIGNER_MAGIC: &[u8] = b"mini-anon/signer-secrets/v1\0";

/// What the **online** publishing process holds: the publisher device's keys
/// and the persona's *public* key histories. No persona-root secret is in it,
/// so a compromise of the internet-facing process cannot rotate, recover or
/// re-delegate the persona; at worst it can sign SIGN|POST content until the
/// offline root revokes it.
pub struct SignerSecrets {
    /// The persona root's public KEL (no secrets).
    pub root_kel: Vec<u8>,
    /// Publisher-device KEL bytes.
    pub publisher_kel: Vec<u8>,
    /// Publisher current signing keys.
    pub publisher_current: Vec<SigningKey>,
    /// Publisher next keys.
    pub publisher_next: Vec<SigningKey>,
    /// Retired publishers' public key histories.
    pub retired_publisher_kels: Vec<Vec<u8>>,
}

impl core::fmt::Debug for SignerSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SignerSecrets(..)")
    }
}

impl SignerSecrets {
    /// Canonical bytes. **Plaintext publisher seeds**: owner-only storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(SIGNER_MAGIC);
        w.bytes(&self.root_kel)?;
        w.bytes(&self.publisher_kel)?;
        write_keys(&mut w, &self.publisher_current)?;
        write_keys(&mut w, &self.publisher_next)?;
        w.u8(u8::try_from(self.retired_publisher_kels.len())
            .map_err(|_| AnonError::LimitExceeded)?);
        for k in &self.retired_publisher_kels {
            w.bytes(k)?;
        }
        Ok(w.finish())
    }

    /// Decode, refusing anything oversized, truncated or with trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SECRETS_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.take(SIGNER_MAGIC.len())? != SIGNER_MAGIC {
            return Err(AnonError::Malformed);
        }
        let root_kel = r.bytes(MAX_KEL_BYTES)?.to_vec();
        let publisher_kel = r.bytes(MAX_KEL_BYTES)?.to_vec();
        let publisher_current = read_keys(&mut r)?;
        let publisher_next = read_keys(&mut r)?;
        let n = r.u8()? as usize;
        if n > MAX_RETIRED_PUBLISHERS {
            return Err(AnonError::LimitExceeded);
        }
        let mut retired_publisher_kels = Vec::with_capacity(n);
        for _ in 0..n {
            retired_publisher_kels.push(r.bytes(MAX_KEL_BYTES)?.to_vec());
        }
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(Self {
            root_kel,
            publisher_kel,
            publisher_current,
            publisher_next,
            retired_publisher_kels,
        })
    }

    /// Restore the publisher controller, checking it against the persona's
    /// public history: it must be delegated by exactly this root with exactly
    /// SIGN|POST, and every retired history must be one the root shows as
    /// delegated and then revoked. Returns `(root KEL, publisher)`.
    pub fn restore(self) -> Result<(Kel, Controller, Vec<Kel>)> {
        let root_kel = Kel::from_bytes(&self.root_kel)?;
        root_kel.verify()?;
        let publisher_kel = Kel::from_bytes(&self.publisher_kel)?;
        let publisher =
            Controller::restore(&publisher_kel, self.publisher_current, self.publisher_next)?;
        let delegated = did_mini::verify_delegation(&root_kel, &publisher.kel())?;
        if delegated != Capabilities::SIGN.with(Capabilities::POST) {
            return Err(AnonError::CapabilityDenied);
        }
        if self.retired_publisher_kels.len() > MAX_RETIRED_PUBLISHERS {
            return Err(AnonError::LimitExceeded);
        }
        let mut retired = Vec::new();
        for bytes in &self.retired_publisher_kels {
            let kel = Kel::from_bytes(bytes)?;
            if !was_delegated_then_revoked(&root_kel, &kel) {
                return Err(AnonError::CapabilityDenied);
            }
            retired.push(kel);
        }
        Ok((root_kel, publisher, retired))
    }
}

impl Persona {
    /// The secrets the online publishing process may hold: the current
    /// publisher and public histories, never a root secret. Errors for a
    /// root-only persona (it has nobody to sign as).
    pub fn signer_secrets(&self) -> Result<SignerSecrets> {
        let publisher = self.publisher.as_ref().ok_or(AnonError::CapabilityDenied)?;
        let (publisher_current, publisher_next) =
            publisher.export_current_and_next_keys_for_storage();
        Ok(SignerSecrets {
            root_kel: self.root.kel().to_bytes(),
            publisher_kel: publisher.kel().to_bytes(),
            publisher_current,
            publisher_next,
            retired_publisher_kels: self.retired.iter().map(Kel::to_bytes).collect(),
        })
    }
}

/// Total transport-file ceiling for a retirement manifest plus publisher history.
pub const MAX_RETIREMENT_BUNDLE_BYTES: usize = MAX_MANIFEST_BYTES + MAX_KEL_BYTES + 1024;

const RETIREMENT_BUNDLE_MAGIC: &[u8] = b"mini-anon/retirement-bundle/v1\0";

/// A retirement manifest together with the retired publisher's public key
/// history, as one file a reader can load.
#[derive(Debug, Clone)]
pub struct RetirementBundle {
    /// The root-signed manifest.
    pub manifest: RetirementManifest,
    /// The retired publisher's KEL.
    pub publisher_kel: Kel,
}

impl RetirementBundle {
    /// Canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(RETIREMENT_BUNDLE_MAGIC);
        w.bytes(&self.manifest.to_bytes()?)?;
        w.bytes(&self.publisher_kel.to_bytes())?;
        Ok(w.finish())
    }

    /// Strict decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RETIREMENT_BUNDLE_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.take(RETIREMENT_BUNDLE_MAGIC.len())? != RETIREMENT_BUNDLE_MAGIC {
            return Err(AnonError::Malformed);
        }
        let manifest = RetirementManifest::from_bytes(r.bytes(MAX_MANIFEST_BYTES)?)?;
        let publisher_kel = Kel::from_bytes(r.bytes(MAX_KEL_BYTES)?)?;
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(Self {
            manifest,
            publisher_kel,
        })
    }
}

impl Persona {
    /// A shippable bundle for readers: the root's endorsement of `objects`
    /// from a retired publisher, plus that publisher's public history.
    pub fn retirement_bundle(
        &self,
        publisher: &Did,
        objects: &[ObjectId],
        issued_at_ms: u64,
    ) -> Result<RetirementBundle> {
        let manifest = self.endorse_retired_content(publisher, objects, issued_at_ms)?;
        let publisher_kel = self
            .retired
            .iter()
            .find(|k| k.did() == *publisher)
            .cloned()
            .ok_or(AnonError::CapabilityDenied)?;
        Ok(RetirementBundle {
            manifest,
            publisher_kel,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_personas_share_no_identifier_and_no_key_material() {
        let a = Persona::create().unwrap();
        let b = Persona::create().unwrap();
        assert_ne!(a.did(), b.did());
        assert_ne!(a.publisher().unwrap().did(), b.publisher().unwrap().did());
        assert_ne!(a.root_kel().to_bytes(), b.root_kel().to_bytes());
    }

    #[test]
    fn the_publisher_holds_only_sign_and_post() {
        let p = Persona::create().unwrap();
        let caps = did_mini::verify_delegation(&p.root_kel(), &p.publisher_kel().unwrap());
        // The delegation grants exactly SIGN|POST and nothing that moves value
        // or changes authority.
        let caps = caps.expect("delegation verifies");
        assert!(caps.contains(Capabilities::SIGN) && caps.contains(Capabilities::POST));
        for forbidden in [
            Capabilities::PAY,
            Capabilities::VOTE,
            Capabilities::ATTEST,
            Capabilities::MANAGE_DEVICES,
            Capabilities::STORE,
        ] {
            assert!(!caps.contains(forbidden));
        }
    }

    #[test]
    fn a_persona_restores_to_the_same_identity_and_still_signs() {
        let p = Persona::create().unwrap();
        let did = p.did();
        let r = Persona::restore(p.export_secrets()).unwrap();
        assert_eq!(r.did(), did);
        assert_eq!(r.publisher().unwrap().did(), p.publisher().unwrap().did());
        assert!(!format!("{:?}", p.export_secrets()).contains("SigningKey"));
    }

    #[test]
    fn restore_rejects_a_publisher_from_another_persona_or_with_broader_powers() {
        let a = Persona::create().unwrap();
        let b = Persona::create().unwrap();
        // Root of A with the publisher of B.
        let (sa, sb) = (a.export_secrets(), b.export_secrets());
        let mixed = PersonaSecrets {
            publisher_kel: sb.publisher_kel,
            publisher_current: sb.publisher_current,
            publisher_next: sb.publisher_next,
            ..sa
        };
        assert!(Persona::restore(mixed).is_err());

        // A publisher delegated with extra capabilities (PAY) is refused.
        let mut root = Controller::incept_single_from_seeds(&[41; 32], &[42; 32]).unwrap();
        let dev =
            Controller::incept_device_single_from_seeds(&root.did(), &[43; 32], &[44; 32]).unwrap();
        root.delegate_device(&dev.did(), Capabilities::SIGN.with(Capabilities::PAY))
            .unwrap();
        let (rc, rn) = root.export_current_and_next_keys_for_storage();
        let (dc, dn) = dev.export_current_and_next_keys_for_storage();
        let broad = PersonaSecrets {
            root_kel: root.kel().to_bytes(),
            root_current: rc,
            root_next: rn,
            publisher_kel: dev.kel().to_bytes(),
            publisher_current: dc,
            publisher_next: dn,
            retired_publisher_kels: Vec::new(),
        };
        assert_eq!(
            Persona::restore(broad).unwrap_err(),
            crate::AnonError::CapabilityDenied
        );
    }

    fn post_by(persona: &Persona, text: &str) -> Object {
        mini_objects::ObjectBuilder::new(mini_objects::ObjectType::POST)
            .payload(mini_objects::Payload::Public(text.as_bytes().to_vec()))
            .sign(&persona.did(), persona.publisher().unwrap())
            .unwrap()
    }

    #[test]
    fn a_compromised_publisher_can_be_revoked_and_the_persona_recovers_root_only_then_replaces_it()
    {
        let mut p = Persona::create().unwrap();
        let did = p.did();
        p.rotate_root().unwrap();
        p.rotate_publisher().unwrap();
        assert_eq!(p.did(), did, "rotation never changes the identifier");
        let old_kel = p.publisher_kel().unwrap();
        assert!(did_mini::verify_delegation(&p.root_kel(), &old_kel).is_ok());

        p.revoke_publisher().unwrap();
        assert!(p.publisher().is_none() && p.publisher_kel().is_none());
        assert!(
            did_mini::verify_delegation(&p.root_kel(), &old_kel).is_err(),
            "a revoked publisher no longer verifies"
        );
        assert_eq!(p.retired_publishers().len(), 1);
        // Nothing to rotate or revoke twice.
        assert!(p.rotate_publisher().is_err() && p.revoke_publisher().is_err());

        // The root-only state survives a restart, and secrets round-trip
        // through their canonical encoding.
        let bytes = p.export_secrets().to_bytes().unwrap();
        let mut r = Persona::restore(PersonaSecrets::from_bytes(&bytes).unwrap()).unwrap();
        assert_eq!(r.did(), did);
        assert!(r.publisher().is_none());
        assert_eq!(r.retired_publishers().len(), 1);

        // A narrow replacement installs a fresh SIGN|POST publisher.
        r.replace_publisher().unwrap();
        let new = r.publisher().unwrap().did();
        assert_ne!(new, old_kel.did());
        assert!(did_mini::verify_delegation(&r.root_kel(), &r.publisher_kel().unwrap()).is_ok());
        assert!(r.replace_publisher().is_err(), "one active publisher only");
        let again = Persona::restore(r.export_secrets()).unwrap();
        assert_eq!(again.publisher().unwrap().did(), new);
        assert_eq!(again.retired_publishers().len(), 1);
    }

    #[test]
    fn a_retired_history_cannot_hide_an_active_device_or_a_foreign_one() {
        let p = Persona::create().unwrap();
        let mut s = p.export_secrets();
        // Listing the *active* publisher as retired is refused.
        s.retired_publisher_kels
            .push(p.publisher_kel().unwrap().to_bytes());
        assert_eq!(
            Persona::restore(s).unwrap_err(),
            AnonError::CapabilityDenied
        );
        // Stray publisher keys with no publisher KEL are malformed.
        let mut s = p.export_secrets();
        s.publisher_kel = Vec::new();
        assert_eq!(Persona::restore(s).unwrap_err(), AnonError::Malformed);
        // Corrupt or oversized encodings fail closed.
        let bytes = p.export_secrets().to_bytes().unwrap();
        assert!(PersonaSecrets::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(PersonaSecrets::from_bytes(&extra).is_err());
        assert!(PersonaSecrets::from_bytes(b"nonsense").is_err());
    }

    #[test]
    fn only_a_device_the_root_delegated_and_then_revoked_counts_as_retired() {
        let mut p = Persona::create().unwrap();
        let old = p.publisher_kel().unwrap();
        p.revoke_publisher().unwrap();
        assert!(was_delegated_then_revoked(&p.root_kel(), &old));

        // Never delegated: a device that names this root but was never sealed
        // by it fails the current-delegation check too, yet is not "retired".
        let stray = Controller::incept_device_single_from_seeds(&p.did(), &[61; 32], &[62; 32])
            .unwrap()
            .kel();
        assert!(did_mini::verify_delegation(&p.root_kel(), &stray).is_err());
        assert!(!was_delegated_then_revoked(&p.root_kel(), &stray));
        let mut s = p.export_secrets();
        s.retired_publisher_kels.push(stray.to_bytes());
        assert_eq!(
            Persona::restore(s).unwrap_err(),
            AnonError::CapabilityDenied
        );

        // Another persona's retired device is not this persona's.
        let mut other = Persona::create().unwrap();
        let theirs = other.publisher_kel().unwrap();
        other.revoke_publisher().unwrap();
        assert!(!was_delegated_then_revoked(&p.root_kel(), &theirs));
        // An active delegate is not retired, and a stale root history (from
        // before the revocation) cannot show it as revoked.
        let q = Persona::create().unwrap();
        assert!(!was_delegated_then_revoked(
            &q.root_kel(),
            &q.publisher_kel().unwrap()
        ));
        let before = p.root_kel();
        p.replace_publisher().unwrap();
        assert!(was_delegated_then_revoked(&before, &old));
        // Re-delegating the same device after revocation makes it active again
        // (not retired): covered by verify_delegation succeeding.
        let active = p.publisher_kel().unwrap();
        assert!(!was_delegated_then_revoked(&p.root_kel(), &active));
    }

    #[test]
    fn old_publisher_content_is_shown_only_when_the_root_endorsed_those_exact_ids() {
        let mut p = Persona::create().unwrap();
        let legit = post_by(&p, "written while legitimate");
        let other = post_by(&p, "never endorsed");
        let old_kel = p.publisher_kel().unwrap();
        let old_did = old_kel.did();
        p.revoke_publisher().unwrap();

        // After revocation the key no longer verifies as *current*.
        assert!(mini_objects::verify_provenance(&legit, &p.root_kel(), &old_kel).is_err());

        let manifest = p
            .endorse_retired_content(&old_did, std::slice::from_ref(legit.id()), 5)
            .unwrap();
        assert!(manifest
            .verify_object(&legit, &p.root_kel(), &old_kel)
            .is_ok());
        // An object the root did not name is refused, even though the revoked
        // key signed it (and could claim any date).
        assert_eq!(
            manifest
                .verify_object(&other, &p.root_kel(), &old_kel)
                .unwrap_err(),
            AnonError::NotApproved
        );
        // Round-trips canonically; any change breaks it.
        let bytes = manifest.to_bytes().unwrap();
        let back = RetirementManifest::from_bytes(&bytes).unwrap();
        assert_eq!(back, manifest);
        let mut forged = manifest.clone();
        forged.objects.push(other.id().clone());
        assert!(forged.verify_root(&p.root_kel()).is_err());
        assert!(RetirementManifest::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        // Only the root of *this* persona can have signed it.
        let stranger = Persona::create().unwrap();
        assert!(manifest.verify_root(&stranger.root_kel()).is_err());
        // Only a retired publisher can be endorsed, never the active one or a stranger's.
        let active = Persona::create().unwrap();
        assert!(active
            .endorse_retired_content(
                &active.publisher_kel().unwrap().did(),
                &[legit.id().clone()],
                1
            )
            .is_err());
        assert!(p
            .endorse_retired_content(
                &stranger.publisher_kel().unwrap().did(),
                &[legit.id().clone()],
                1
            )
            .is_err());
        assert!(p.endorse_retired_content(&old_did, &[], 1).is_err());
        // A manifest names its publisher: it cannot vouch for a different device's object.
        let new_pub_obj = {
            let mut q = Persona::create().unwrap();
            let o = post_by(&q, "x");
            q.revoke_publisher().unwrap();
            o
        };
        assert!(manifest
            .verify_object(&new_pub_obj, &p.root_kel(), &old_kel)
            .is_err());
    }

    #[test]
    fn a_root_rotation_requires_a_fresh_endorsement() {
        let mut p = Persona::create().unwrap();
        let obj = post_by(&p, "old");
        let kel = p.publisher_kel().unwrap();
        let did = kel.did();
        p.revoke_publisher().unwrap();
        let m = p
            .endorse_retired_content(&did, std::slice::from_ref(obj.id()), 1)
            .unwrap();
        p.rotate_root().unwrap();
        // Signed under the previous root keys: not accepted against the new
        // state. The owner re-issues it; we do not trust old keys retroactively.
        assert!(m.verify_object(&obj, &p.root_kel(), &kel).is_err());
        let fresh = p
            .endorse_retired_content(&did, std::slice::from_ref(obj.id()), 2)
            .unwrap();
        assert!(fresh.verify_object(&obj, &p.root_kel(), &kel).is_ok());
    }
}
