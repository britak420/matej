//! Signed service locators and durable rollback pins.
//!
//! A [`ServiceLocatorV1`] binds a public persona to the onion v3 endpoint that
//! serves it. It is a dial *hint*, never trust in itself: it is verified
//! against the persona's and the delegate's key histories (a KEL), the network
//! domain, a validity window, and a sequence number pinned durably per
//! `(network, persona, role)`, all before anything may be dialed. Nothing here
//! proves the service is live; only the Tor provider can establish that.
//!
//! What a locator cannot say, by construction: there is no field for an IP
//! address, a LAN address, a MAC address, the owner's private root, or the
//! owner's normal device. The endpoint type ([`OnionV3Endpoint`]) cannot
//! represent them and the wire decoder refuses any other endpoint tag.
//!
//! Freshness limit, stated plainly: a client seeing a persona for the first
//! time cannot know that a directory withheld a *newer* record or revocation
//! merely because an older signature verifies. Several sources reduce a single
//! dependency; they do not prove independent operators or defeat a full
//! eclipse.

use std::collections::BTreeMap;
use std::path::Path;

use did_mini::{verify_delegation, Capabilities, Controller, Did, FreshnessPins, IndexedSig, Kel};
use mini_crypto::{HashAlgorithm, Signature, SignatureSuite};

use crate::codec::{Reader, Writer};
use crate::onion::OnionV3Endpoint;
use crate::{AnonError, Result};

/// Wire version.
pub const LOCATOR_VERSION: u8 = 1;
/// Largest accepted locator.
pub const MAX_LOCATOR_BYTES: usize = 16 * 1024;
/// Largest accepted key-history proof (each of persona and delegate).
pub const MAX_KEL_PROOF_BYTES: usize = 256 * 1024;
/// Longest validity window a locator may claim.
pub const MAX_LOCATOR_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Tolerated clock skew into the future.
pub const MAX_LOCATOR_CLOCK_SKEW_MS: u64 = 30 * 1000;
/// Most signatures a locator may carry.
pub const MAX_LOCATOR_SIGNATURES: usize = 64;
/// Most conflict records retained in the pin store.
pub const MAX_CONFLICT_EVIDENCE: usize = 256;
/// Most pin entries retained.
pub const MAX_PINS: usize = 65_536;
/// Largest encoded locator bundle (locator plus both key histories, framing).
pub const MAX_BUNDLE_BYTES: usize = MAX_LOCATOR_BYTES + 2 * MAX_KEL_PROOF_BYTES + 16;
/// Largest valid pin file (generous per-entry bound over the entry caps).
pub const MAX_PIN_FILE_BYTES: u64 = (MAX_PINS as u64 + MAX_CONFLICT_EVIDENCE as u64) * 512 + 64;
const MAX_DID_BYTES: usize = 256;

const LOCATOR_DOMAIN: &[u8] = b"mini-anon/service-locator/v1";
const PINS_MAGIC: &[u8] = b"mini-anon/locator-pins/v1";

/// What a service offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceRole {
    /// The persona's own receipt-free public-read service.
    PublicRead = 1,
    /// A separately authorized replica of approved public content.
    Replica = 2,
}

impl ServiceRole {
    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Self::PublicRead),
            2 => Ok(Self::Replica),
            _ => Err(AnonError::Malformed),
        }
    }
}

/// A signed locator. Raw values are untrusted until [`Self::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceLocatorV1 {
    /// Network domain this record belongs to (never valid on another network).
    pub network_id: [u8; 32],
    /// The public persona the service speaks for.
    pub persona: Did,
    /// The persona's delegate that signed this record.
    pub delegate: Did,
    /// What is offered.
    pub role: ServiceRole,
    /// Protocol version spoken on the endpoint.
    pub protocol_version: u16,
    /// Where it is, as an onion service only.
    pub endpoint: OnionV3Endpoint,
    /// Monotonic per `(network, persona, role)`.
    pub sequence: u64,
    /// Issue time.
    pub issued_at_ms: u64,
    /// Expiry.
    pub expires_at_ms: u64,
    /// Delegate signatures.
    pub signatures: Vec<IndexedSig>,
}

/// A locator that passed every check. Only [`ServiceLocatorV1::verify`] makes
/// one; holding one is the precondition for asking the broker for a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceLocator {
    locator: ServiceLocatorV1,
    capabilities: Capabilities,
}

impl VerifiedServiceLocator {
    /// The persona.
    pub fn persona(&self) -> &Did {
        &self.locator.persona
    }
    /// The role.
    pub fn role(&self) -> ServiceRole {
        self.locator.role
    }
    /// The endpoint.
    pub fn endpoint(&self) -> &OnionV3Endpoint {
        &self.locator.endpoint
    }
    /// Expiry.
    pub fn expires_at_ms(&self) -> u64 {
        self.locator.expires_at_ms
    }
    /// The network domain.
    pub fn network_id(&self) -> [u8; 32] {
        self.locator.network_id
    }
    /// The sequence.
    pub fn sequence(&self) -> u64 {
        self.locator.sequence
    }
    /// The delegate's verified capabilities.
    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }
    /// The underlying record.
    pub fn locator(&self) -> &ServiceLocatorV1 {
        &self.locator
    }
}

fn validate_window(issued: u64, expires: u64, now: u64) -> Result<()> {
    if expires <= issued || expires - issued > MAX_LOCATOR_LIFETIME_MS {
        return Err(AnonError::LimitExceeded);
    }
    if issued > now.saturating_add(MAX_LOCATOR_CLOCK_SKEW_MS) {
        return Err(AnonError::NotYetValid);
    }
    if now > expires {
        return Err(AnonError::Expired);
    }
    Ok(())
}

impl ServiceLocatorV1 {
    /// Issue a locator. `delegate` must be a device delegated by `persona`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        network_id: [u8; 32],
        persona: &Did,
        delegate: &Controller,
        role: ServiceRole,
        protocol_version: u16,
        endpoint: OnionV3Endpoint,
        sequence: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self> {
        if delegate.delegator().is_none_or(|d| d != persona) {
            return Err(AnonError::IdentityMismatch);
        }
        validate_window(issued_at_ms, expires_at_ms, issued_at_ms)?;
        let mut locator = Self {
            network_id,
            persona: persona.clone(),
            delegate: delegate.did(),
            role,
            protocol_version,
            endpoint,
            sequence,
            issued_at_ms,
            expires_at_ms,
            signatures: Vec::new(),
        };
        locator.signatures = delegate.sign_message(&locator.signing_bytes()?);
        if locator.signatures.is_empty() || locator.signatures.len() > MAX_LOCATOR_SIGNATURES {
            return Err(AnonError::LimitExceeded);
        }
        Ok(locator)
    }

    /// Verify everything before a dial may happen: network, identity binding,
    /// window, key-history freshness, delegation and capability, signature, and
    /// last the durable sequence pin (so a forged record cannot poison the pin).
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        expected_network: [u8; 32],
        now_ms: u64,
        persona_kel: &Kel,
        delegate_kel: &Kel,
        freshness: &mut FreshnessPins,
        pins: &mut LocatorPins,
    ) -> Result<VerifiedServiceLocator> {
        if self.network_id != expected_network {
            return Err(AnonError::WrongNetwork);
        }
        if persona_kel.did() != self.persona || delegate_kel.did() != self.delegate {
            return Err(AnonError::IdentityMismatch);
        }
        validate_window(self.issued_at_ms, self.expires_at_ms, now_ms)?;
        freshness.check_and_pin(persona_kel)?;
        freshness.check_and_pin(delegate_kel)?;
        let capabilities = verify_delegation(persona_kel, delegate_kel)?;
        if !capabilities.contains(Capabilities::SIGN) {
            return Err(AnonError::CapabilityDenied);
        }
        delegate_kel.verify_message(&self.signing_bytes()?, &self.signatures)?;
        pins.check_and_pin(
            PinKey::new(self.network_id, &self.persona, self.role),
            self.sequence,
            self.digest()?,
        )?;
        Ok(VerifiedServiceLocator {
            locator: self.clone(),
            capabilities,
        })
    }

    fn digest(&self) -> Result<[u8; 32]> {
        // Pin the signed payload only, never the signature witnesses: the same
        // signed record re-encoded with signatures reordered or trimmed must
        // not look like a different record (a forged "conflict").
        let bytes = self.signing_bytes()?;
        let d = HashAlgorithm::Blake3.digest(&bytes);
        d.as_slice().try_into().map_err(|_| AnonError::Malformed)
    }

    fn encode_unsigned(&self, w: &mut Writer) -> Result<()> {
        w.raw(&self.network_id);
        w.string(self.persona.as_str())?;
        w.string(self.delegate.as_str())?;
        w.u8(self.role as u8);
        w.u16(self.protocol_version);
        self.endpoint.write(w);
        w.u64(self.sequence);
        w.u64(self.issued_at_ms);
        w.u64(self.expires_at_ms);
        Ok(())
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(LOCATOR_DOMAIN);
        w.u8(LOCATOR_VERSION);
        self.encode_unsigned(&mut w)?;
        Ok(w.finish())
    }

    /// Canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.signatures.is_empty() || self.signatures.len() > MAX_LOCATOR_SIGNATURES {
            return Err(AnonError::LimitExceeded);
        }
        let mut w = Writer::new();
        w.u8(LOCATOR_VERSION);
        self.encode_unsigned(&mut w)?;
        w.u16(u16::try_from(self.signatures.len()).map_err(|_| AnonError::LimitExceeded)?);
        for s in &self.signatures {
            w.u32(s.index);
            w.u8(s.signature.suite().tag());
            w.bytes(&s.signature.to_bytes())?;
        }
        let bytes = w.finish();
        if bytes.len() > MAX_LOCATOR_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        Ok(bytes)
    }

    /// Decode, refusing anything that does not re-encode to the same bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_LOCATOR_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != LOCATOR_VERSION {
            return Err(AnonError::UnsupportedVersion);
        }
        let network_id: [u8; 32] = r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
        let persona = Did::parse(r.string(MAX_DID_BYTES)?)?;
        let delegate = Did::parse(r.string(MAX_DID_BYTES)?)?;
        let role = ServiceRole::from_tag(r.u8()?)?;
        let protocol_version = r.u16()?;
        let endpoint = OnionV3Endpoint::read(&mut r)?;
        let sequence = r.u64()?;
        let issued_at_ms = r.u64()?;
        let expires_at_ms = r.u64()?;
        let count = r.u16()? as usize;
        if count == 0 || count > MAX_LOCATOR_SIGNATURES {
            return Err(AnonError::LimitExceeded);
        }
        let mut signatures = Vec::with_capacity(count.min(8));
        for _ in 0..count {
            let index = r.u32()?;
            let suite = SignatureSuite::from_tag(r.u8()?)?;
            let signature = Signature::from_suite_bytes(suite, r.bytes(suite.signature_len())?)?;
            signatures.push(IndexedSig { index, signature });
        }
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        let locator = Self {
            network_id,
            persona,
            delegate,
            role,
            protocol_version,
            endpoint,
            sequence,
            issued_at_ms,
            expires_at_ms,
            signatures,
        };
        if locator.to_bytes()?.as_slice() != bytes {
            return Err(AnonError::Malformed);
        }
        Ok(locator)
    }
}

/// A locator plus the bounded key-history proof a first-time client needs:
/// the persona's and the delegate's KELs. References alone are insufficient.
#[derive(Debug, Clone)]
pub struct LocatorBundle {
    /// Canonical locator bytes.
    pub locator: Vec<u8>,
    /// The persona's KEL.
    pub persona_kel: Vec<u8>,
    /// The delegate's KEL.
    pub delegate_kel: Vec<u8>,
}

impl LocatorBundle {
    /// Bundle a locator with the key histories needed to verify it.
    pub fn new(locator: &ServiceLocatorV1, persona_kel: &Kel, delegate_kel: &Kel) -> Result<Self> {
        let bundle = Self {
            locator: locator.to_bytes()?,
            persona_kel: persona_kel.to_bytes(),
            delegate_kel: delegate_kel.to_bytes(),
        };
        if bundle.persona_kel.len() > MAX_KEL_PROOF_BYTES
            || bundle.delegate_kel.len() > MAX_KEL_PROOF_BYTES
        {
            return Err(AnonError::LimitExceeded);
        }
        Ok(bundle)
    }

    /// Canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.bytes(&self.locator)?;
        w.bytes(&self.persona_kel)?;
        w.bytes(&self.delegate_kel)?;
        Ok(w.finish())
    }

    /// Decode with every part bounded before allocation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        let locator = r.bytes(MAX_LOCATOR_BYTES)?.to_vec();
        let persona_kel = r.bytes(MAX_KEL_PROOF_BYTES)?.to_vec();
        let delegate_kel = r.bytes(MAX_KEL_PROOF_BYTES)?.to_vec();
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(Self {
            locator,
            persona_kel,
            delegate_kel,
        })
    }

    /// Decode and verify in one step.
    pub fn verify(
        &self,
        expected_network: [u8; 32],
        now_ms: u64,
        freshness: &mut FreshnessPins,
        pins: &mut LocatorPins,
    ) -> Result<VerifiedServiceLocator> {
        let locator = ServiceLocatorV1::from_bytes(&self.locator)?;
        let persona_kel = Kel::from_bytes(&self.persona_kel)?;
        let delegate_kel = Kel::from_bytes(&self.delegate_kel)?;
        locator.verify(
            expected_network,
            now_ms,
            &persona_kel,
            &delegate_kel,
            freshness,
            pins,
        )
    }
}

/// What a pin is keyed by: per network, persona and role. Persona and role are
/// independent so one persona's rollback cannot be masked by another's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PinKey {
    network_id: [u8; 32],
    persona: String,
    role: ServiceRole,
}

impl PinKey {
    fn new(network_id: [u8; 32], persona: &Did, role: ServiceRole) -> Self {
        Self {
            network_id,
            persona: persona.as_str().to_string(),
            role,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pin {
    sequence: u64,
    digest: [u8; 32],
}

/// Two different records claiming the same sequence. Kept so the evidence of
/// equivocation survives a restart; it is never silently discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEvidence {
    /// The slot.
    pub key: PinKey,
    /// The contested sequence.
    pub sequence: u64,
    /// Digest of the record already pinned.
    pub pinned_digest: [u8; 32],
    /// Digest of the conflicting record.
    pub other_digest: [u8; 32],
}

/// Durable per-`(network, persona, role)` sequence pins. A restart must not
/// reopen a rollback window, so [`Self::save`] / [`Self::load`] persist it.
#[derive(Debug, Default, Clone)]
pub struct LocatorPins {
    pins: BTreeMap<PinKey, Pin>,
    conflicts: Vec<ConflictEvidence>,
}

impl LocatorPins {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The pinned sequence for a slot, if any.
    pub fn pinned_sequence(
        &self,
        network_id: [u8; 32],
        persona: &Did,
        role: ServiceRole,
    ) -> Option<u64> {
        self.pins
            .get(&PinKey::new(network_id, persona, role))
            .map(|p| p.sequence)
    }

    /// Retained conflict evidence.
    pub fn conflicts(&self) -> &[ConflictEvidence] {
        &self.conflicts
    }

    fn check_and_pin(&mut self, key: PinKey, sequence: u64, digest: [u8; 32]) -> Result<()> {
        match self.pins.get(&key).copied() {
            Some(p) if sequence < p.sequence => Err(AnonError::Rollback),
            Some(p) if sequence == p.sequence && digest != p.digest => {
                if self.conflicts.len() < MAX_CONFLICT_EVIDENCE {
                    self.conflicts.push(ConflictEvidence {
                        key,
                        sequence,
                        pinned_digest: p.digest,
                        other_digest: digest,
                    });
                }
                Err(AnonError::SequenceConflict)
            }
            Some(p) if sequence == p.sequence => Ok(()),
            _ => {
                if !self.pins.contains_key(&key) && self.pins.len() >= MAX_PINS {
                    return Err(AnonError::LimitExceeded);
                }
                self.pins.insert(key, Pin { sequence, digest });
                Ok(())
            }
        }
    }

    /// Canonical bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(PINS_MAGIC);
        w.u32(u32::try_from(self.pins.len()).map_err(|_| AnonError::LimitExceeded)?);
        for (k, p) in &self.pins {
            w.raw(&k.network_id);
            w.string(&k.persona)?;
            w.u8(k.role as u8);
            w.u64(p.sequence);
            w.raw(&p.digest);
        }
        w.u32(u32::try_from(self.conflicts.len()).map_err(|_| AnonError::LimitExceeded)?);
        for c in &self.conflicts {
            w.raw(&c.key.network_id);
            w.string(&c.key.persona)?;
            w.u8(c.key.role as u8);
            w.u64(c.sequence);
            w.raw(&c.pinned_digest);
            w.raw(&c.other_digest);
        }
        Ok(w.finish())
    }

    /// Decode, bounded.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take(PINS_MAGIC.len())? != PINS_MAGIC {
            return Err(AnonError::Malformed);
        }
        let n = r.u32()? as usize;
        if n > MAX_PINS {
            return Err(AnonError::LimitExceeded);
        }
        let mut pins = BTreeMap::new();
        for _ in 0..n {
            let network_id: [u8; 32] = r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
            let persona = r.string(MAX_DID_BYTES)?.to_string();
            let role = ServiceRole::from_tag(r.u8()?)?;
            let sequence = r.u64()?;
            let digest: [u8; 32] = r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
            pins.insert(
                PinKey {
                    network_id,
                    persona,
                    role,
                },
                Pin { sequence, digest },
            );
        }
        let m = r.u32()? as usize;
        if m > MAX_CONFLICT_EVIDENCE {
            return Err(AnonError::LimitExceeded);
        }
        let mut conflicts = Vec::with_capacity(m.min(16));
        for _ in 0..m {
            let network_id: [u8; 32] = r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
            let persona = r.string(MAX_DID_BYTES)?.to_string();
            let role = ServiceRole::from_tag(r.u8()?)?;
            let sequence = r.u64()?;
            let pinned_digest: [u8; 32] =
                r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
            let other_digest: [u8; 32] =
                r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
            conflicts.push(ConflictEvidence {
                key: PinKey {
                    network_id,
                    persona,
                    role,
                },
                sequence,
                pinned_digest,
                other_digest,
            });
        }
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(Self { pins, conflicts })
    }

    /// Persist durably: contents are flushed before the rename and the
    /// directory entry after it (`mini_durable::atomic_replace`), so a crash
    /// cannot lose a pin that `save` reported as written.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        mini_durable::atomic_replace(path, &bytes)?;
        Ok(())
    }

    /// Load; a missing file is an empty store, a corrupt file is an error (it is
    /// never treated as "no pins", which would reopen a rollback window).
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read;
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(e.into()),
        };
        // Read at most one byte past the largest valid file, so a corrupt or
        // hostile file cannot make startup allocate its whole length.
        let mut bytes = Vec::new();
        file.take(MAX_PIN_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_PIN_FILE_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        Self::from_bytes(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: [u8; 32] = [7; 32];
    const NOW: u64 = 1_000_000;

    struct Fixture {
        persona: Controller,
        delegate: Controller,
    }

    fn fixture() -> Fixture {
        let mut persona = Controller::incept_single_from_seeds(&[11; 32], &[12; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[13; 32], &[14; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        Fixture { persona, delegate }
    }

    fn endpoint(tag: u8) -> OnionV3Endpoint {
        OnionV3Endpoint::from_public_key([tag; 32], 8080).unwrap()
    }

    fn issue(f: &Fixture, seq: u64, tag: u8) -> ServiceLocatorV1 {
        ServiceLocatorV1::issue(
            NET,
            &f.persona.did(),
            &f.delegate,
            ServiceRole::PublicRead,
            1,
            endpoint(tag),
            seq,
            NOW - 10,
            NOW + 60_000,
        )
        .unwrap()
    }

    fn verify(
        l: &ServiceLocatorV1,
        f: &Fixture,
        pins: &mut LocatorPins,
    ) -> Result<VerifiedServiceLocator> {
        l.verify(
            NET,
            NOW,
            &f.persona.kel(),
            &f.delegate.kel(),
            &mut FreshnessPins::new(),
            pins,
        )
    }

    #[test]
    fn a_valid_locator_verifies_and_round_trips_canonically() {
        let f = fixture();
        let l = issue(&f, 1, 1);
        let back = ServiceLocatorV1::from_bytes(&l.to_bytes().unwrap()).unwrap();
        assert_eq!(back, l);
        let v = verify(&l, &f, &mut LocatorPins::new()).unwrap();
        assert_eq!(v.persona(), &f.persona.did());
        assert_eq!(v.endpoint(), &endpoint(1));
        assert_eq!(v.role(), ServiceRole::PublicRead);
    }

    #[test]
    fn a_locator_for_another_network_is_refused() {
        let f = fixture();
        let l = issue(&f, 1, 1);
        let r = l.verify(
            [9; 32],
            NOW,
            &f.persona.kel(),
            &f.delegate.kel(),
            &mut FreshnessPins::new(),
            &mut LocatorPins::new(),
        );
        assert_eq!(r.unwrap_err(), AnonError::WrongNetwork);
    }

    #[test]
    fn substituting_the_persona_or_delegate_key_history_is_refused() {
        let f = fixture();
        let other = Controller::incept_single_from_seeds(&[21; 32], &[22; 32]).unwrap();
        let l = issue(&f, 1, 1);
        let r = l.verify(
            NET,
            NOW,
            &other.kel(),
            &f.delegate.kel(),
            &mut FreshnessPins::new(),
            &mut LocatorPins::new(),
        );
        assert_eq!(r.unwrap_err(), AnonError::IdentityMismatch);
    }

    #[test]
    fn a_tampered_endpoint_fails_the_signature() {
        let f = fixture();
        let mut l = issue(&f, 1, 1);
        l.endpoint = endpoint(2);
        assert!(verify(&l, &f, &mut LocatorPins::new()).is_err());
    }

    #[test]
    fn expired_not_yet_valid_and_overlong_windows_are_refused() {
        let f = fixture();
        let l = issue(&f, 1, 1);
        let late = l.verify(
            NET,
            NOW + 10 * 60_000,
            &f.persona.kel(),
            &f.delegate.kel(),
            &mut FreshnessPins::new(),
            &mut LocatorPins::new(),
        );
        assert_eq!(late.unwrap_err(), AnonError::Expired);
        let early = l.verify(
            NET,
            NOW - 10 * 60_000,
            &f.persona.kel(),
            &f.delegate.kel(),
            &mut FreshnessPins::new(),
            &mut LocatorPins::new(),
        );
        assert_eq!(early.unwrap_err(), AnonError::NotYetValid);
        let too_long = ServiceLocatorV1::issue(
            NET,
            &f.persona.did(),
            &f.delegate,
            ServiceRole::PublicRead,
            1,
            endpoint(1),
            1,
            NOW,
            NOW + MAX_LOCATOR_LIFETIME_MS + 1,
        );
        assert_eq!(too_long.unwrap_err(), AnonError::LimitExceeded);
    }

    #[test]
    fn a_delegate_without_sign_capability_is_refused() {
        let mut persona = Controller::incept_single_from_seeds(&[31; 32], &[32; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[33; 32], &[34; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::POST)
            .unwrap();
        let f = Fixture { persona, delegate };
        let l = issue(&f, 1, 1);
        assert_eq!(
            verify(&l, &f, &mut LocatorPins::new()).unwrap_err(),
            AnonError::CapabilityDenied
        );
    }

    #[test]
    fn rollback_and_equal_sequence_conflicts_are_rejected_and_remembered() {
        let f = fixture();
        let mut pins = LocatorPins::new();
        verify(&issue(&f, 5, 1), &f, &mut pins).unwrap();
        // Older: rollback.
        assert_eq!(
            verify(&issue(&f, 4, 1), &f, &mut pins).unwrap_err(),
            AnonError::Rollback
        );
        // Same sequence, different endpoint: conflict, evidence kept.
        assert_eq!(
            verify(&issue(&f, 5, 2), &f, &mut pins).unwrap_err(),
            AnonError::SequenceConflict
        );
        assert_eq!(pins.conflicts().len(), 1);
        // The identical record again is idempotent; a newer one advances.
        assert!(verify(&issue(&f, 5, 1), &f, &mut pins).is_ok());
        assert!(verify(&issue(&f, 6, 2), &f, &mut pins).is_ok());
        assert_eq!(
            pins.pinned_sequence(NET, &f.persona.did(), ServiceRole::PublicRead),
            Some(6)
        );
    }

    #[test]
    fn a_forged_record_cannot_poison_the_pin() {
        let f = fixture();
        let other = fixture_other();
        let mut pins = LocatorPins::new();
        // A bogus record claiming a huge sequence for this persona, signed by an
        // unrelated key: it fails before the pin is touched.
        let mut forged = issue(&f, 1, 1);
        forged.sequence = u64::MAX;
        forged.signatures = other.delegate.sign_message(b"not the real signing bytes");
        assert!(verify(&forged, &f, &mut pins).is_err());
        assert_eq!(
            pins.pinned_sequence(NET, &f.persona.did(), ServiceRole::PublicRead),
            None
        );
        assert!(verify(&issue(&f, 1, 1), &f, &mut pins).is_ok());
    }

    fn fixture_other() -> Fixture {
        let mut persona = Controller::incept_single_from_seeds(&[41; 32], &[42; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[43; 32], &[44; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN)
            .unwrap();
        Fixture { persona, delegate }
    }

    #[test]
    fn pins_survive_a_restart_and_a_corrupt_file_is_not_treated_as_empty() {
        let f = fixture();
        let dir = std::env::temp_dir().join(format!("mini-anon-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pins.bin");
        let mut pins = LocatorPins::new();
        verify(&issue(&f, 9, 1), &f, &mut pins).unwrap();
        let _ = verify(&issue(&f, 9, 2), &f, &mut pins);
        pins.save(&path).unwrap();

        let mut reloaded = LocatorPins::load(&path).unwrap();
        assert_eq!(
            verify(&issue(&f, 8, 1), &f, &mut reloaded).unwrap_err(),
            AnonError::Rollback,
            "no rollback window reopens after a restart"
        );
        assert_eq!(reloaded.conflicts().len(), 1, "conflict evidence persisted");

        // Missing file: empty. Corrupt file: an error, never "no pins".
        assert!(LocatorPins::load(&dir.join("absent.bin"))
            .unwrap()
            .conflicts()
            .is_empty());
        std::fs::write(&path, b"garbage").unwrap();
        assert!(LocatorPins::load(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_wire_decoder_refuses_trailing_bytes_truncation_and_ip_endpoints() {
        let f = fixture();
        let bytes = issue(&f, 1, 1).to_bytes().unwrap();
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(ServiceLocatorV1::from_bytes(&trailing).is_err());
        assert!(ServiceLocatorV1::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        // Rewrite the endpoint tag byte (right after the fixed prefix) to IPv4.
        let persona_len = f.persona.did().as_str().len();
        let delegate_len = f.delegate.did().as_str().len();
        let tag_at = 1 + 32 + 4 + persona_len + 4 + delegate_len + 1 + 2;
        assert_eq!(bytes[tag_at], 1, "test offset points at the endpoint tag");
        let mut ip = bytes.clone();
        ip[tag_at] = 4;
        assert!(ServiceLocatorV1::from_bytes(&ip).is_err());
    }

    #[test]
    fn a_bundle_carries_the_proof_and_verifies_in_one_step() {
        let f = fixture();
        let l = issue(&f, 1, 1);
        let bundle = LocatorBundle::new(&l, &f.persona.kel(), &f.delegate.kel()).unwrap();
        let again = LocatorBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
        let v = again
            .verify(NET, NOW, &mut FreshnessPins::new(), &mut LocatorPins::new())
            .unwrap();
        assert_eq!(v.endpoint(), &endpoint(1));
        // Oversized proof parts are refused before allocation.
        let mut huge = Writer::new();
        huge.bytes(&bundle.locator).unwrap();
        huge.u32((MAX_KEL_PROOF_BYTES + 1) as u32);
        assert!(LocatorBundle::from_bytes(&huge.finish()).is_err());
    }

    #[test]
    fn the_pin_digest_ignores_signature_witnesses() {
        let f = fixture();
        let l = issue(&f, 1, 0);
        let mut stripped = l.clone();
        stripped.signatures.clear();
        assert_eq!(l.digest().unwrap(), stripped.digest().unwrap());
        let mut other = l.clone();
        other.sequence += 1;
        assert_ne!(l.digest().unwrap(), other.digest().unwrap());
    }

    #[test]
    fn pins_are_flushed_by_save_and_an_oversized_file_is_refused_without_reading_it_all() {
        let dir = std::env::temp_dir().join(format!("mini-anon-pins-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pins.bin");
        LocatorPins::new().save(&path).unwrap();
        assert!(LocatorPins::load(&path).is_ok());
        let huge = dir.join("huge.bin");
        let file = std::fs::File::create(&huge).unwrap();
        file.set_len(MAX_PIN_FILE_BYTES + 10).unwrap();
        assert_eq!(
            LocatorPins::load(&huge).unwrap_err(),
            AnonError::LimitExceeded
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
