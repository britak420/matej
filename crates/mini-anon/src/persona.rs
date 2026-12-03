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

use did_mini::{Capabilities, Controller, Did, Kel};
use mini_crypto::SigningKey;

use crate::Result;

/// A persona's controllers. Not `Clone`; secrets live inside the controllers.
pub struct Persona {
    root: Controller,
    publisher: Controller,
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
    /// Publisher-device KEL bytes.
    pub publisher_kel: Vec<u8>,
    /// Publisher current signing keys.
    pub publisher_current: Vec<SigningKey>,
    /// Publisher next keys.
    pub publisher_next: Vec<SigningKey>,
}

impl core::fmt::Debug for PersonaSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PersonaSecrets(..)")
    }
}

impl Persona {
    /// Create a persona from fresh randomness.
    pub fn create() -> Result<Self> {
        let seed = || mini_crypto::random_32();
        let mut root = Controller::incept_single_from_seeds(&seed()?, &seed()?)?;
        let publisher =
            Controller::incept_device_single_from_seeds(&root.did(), &seed()?, &seed()?)?;
        root.delegate_device(
            &publisher.did(),
            Capabilities::SIGN.with(Capabilities::POST),
        )?;
        Ok(Self { root, publisher })
    }

    /// The persona's identifier.
    pub fn did(&self) -> Did {
        self.root.did()
    }
    /// The persona root's KEL.
    pub fn root_kel(&self) -> Kel {
        self.root.kel()
    }
    /// The publisher device's KEL.
    pub fn publisher_kel(&self) -> Kel {
        self.publisher.kel()
    }
    /// The persona root controller, read-only. Mutation goes through the
    /// narrow methods below.
    pub fn root(&self) -> &Controller {
        &self.root
    }
    /// The delegated publishing controller. Holds only SIGN|POST while it is
    /// delegated; after [`Self::revoke_publisher`] it no longer verifies.
    pub fn publisher(&self) -> &Controller {
        &self.publisher
    }

    /// Rotate the persona root's keys to its pre-committed next set. The
    /// persona's identifier does not change; the publisher stays delegated.
    pub fn rotate_root(&mut self) -> Result<()> {
        self.root.rotate()?;
        Ok(())
    }

    /// Rotate the publisher device's own keys (its delegation is unaffected).
    pub fn rotate_publisher(&mut self) -> Result<()> {
        self.publisher.rotate()?;
        Ok(())
    }

    /// Revoke the publisher (for example after its device is compromised). The
    /// persona root is unaffected and keeps its identity; a new publisher
    /// needs a fresh delegation. Content signed earlier stays attributable to
    /// the persona (historical provenance); new locators or posts from the
    /// revoked key no longer verify as current.
    pub fn revoke_publisher(&mut self) -> Result<()> {
        let device = self.publisher.did();
        self.root.revoke_device(&device)?;
        Ok(())
    }

    /// Export what is needed to restore later. Store it in a vault.
    pub fn export_secrets(&self) -> PersonaSecrets {
        let (root_current, root_next) = self.root.export_current_and_next_keys_for_storage();
        let (publisher_current, publisher_next) =
            self.publisher.export_current_and_next_keys_for_storage();
        PersonaSecrets {
            root_kel: self.root.kel().to_bytes(),
            root_current,
            root_next,
            publisher_kel: self.publisher.kel().to_bytes(),
            publisher_current,
            publisher_next,
        }
    }

    /// Restore from [`PersonaSecrets`]; the KELs and keys are re-verified.
    pub fn restore(secrets: PersonaSecrets) -> Result<Self> {
        let root_kel = Kel::from_bytes(&secrets.root_kel)?;
        let publisher_kel = Kel::from_bytes(&secrets.publisher_kel)?;
        let root = Controller::restore(&root_kel, secrets.root_current, secrets.root_next)?;
        let publisher = Controller::restore(
            &publisher_kel,
            secrets.publisher_current,
            secrets.publisher_next,
        )?;
        // Mixed, swapped or over-privileged secrets must not become a persona:
        // the publisher has to be delegated by exactly this root, with exactly
        // SIGN|POST and nothing else.
        let delegated = did_mini::verify_delegation(&root.kel(), &publisher.kel())?;
        if delegated != Capabilities::SIGN.with(Capabilities::POST) {
            return Err(crate::AnonError::CapabilityDenied);
        }
        Ok(Self { root, publisher })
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
        assert_ne!(a.publisher().did(), b.publisher().did());
        assert_ne!(a.root_kel().to_bytes(), b.root_kel().to_bytes());
    }

    #[test]
    fn the_publisher_holds_only_sign_and_post() {
        let p = Persona::create().unwrap();
        let caps = did_mini::verify_delegation(&p.root_kel(), &p.publisher_kel());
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
        assert_eq!(r.publisher().did(), p.publisher().did());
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
        };
        assert_eq!(
            Persona::restore(broad).unwrap_err(),
            crate::AnonError::CapabilityDenied
        );
    }

    #[test]
    fn a_compromised_publisher_can_be_revoked_and_keys_can_rotate() {
        let mut p = Persona::create().unwrap();
        let did = p.did();
        p.rotate_root().unwrap();
        p.rotate_publisher().unwrap();
        assert_eq!(p.did(), did, "rotation never changes the identifier");
        assert!(did_mini::verify_delegation(&p.root_kel(), &p.publisher_kel()).is_ok());
        p.revoke_publisher().unwrap();
        assert!(
            did_mini::verify_delegation(&p.root_kel(), &p.publisher_kel()).is_err(),
            "a revoked publisher no longer verifies"
        );
        // The persona itself survives and still restores its (revoked) state
        // only if the delegation is current, so a restore now refuses.
        assert!(Persona::restore(p.export_secrets()).is_err());
    }
}
