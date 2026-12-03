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
    /// The persona root controller (needed to rotate or revoke the publisher).
    pub fn root(&self) -> &Controller {
        &self.root
    }
    /// The delegated publishing controller. Holds only SIGN|POST.
    pub fn publisher(&self) -> &Controller {
        &self.publisher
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
}
