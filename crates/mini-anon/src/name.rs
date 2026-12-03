//! `.mininet.alt` names, persona labels, links and local petnames.
//!
//! `.alt` (RFC 9476) is a convention for non-DNS naming: it has no registry and
//! no exclusivity, and an unmodified browser does not resolve it. Authority
//! here comes from the identifier itself: the host label is the persona's own
//! self-certifying identifier in a hostname-safe encoding, so a link verifies
//! against a key history rather than against an operator's database.
//!
//! The label is `b` + lowercase unpadded base32 of the canonical multihash
//! bytes of the SCID (the `did:mini` SCID is mixed-case base58btc, which a
//! hostname would corrupt by folding case; the bytes are what is preserved).
//! For the current 34-byte BLAKE3 multihash that is 55 + 1 = 56 characters,
//! inside the 63-character DNS label limit. A longer future hash needs a new
//! marker, not truncation.

use std::collections::BTreeMap;

use did_mini::Did;
use mini_crypto::{encoding, Multihash};
use mini_objects::ObjectId;

use crate::{base32, AnonError, Result};

/// The name suffix.
pub const NAME_SUFFIX: &str = ".mininet.alt";
/// The URI scheme (a proposal: not registered; see the design note).
pub const LINK_SCHEME: &str = "mininet";
/// Maximum accepted link length.
pub const MAX_LINK_LEN: usize = 256;
/// Maximum DNS label length.
const MAX_LABEL_LEN: usize = 63;
/// Version/encoding marker of the label.
const LABEL_MARKER: char = 'b';

/// A canonical persona label.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PersonaLabel(String);

impl PersonaLabel {
    /// Label for a DID. Refuses a DID whose SCID is not in the canonical `z`
    /// (base58btc) form, because the label can only reconstruct that form: a
    /// round trip must never produce a different identifier string.
    pub fn from_did(did: &Did) -> Result<Self> {
        let bytes = encoding::decode(did.scid()).map_err(|_| AnonError::BadLabel)?;
        Multihash::from_bytes(&bytes).map_err(|_| AnonError::BadLabel)?;
        let canonical = encoding::encode('z', &bytes).map_err(|_| AnonError::BadLabel)?;
        if canonical != did.scid() {
            return Err(AnonError::BadLabel);
        }
        let label = format!("{LABEL_MARKER}{}", base32::encode(&bytes));
        if label.len() > MAX_LABEL_LEN {
            return Err(AnonError::BadLabel);
        }
        Ok(Self(label))
    }

    /// Parse a label. Lowercase only; anything not exactly canonical is refused.
    pub fn parse(label: &str) -> Result<Self> {
        if label.len() > MAX_LABEL_LEN || !label.starts_with(LABEL_MARKER) {
            return Err(AnonError::BadLabel);
        }
        let parsed = Self(label.to_string());
        // Decoding validates the alphabet, trailing bits and multihash; the
        // re-encode check rejects any alternative spelling of the same bytes.
        let did = parsed.did()?;
        if Self::from_did(&did)? != parsed {
            return Err(AnonError::BadLabel);
        }
        Ok(parsed)
    }

    /// The identity this label names, with its existing canonical bytes.
    pub fn did(&self) -> Result<Did> {
        let bytes = base32::decode(&self.0[1..]).map_err(|_| AnonError::BadLabel)?;
        Multihash::from_bytes(&bytes).map_err(|_| AnonError::BadLabel)?;
        let scid = encoding::encode('z', &bytes).map_err(|_| AnonError::BadLabel)?;
        Did::from_scid(&scid).map_err(|_| AnonError::BadLabel)
    }

    /// The label text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `<label>.mininet.alt`.
    pub fn hostname(&self) -> String {
        format!("{}{NAME_SUFFIX}", self.0)
    }
}

/// A parsed `mininet://<label>.mininet.alt[/o/<object-id>]` link. It carries
/// only public selectors: no token, credential, port, query or fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MininetLink {
    /// The persona the link names.
    pub persona: PersonaLabel,
    /// The exact object, or `None` for the persona's profile.
    pub object: Option<ObjectId>,
}

impl MininetLink {
    /// Parse a link. This is deliberately strict: every deviation (userinfo,
    /// port, percent-escape, query, fragment, backslash, control or non-ASCII
    /// character, wrong path shape) is refused rather than interpreted.
    pub fn parse(link: &str) -> Result<Self> {
        if link.len() > MAX_LINK_LEN || !link.is_ascii() {
            return Err(AnonError::BadLink);
        }
        if link
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'%' | b'\\' | b'?' | b'#' | b'@'))
        {
            return Err(AnonError::BadLink);
        }
        let (scheme, rest) = link.split_once("://").ok_or(AnonError::BadLink)?;
        if !scheme.eq_ignore_ascii_case(LINK_SCHEME) {
            return Err(AnonError::BadLink);
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        // Hostnames are case-insensitive; fold, then require the canonical form.
        let host = authority.to_ascii_lowercase();
        if host.contains(':') {
            return Err(AnonError::BadLink);
        }
        let label = host.strip_suffix(NAME_SUFFIX).ok_or(AnonError::BadLink)?;
        let persona = PersonaLabel::parse(label).map_err(|_| AnonError::BadLink)?;
        let object = match path {
            "" | "/" => None,
            p => {
                let id = p.strip_prefix("/o/").ok_or(AnonError::BadLink)?;
                if id.is_empty() || id.contains('/') {
                    return Err(AnonError::BadLink);
                }
                Some(ObjectId::parse(id).map_err(|_| AnonError::BadLink)?)
            }
        };
        Ok(Self { persona, object })
    }

    /// The canonical text of this link.
    pub fn to_link(&self) -> String {
        match &self.object {
            Some(id) => format!(
                "{LINK_SCHEME}://{}/o/{}",
                self.persona.hostname(),
                id.as_str()
            ),
            None => format!("{LINK_SCHEME}://{}/", self.persona.hostname()),
        }
    }
}

/// Maximum petname length.
pub const MAX_PETNAME_LEN: usize = 48;
/// Maximum number of petnames held.
pub const MAX_PETNAMES: usize = 4096;

/// Local, private petnames: a convenience mapping from a word the owner chose
/// to a verified identity. A petname claims nothing globally and is never sent
/// to a peer or a directory. ASCII only, so a lookalike spelling cannot be
/// confused with another entry.
#[derive(Debug, Default, Clone)]
pub struct Petnames {
    map: BTreeMap<String, Did>,
}

impl Petnames {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    fn valid(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= MAX_PETNAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' '))
            && !name.starts_with(' ')
            && !name.ends_with(' ')
            && !name.contains("  ")
    }

    /// Bind `name` to `did`. Refuses a malformed name, or an existing name
    /// pointing at a different identity (use [`Self::replace`] to rebind on purpose).
    pub fn insert(&mut self, name: &str, did: Did) -> Result<()> {
        if !Self::valid(name) {
            return Err(AnonError::Malformed);
        }
        let key = name.to_ascii_lowercase();
        match self.map.get(&key) {
            Some(existing) if *existing != did => Err(AnonError::SequenceConflict),
            Some(_) => Ok(()),
            None => {
                if self.map.len() >= MAX_PETNAMES {
                    return Err(AnonError::LimitExceeded);
                }
                self.map.insert(key, did);
                Ok(())
            }
        }
    }

    /// Rebind a name to a different identity on the owner's explicit action.
    pub fn replace(&mut self, name: &str, did: Did) -> Result<()> {
        if !Self::valid(name) {
            return Err(AnonError::Malformed);
        }
        let key = name.to_ascii_lowercase();
        if !self.map.contains_key(&key) && self.map.len() >= MAX_PETNAMES {
            return Err(AnonError::LimitExceeded);
        }
        self.map.insert(key, did);
        Ok(())
    }

    /// Look a name up (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&Did> {
        self.map.get(&name.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use did_mini::Controller;

    use super::*;

    fn did(seed: u8) -> Did {
        Controller::incept_single_from_seeds(&[seed; 32], &[seed.wrapping_add(1); 32])
            .unwrap()
            .did()
    }

    fn some_object_id() -> ObjectId {
        use did_mini::Capabilities;
        use mini_objects::{ObjectBuilder, ObjectType, Payload};
        let mut root = Controller::incept_single_from_seeds(&[3; 32], &[4; 32]).unwrap();
        let device =
            Controller::incept_device_single_from_seeds(&root.did(), &[5; 32], &[6; 32]).unwrap();
        root.delegate_device(&device.did(), Capabilities::primary())
            .unwrap();
        ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(b"x".to_vec()))
            .sign(&root.did(), &device)
            .unwrap()
            .id()
            .clone()
    }

    #[test]
    fn a_label_is_56_hostname_safe_characters_and_round_trips_the_exact_did() {
        let d = did(1);
        let label = PersonaLabel::from_did(&d).unwrap();
        assert_eq!(
            label.as_str().len(),
            56,
            "55 base32 characters plus the marker"
        );
        assert!(label
            .as_str()
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
        assert_eq!(label.did().unwrap(), d, "identity bytes are preserved");
        assert_eq!(PersonaLabel::parse(label.as_str()).unwrap(), label);
    }

    #[test]
    fn different_identities_never_share_a_label() {
        assert_ne!(
            PersonaLabel::from_did(&did(1)).unwrap(),
            PersonaLabel::from_did(&did(2)).unwrap()
        );
    }

    #[test]
    fn non_canonical_labels_are_refused() {
        let l = PersonaLabel::from_did(&did(1)).unwrap();
        let s = l.as_str();
        assert!(PersonaLabel::parse(&s.to_uppercase()).is_err(), "uppercase");
        assert!(PersonaLabel::parse(&s[1..]).is_err(), "marker missing");
        assert!(PersonaLabel::parse(&format!("{s}a")).is_err(), "too long");
        assert!(PersonaLabel::parse(&s[..s.len() - 1]).is_err(), "truncated");
        assert!(PersonaLabel::parse(&format!("{s}=")).is_err(), "padding");
        assert!(PersonaLabel::parse("").is_err());
        assert!(PersonaLabel::parse("bаааа").is_err(), "cyrillic lookalikes");
    }

    #[test]
    fn a_link_round_trips_and_names_the_exact_object() {
        let label = PersonaLabel::from_did(&did(1)).unwrap();
        let obj = some_object_id();
        let link = MininetLink {
            persona: label.clone(),
            object: Some(obj.clone()),
        };
        let text = link.to_link();
        assert!(text.starts_with("mininet://b"));
        assert!(text.contains(".mininet.alt/o/"));
        assert_eq!(MininetLink::parse(&text).unwrap(), link);
        // Profile link, and scheme/host case do not matter.
        let profile = format!("MININET://{}/", label.hostname().to_uppercase());
        assert_eq!(
            MininetLink::parse(&profile).unwrap(),
            MininetLink {
                persona: label,
                object: None
            }
        );
    }

    #[test]
    fn hostile_link_shapes_are_refused() {
        let label = PersonaLabel::from_did(&did(1)).unwrap();
        let host = label.hostname();
        let obj = some_object_id();
        let id = obj.as_str();
        for bad in [
            format!("http://{host}/"),                   // wrong scheme
            format!("mininet://{host}:8080/"),           // port
            format!("mininet://user@{host}/"),           // userinfo
            format!("mininet://{host}/?q=1"),            // query
            format!("mininet://{host}/#token"),          // fragment/token
            format!("mininet://{host}/o/{id}%2e"),       // percent-escape
            format!("mininet://{host}\\@evil.example/"), // backslash trick
            format!("mininet://{host}/o/"),              // empty id
            format!("mininet://{host}/o/{id}/extra"),    // extra path
            format!("mininet://{host}/x/{id}"),          // wrong path kind
            format!("mininet://{}.mininet.alt.evil.example/", label.as_str()), // suffix trick
            format!("mininet://{}.example.com/", label.as_str()), // wrong suffix
            format!("mininet://{host}/ "),               // whitespace
            format!("mininet://{host}/{}", "a".repeat(300)), // oversize
            format!("mininet://{host}/\u{e9}"),          // non-ASCII
            "mininet://localhost/".to_string(),
            "mininet://.mininet.alt/".to_string(),
        ] {
            assert!(MininetLink::parse(&bad).is_err(), "must refuse: {bad}");
        }
    }

    #[test]
    fn petnames_are_local_ascii_and_do_not_silently_rebind() {
        let mut p = Petnames::new();
        let (a, b) = (did(1), did(2));
        p.insert("Mira", a.clone()).unwrap();
        assert_eq!(p.get("mira"), Some(&a), "case-insensitive");
        assert!(
            p.insert("Mira", a.clone()).is_ok(),
            "same binding is idempotent"
        );
        assert_eq!(
            p.insert("mira", b.clone()),
            Err(AnonError::SequenceConflict),
            "a different identity under an existing name is refused"
        );
        p.replace("Mira", b.clone()).unwrap();
        assert_eq!(p.get("Mira"), Some(&b));
        for bad in [
            "",
            " lead",
            "trail ",
            "two  spaces",
            "Mírá",
            "a/b",
            &"x".repeat(49),
        ] {
            assert!(p.insert(bad, a.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn replace_cannot_grow_the_petname_table_past_its_limit() {
        let mut p = Petnames::new();
        let d = did(70);
        for i in 0..MAX_PETNAMES {
            p.insert(&format!("n{i}"), d.clone()).unwrap();
        }
        assert_eq!(
            p.replace("brand-new", d.clone()).unwrap_err(),
            AnonError::LimitExceeded
        );
        // Replacing an existing name is still allowed at the limit.
        assert!(p.replace("n0", did(71)).is_ok());
        assert_eq!(p.get("n0"), Some(&did(71)));
    }
}
