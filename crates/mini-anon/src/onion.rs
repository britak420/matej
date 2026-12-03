//! Tor v3 onion endpoint: a validated hostname plus a port.
//!
//! A v3 onion address is `base32(pubkey || checksum || version) + ".onion"`
//! where `version = 3` and
//! `checksum = SHA3-256(".onion checksum" || pubkey || version)[..2]`
//! (Tor rend-spec-v3). This type exists so an endpoint can only ever be an
//! onion service: there is no representation for an IP address, a LAN address
//! or an arbitrary URL, which is how "no IP alternative in a locator" is
//! enforced by construction instead of by a check someone could forget.
//!
//! This validates the address *format and checksum*. It does not prove a
//! service is live (only the Tor provider can) and does not check that the key
//! is a valid curve point; Tor itself rejects those when connecting.

use sha3::{Digest, Sha3_256};

use crate::{base32, AnonError, Result};

/// Length of the base32 host label of a v3 onion address.
pub const ONION_V3_LABEL_LEN: usize = 56;
const VERSION: u8 = 3;
const CHECKSUM_PREFIX: &[u8] = b".onion checksum";
/// Wire tag for an onion v3 endpoint. No other endpoint kind exists here.
pub(crate) const ENDPOINT_TAG_ONION_V3: u8 = 1;

/// A validated Tor v3 onion service endpoint.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OnionV3Endpoint {
    public_key: [u8; 32],
    port: u16,
}

impl core::fmt::Debug for OnionV3Endpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OnionV3Endpoint({}:{})", self.hostname(), self.port)
    }
}

fn checksum(public_key: &[u8; 32]) -> [u8; 2] {
    let mut hasher = Sha3_256::new();
    hasher.update(CHECKSUM_PREFIX);
    hasher.update(public_key);
    hasher.update([VERSION]);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

impl OnionV3Endpoint {
    /// Build from the service public key (as a hidden-service key file holds it).
    pub fn from_public_key(public_key: [u8; 32], port: u16) -> Result<Self> {
        if port == 0 {
            return Err(AnonError::BadOnion);
        }
        Ok(Self { public_key, port })
    }

    /// Parse `<56 base32 chars>.onion` (or the bare 56-char label). Lowercase
    /// only: an uppercase spelling is refused instead of silently folded.
    pub fn parse(host: &str, port: u16) -> Result<Self> {
        let label = host.strip_suffix(".onion").unwrap_or(host);
        if label.len() != ONION_V3_LABEL_LEN {
            return Err(AnonError::BadOnion);
        }
        let raw = base32::decode(label).map_err(|_| AnonError::BadOnion)?;
        if raw.len() != 35 || raw[34] != VERSION {
            return Err(AnonError::BadOnion);
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&raw[..32]);
        if raw[32..34] != checksum(&public_key) {
            return Err(AnonError::BadOnion);
        }
        Self::from_public_key(public_key, port)
    }

    /// The `<label>.onion` hostname.
    pub fn hostname(&self) -> String {
        let mut raw = Vec::with_capacity(35);
        raw.extend_from_slice(&self.public_key);
        raw.extend_from_slice(&checksum(&self.public_key));
        raw.push(VERSION);
        format!("{}.onion", base32::encode(&raw))
    }

    /// The virtual port on the onion service.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The service public key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub(crate) fn write(&self, w: &mut crate::codec::Writer) {
        w.u8(ENDPOINT_TAG_ONION_V3);
        w.raw(&self.public_key);
        w.u16(self.port);
    }

    /// Read an endpoint. Any tag other than onion v3 (for example one that would
    /// have carried an IP address) is refused before the rest is interpreted.
    pub(crate) fn read(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        if r.u8()? != ENDPOINT_TAG_ONION_V3 {
            return Err(AnonError::BadOnion);
        }
        let public_key: [u8; 32] = r.take(32)?.try_into().map_err(|_| AnonError::Malformed)?;
        let port = r.u16()?;
        Self::from_public_key(public_key, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A well-known real v3 address (DuckDuckGo's onion service): proves the
    // checksum implementation against an address Tor itself accepts.
    const REAL: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";

    #[test]
    fn a_real_v3_address_validates_and_round_trips() {
        let e = OnionV3Endpoint::parse(&format!("{REAL}.onion"), 80).unwrap();
        assert_eq!(e.hostname(), format!("{REAL}.onion"));
        assert_eq!(e.port(), 80);
        // The bare label is accepted too and means the same endpoint.
        assert_eq!(OnionV3Endpoint::parse(REAL, 80).unwrap(), e);
    }

    #[test]
    fn a_constructed_endpoint_round_trips_through_text() {
        let e = OnionV3Endpoint::from_public_key([7u8; 32], 4242).unwrap();
        let back = OnionV3Endpoint::parse(&e.hostname(), 4242).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn every_kind_of_wrong_address_is_refused() {
        let good = format!("{REAL}.onion");
        // Wrong checksum: flip one character in the middle.
        let mut bad = good.clone().into_bytes();
        bad[20] = if bad[20] == b'a' { b'b' } else { b'a' };
        assert!(OnionV3Endpoint::parse(core::str::from_utf8(&bad).unwrap(), 80).is_err());
        // Wrong length (a v2-length label).
        assert!(OnionV3Endpoint::parse("abcdefghijklmnop.onion", 80).is_err());
        // Uppercase is not silently folded.
        assert!(OnionV3Endpoint::parse(&good.to_uppercase(), 80).is_err());
        // Padding, whitespace, a path and a scheme are all refused.
        for junk in [
            format!("{REAL}=.onion"),
            format!(" {REAL}.onion"),
            format!("{REAL}.onion/"),
            format!("http://{REAL}.onion"),
            format!("{REAL}.onion.example.com"),
        ] {
            assert!(OnionV3Endpoint::parse(&junk, 80).is_err(), "{junk}");
        }
        // Port zero is not a destination.
        assert!(OnionV3Endpoint::parse(&good, 0).is_err());
        // Unicode look-alikes are outside the alphabet.
        assert!(OnionV3Endpoint::parse(&good.replace('d', "ԁ"), 80).is_err());
    }

    #[test]
    fn the_wire_form_cannot_carry_an_ip_endpoint() {
        let e = OnionV3Endpoint::from_public_key([9u8; 32], 80).unwrap();
        let mut w = crate::codec::Writer::new();
        e.write(&mut w);
        let bytes = w.finish();
        let mut r = crate::codec::Reader::new(&bytes);
        assert_eq!(OnionV3Endpoint::read(&mut r).unwrap(), e);
        // A record whose endpoint tag says "IPv4" (4) is refused outright.
        let mut ip = bytes.clone();
        ip[0] = 4;
        let mut r = crate::codec::Reader::new(&ip);
        assert_eq!(OnionV3Endpoint::read(&mut r), Err(AnonError::BadOnion));
    }
}
