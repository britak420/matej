//! Expiry-safe owner publication and signed locator refresh.
//!
//! The online node renews its *locally approved* public view before expiry.
//! When an operator configured a locator output, its publisher-only signer may
//! issue a replacement for the same Tor-created onion address, using its
//! durable per-network sequence counter. Neither operation performs discovery,
//! changes the owner's approvals, or authorizes a new network route.

use std::path::Path;

use did_mini::Did;

use crate::owner::{OwnerAuthority, PublicLocatorRequest};
use crate::publication::PublicationStore;
use crate::{AnonError, AnonNode, AnonymousConnector, OnionV3Endpoint, Result};

/// Production cadence: one-half of the one-day publication/locator lifetime.
pub const RENEW_INTERVAL: std::time::Duration = std::time::Duration::from_secs(12 * 60 * 60);

/// Rebuild the public view from the durable *current* approval list.
/// No object is re-signed and no withdrawn id can reappear.
pub fn refresh_approved<C: AnonymousConnector>(
    node: &AnonNode<C>,
    store: &PublicationStore,
    persona: &Did,
    ttl_ms: u64,
) -> Result<usize> {
    if ttl_ms == 0 {
        return Err(AnonError::LimitExceeded);
    }
    // Read everything before swapping views: a damaged store must never be
    // mistaken for an owner's intentional empty approval list.
    let approved = store.load_approved()?;
    let count = approved.len();
    if count == 0 {
        node.unpublish();
    } else {
        node.replace_published(persona, approved, ttl_ms)?;
    }
    Ok(count)
}

/// Sign a fresh locator and atomically replace an operator-specified public
/// handoff file. The online signer, not the clock, owns sequence allocation.
/// The output still has to reach readers through an independent handoff.
pub fn renew_locator(
    authority: &dyn OwnerAuthority,
    network_id: [u8; 32],
    endpoint: OnionV3Endpoint,
    path: &Path,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<()> {
    let expires_at_ms = now_ms.checked_add(ttl_ms).ok_or(AnonError::LimitExceeded)?;
    let bundle = authority.issue_public_locator(PublicLocatorRequest {
        network_id,
        endpoint,
        issued_at_ms: now_ms,
        expires_at_ms,
    })?;
    mini_durable::atomic_replace(path, &bundle.to_bytes()?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mini_objects::ObjectId;

    use super::*;
    use crate::owner::{OnlineSigner, PublicPostRequest, RootCustody};
    use crate::profile::{AnonymousReadSession, NetworkBroker, RouteGrant};
    use crate::{LocatorBundle, VerifiedServiceLocator};

    const NET: [u8; 32] = [8; 32];
    const NOW: u64 = 10_000_000;
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mini-anon-renew-{name}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ))
    }

    struct NoNetwork;
    impl AnonymousConnector for NoNetwork {
        fn connect_public(
            &self,
            _broker: &NetworkBroker,
            _grant: &RouteGrant,
            _locator: &VerifiedServiceLocator,
            _now_ms: u64,
        ) -> Result<AnonymousReadSession> {
            Err(AnonError::ProfileDenied)
        }
    }

    fn clock() -> u64 {
        NOW
    }

    #[test]
    fn refresh_keeps_approved_object_ids_and_respects_withdrawals() {
        let d = dir("publication");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        root.export_signer(&d.join("hot/signer")).unwrap();
        let signer = OnlineSigner::open(&d.join("hot/signer")).unwrap();
        let post = signer
            .compose_public_post(PublicPostRequest {
                text: "unchanged".to_string(),
                timestamp_ms: NOW,
            })
            .unwrap();
        let store = PublicationStore::open(&d.join("published")).unwrap();
        store.approve(&post).unwrap();
        let node = AnonNode::new(NET, d.join("node"), NoNetwork, clock).unwrap();
        assert_eq!(refresh_approved(&node, &store, &signer.persona(), 1000).unwrap(), 1);
        assert_eq!(store.approved_ids().unwrap(), vec![post.id().clone()]);
        // The helper reloads approvals every time rather than keeping a
        // stale copy of the object in a long-lived renewal worker.
        store.withdraw(post.id()).unwrap();
        assert_eq!(refresh_approved(&node, &store, &signer.persona(), 1000).unwrap(), 0);
        assert!(store.approved_ids().unwrap().is_empty());
        drop(node);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn repeated_locator_renewal_uses_durable_sequences_and_refuses_bad_lifetime() {
        let d = dir("locator");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        root.export_signer(&d.join("hot/signer")).unwrap();
        let signer = OnlineSigner::open(&d.join("hot/signer")).unwrap();
        let end = OnionV3Endpoint::from_public_key([17; 32], 80).unwrap();
        let out = d.join("contact.bin");
        renew_locator(&signer, NET, end.clone(), &out, NOW, 86_400_000).unwrap();
        let a = LocatorBundle::from_bytes(&std::fs::read(&out).unwrap()).unwrap();
        renew_locator(&signer, NET, end, &out, NOW, 86_400_000).unwrap();
        let b = LocatorBundle::from_bytes(&std::fs::read(&out).unwrap()).unwrap();
        // Inspect the signed locator without bypassing bundle verification.
        assert_ne!(a.to_bytes().unwrap(), b.to_bytes().unwrap());
        assert_eq!(
            renew_locator(
                &signer,
                NET,
                OnionV3Endpoint::from_public_key([17; 32], 80).unwrap(),
                &out,
                NOW,
                8 * 86_400_000,
            )
            .unwrap_err(),
            AnonError::Expired
        );
        assert!(ObjectId::parse("!").is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
