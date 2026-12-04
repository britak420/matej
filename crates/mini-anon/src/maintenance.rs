//! Expiry-safe owner publication and signed locator refresh.
//!
//! The online node renews its *locally approved* public view before expiry.
//! When an operator configured a locator output, its publisher-only signer may
//! issue a replacement for the same Tor-created onion address, using its
//! durable per-network sequence counter. Neither operation performs discovery,
//! changes the owner's approvals, or authorizes a new network route.

use std::path::{Path, PathBuf};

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
    let _step = node.lock_maintenance();
    refresh_locked(node, store, persona, ttl_ms)
}

/// [`refresh_approved`] for a caller that already holds the maintenance lock.
fn refresh_locked<C: AnonymousConnector>(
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

/// Most withdrawal requests applied in one scan.
pub const MAX_WITHDRAWALS_PER_SCAN: usize = 64;
/// Most directory entries examined in one scan.
const MAX_WITHDRAWAL_ENTRIES: usize = 1024;
/// Extension of a withdrawal request file.
pub const WITHDRAW_EXTENSION: &str = "withdraw";

/// The directory a running node watches for withdrawal requests.
pub fn withdrawal_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("withdrawals")
}

/// Ask a **running** node to withdraw an approved object, without a restart:
/// drop `<object-id>.withdraw` into its withdrawal directory. No key is needed
/// and the file carries nothing, because a withdrawal can only *reduce* what is
/// disclosed. The directory is owner-only and is created if absent.
pub fn request_withdrawal(state_dir: &Path, id: &mini_objects::ObjectId) -> Result<PathBuf> {
    // Validated base58 ids are alphanumeric: the name cannot escape the dir.
    mini_objects::ObjectId::parse(id.as_str()).map_err(|_| AnonError::Malformed)?;
    let dir = withdrawal_dir(state_dir);
    if !dir.exists() {
        mini_durable::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let path = dir.join(format!("{}.{WITHDRAW_EXTENSION}", id.as_str()));
    mini_durable::atomic_replace(&path, b"withdraw\n")?;
    Ok(path)
}

/// Apply every pending withdrawal request: tombstone each id in the durable
/// journal first (so a restart cannot bring it back), delete the request, then
/// rebuild the public view without it, which also cuts any reply still being
/// sent from the old one. Returns how many were applied.
///
/// Only regular files named `<valid object id>.withdraw` count; anything else
/// is ignored. A damaged journal is an error and the request file stays.
pub fn apply_withdrawals<C: AnonymousConnector>(
    dir: &Path,
    node: &AnonNode<C>,
    store: &PublicationStore,
    persona: &Did,
    ttl_ms: u64,
) -> Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let mut pending = Vec::new();
    for entry in entries.take(MAX_WITHDRAWAL_ENTRIES) {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(WITHDRAW_EXTENSION) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(id) = mini_objects::ObjectId::parse(stem) else {
            continue;
        };
        let regular = std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_file() && m.len() <= 1024)
            .unwrap_or(false);
        if regular {
            pending.push((id, path));
        }
        if pending.len() >= MAX_WITHDRAWALS_PER_SCAN {
            break;
        }
    }
    if pending.is_empty() {
        return Ok(0);
    }
    // Journal, request removal and republication are one step: a concurrent
    // refresh must see all of it or none of it.
    let _step = node.lock_maintenance();
    for (id, _) in &pending {
        store.withdraw(id)?;
    }
    for (_, path) in &pending {
        let _ = mini_durable::remove_file(path);
    }
    refresh_locked(node, store, persona, ttl_ms)?;
    Ok(pending.len())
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
) -> Result<crate::LocatorBundle> {
    let expires_at_ms = now_ms.checked_add(ttl_ms).ok_or(AnonError::LimitExceeded)?;
    let bundle = authority.issue_public_locator(PublicLocatorRequest {
        network_id,
        endpoint,
        issued_at_ms: now_ms,
        expires_at_ms,
    })?;
    mini_durable::atomic_replace(path, &bundle.to_bytes()?)?;
    Ok(bundle)
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        assert_eq!(
            refresh_approved(&node, &store, &signer.persona(), 1000).unwrap(),
            1
        );
        assert_eq!(store.approved_ids().unwrap(), vec![post.id().clone()]);
        // The helper reloads approvals every time rather than keeping a
        // stale copy of the object in a long-lived renewal worker.
        store.withdraw(post.id()).unwrap();
        assert_eq!(
            refresh_approved(&node, &store, &signer.persona(), 1000).unwrap(),
            0
        );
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
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_withdrawal_request_removes_content_from_a_running_node_without_a_restart() {
        let d = dir("withdraw");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        root.export_signer(&d.join("hot/signer")).unwrap();
        let signer = OnlineSigner::open(&d.join("hot/signer")).unwrap();
        let mk = |t: &str| {
            signer
                .compose_public_post(PublicPostRequest {
                    text: t.to_string(),
                    timestamp_ms: NOW,
                })
                .unwrap()
        };
        let (keep, drop_me) = (mk("keep"), mk("regret"));
        let store = PublicationStore::open(&d.join("published")).unwrap();
        store.approve(&keep).unwrap();
        store.approve(&drop_me).unwrap();
        let node = AnonNode::new(NET, d.join("node"), NoNetwork, clock).unwrap();
        node.set_profile(crate::NetworkProfile::AnonymousOnly);
        refresh_approved(&node, &store, &signer.persona(), 100_000).unwrap();
        assert_eq!(node.public_host().current(clock).unwrap().0.len(), 2);
        let old_view = node.public_host().current(clock).unwrap().0;

        let state = d.join("state");
        assert_eq!(
            apply_withdrawals(
                &withdrawal_dir(&state),
                &node,
                &store,
                &signer.persona(),
                100_000
            )
            .unwrap(),
            0,
            "no directory, nothing to do"
        );
        let file = request_withdrawal(&state, drop_me.id()).unwrap();
        assert!(file.exists());
        // Hostile neighbours are ignored: wrong names, a symlink, a huge file.
        let wd = withdrawal_dir(&state);
        std::fs::write(wd.join("notanid.withdraw"), b"x").unwrap();
        std::fs::write(wd.join("readme.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(
            "/etc/hostname",
            wd.join(format!("{}.withdraw", keep.id().as_str())),
        )
        .unwrap();
        std::fs::write(
            wd.join(format!("z{}.withdraw", keep.id().as_str())),
            vec![0u8; 5000],
        )
        .unwrap();

        let applied = apply_withdrawals(&wd, &node, &store, &signer.persona(), 100_000).unwrap();
        assert_eq!(applied, 1);
        assert!(!file.exists(), "the request is consumed");
        // The live view no longer has it, the superseded snapshot is dead, the
        // journal tombstones it, and the other object is untouched.
        let view = node.public_host().current(clock).unwrap().0;
        assert_eq!(view.ids(), vec![keep.id().clone()]);
        assert!(
            !old_view.is_live(NOW),
            "an in-flight reply from the old view must be cut"
        );
        assert_eq!(store.approved_ids().unwrap(), vec![keep.id().clone()]);
        assert_eq!(store.approve(&drop_me).unwrap_err(), AnonError::Withdrawn);
        // Applying again is a no-op.
        assert_eq!(
            apply_withdrawals(&wd, &node, &store, &signer.persona(), 100_000).unwrap(),
            0
        );
        // Withdrawing the last object leaves nothing published.
        request_withdrawal(&state, keep.id()).unwrap();
        assert_eq!(
            apply_withdrawals(&wd, &node, &store, &signer.persona(), 100_000).unwrap(),
            1
        );
        assert!(node.public_host().current(clock).is_none());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn concurrent_refresh_and_withdrawal_never_fail_or_resurrect_content() {
        let d = dir("race");
        let root = RootCustody::create(&d.join("cold/root")).unwrap();
        root.export_signer(&d.join("hot/signer")).unwrap();
        let signer = OnlineSigner::open(&d.join("hot/signer")).unwrap();
        let posts: Vec<_> = (0..6)
            .map(|i| {
                signer
                    .compose_public_post(PublicPostRequest {
                        text: format!("post {i}"),
                        timestamp_ms: NOW,
                    })
                    .unwrap()
            })
            .collect();
        let store = std::sync::Arc::new(PublicationStore::open(&d.join("published")).unwrap());
        for p in &posts {
            store.approve(p).unwrap();
        }
        let node =
            std::sync::Arc::new(AnonNode::new(NET, d.join("node"), NoNetwork, clock).unwrap());
        node.set_profile(crate::NetworkProfile::AnonymousOnly);
        let persona = signer.persona();
        refresh_approved(&node, &store, &persona, 100_000).unwrap();
        let state = d.join("state");
        let wd = withdrawal_dir(&state);
        let refresher = {
            let (node, store, persona) = (node.clone(), store.clone(), persona.clone());
            std::thread::spawn(move || {
                for _ in 0..200 {
                    refresh_approved(&node, &store, &persona, 100_000).unwrap();
                }
            })
        };
        for p in posts.iter().take(5) {
            request_withdrawal(&state, p.id()).unwrap();
            apply_withdrawals(&wd, &node, &store, &persona, 100_000).unwrap();
        }
        refresher.join().unwrap();
        refresh_approved(&node, &store, &persona, 100_000).unwrap();
        assert_eq!(
            node.public_host().current(clock).unwrap().0.ids(),
            vec![posts[5].id().clone()]
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
