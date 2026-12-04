//! The node: policy, contacts, the published view and the two loopback
//! services, composed.
//!
//! [`AnonNode`] holds *state and policy only*. Everything it can do to the
//! network goes through the types that already enforce the rules: reads need a
//! [`RouteGrant`](crate::RouteGrant) from the broker and an
//! [`AnonymousConnector`]; contacts enter only as verified, rollback-pinned
//! locators; what the public service can serve is whatever approved
//! [`PublicExportView`] the owner has published, re-checked per request.
//!
//! A new node is **offline**. Nothing here turns networking on by itself: the
//! owner must set the profile. There is no command that changes the profile
//! through the browser adapter (its command set is closed to `status`, `read`
//! and `stop`).
//!
//! One lifecycle authority governs everything that touches the network: the
//! broker's shared policy. Leaving `AnonymousOnly` or stopping the node
//! refuses new outbound reads, cancels reads in flight, *and* ends hosting
//! (the public service refuses new requests and closes its open sockets).
//!
//! Every method takes `&self` and the node's mutable state sits behind a mutex
//! that is never held across network I/O, so Stop can always run while a read
//! is blocked.
//!
//! Publication is a generation transition: [`AnonNode::publish`] accepts only
//! a view built under the node's current policy generation, and
//! [`AnonNode::unpublish`] bumps the generation, so a snapshot an open
//! connection already holds stops being served immediately.
//!
//! Contact import is an evidence transaction: a validly signed key history is
//! checked, made durable and applied to cached contacts *before* the locator is
//! judged, so a refused locator cannot lose a revocation it carried.
//!
//! [`serve_public`] is the accept loop the hidden service forwards to. It
//! accepts only loopback peers, handles one connection at a time under hard
//! timeouts, and ends on global stop. One-at-a-time is a deliberate
//! simplification, not a performance claim.
//!
//! The node holds no keys. Signing goes through [`crate::owner::OwnerAuthority`],
//! which the node never sees; the owner's explicit approval list reaches the
//! node as already-signed objects ([`AnonNode::replace_published`]).
//!
//! Not here: building the approval list from a store, per-OS secrets, URI
//! handlers, OS egress rules, and any live-Tor test.

use std::collections::HashMap;
use std::fs::File;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use did_mini::{verify_delegation, Did, FreshnessPins, Kel};
use mini_objects::{Object, ObjectId};

use crate::adapter::LocalCore;
use crate::export::{
    EvidenceSet, ExportPolicyHandle, ObjectRead, PublicExportBuilder, PublicExportView, ReadBudget,
};
use crate::locator::{LocatorBundle, LocatorPins, VerifiedServiceLocator};
use crate::locator::{ServiceLocatorV1, ServiceRole};
use crate::name::{MininetLink, PersonaLabel};
use crate::persona::{RetirementBundle, RetirementManifest};
use crate::profile::{
    AnonymousConnector, DeadlineGuard, HostingGate, IsolationContext, NetworkBroker,
    NetworkProfile, OperationBudget, Purpose,
};
use crate::proto::MAX_REQUEST_BYTES;
use crate::service::{
    fetch_evidence_with, fetch_verified, list_approved_with, serve_connection, PublicStream,
};
use crate::{AnonError, Result};

/// Most characters of one object's text shown to the browser.
const MAX_SHOWN_TEXT: usize = 64 * 1024;
/// Deadline for one browser-initiated read.
const READ_DEADLINE_MS: u64 = 30_000;
/// Requests served on one public connection.
const MAX_REQUESTS_PER_CONNECTION: usize = 8;
/// Absolute time one public connection may last, however slowly it trickles.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(15);
/// Most persisted key histories (load and import use the same bound).
pub const MAX_STORED_KELS: usize = 4096;

type Slot = Arc<Mutex<Option<PublicExportView>>>;

/// A verified contact with the key histories needed to verify its objects.
#[derive(Clone)]
struct Contact {
    locator: VerifiedServiceLocator,
    persona_kel: Kel,
    delegate_kel: Kel,
    /// Retired publishers of this persona, each with the persona root's
    /// signed endorsement of specific objects. Held in memory only: the owner
    /// supplies them again after a restart.
    retired: Vec<(RetirementManifest, Kel)>,
}

impl Contact {
    /// Whether the contact's delegate is still authorised by its persona.
    fn authorised(&self) -> bool {
        verify_delegation(&self.persona_kel, &self.delegate_kel).is_ok()
    }
}

/// What applying a publisher's served evidence did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct EvidenceOutcome {
    contact_refreshed: bool,
    retirements: usize,
    rejected: usize,
}

struct Inner {
    pins: LocatorPins,
    freshness: FreshnessPins,
    contacts: HashMap<String, Contact>,
}

/// What the public service reads. It is a handle, not the slot: the only way
/// to change what is published is through the owning [`AnonNode`], which
/// applies the generation rules. Cloning shares the same state.
#[derive(Clone)]
pub struct PublicHost {
    slot: Slot,
    policy: ExportPolicyHandle,
    gate: HostingGate,
}

impl PublicHost {
    /// Whether serving is closed (offline, stopped, or the export stopped).
    fn closed(&self) -> bool {
        !self.gate.allowed() || self.policy.is_stopped()
    }

    /// The view to serve and the time, evaluated *now*; `None` when hosting is
    /// not allowed or nothing is published.
    pub(crate) fn current(&self, clock: fn() -> u64) -> Option<(PublicExportView, u64)> {
        if self.closed() {
            return None;
        }
        let view = self.slot.lock().ok()?.clone()?;
        Some((view, clock()))
    }
}

/// The node's state. Generic over the connector so tests can use a fake and
/// the binary uses [`crate::TorProvider`].
pub struct AnonNode<C: AnonymousConnector> {
    network_id: [u8; 32],
    broker: NetworkBroker,
    policy: ExportPolicyHandle,
    published: Slot,
    /// Serialises changes to what is published, so two maintenance workers
    /// (renewal and withdrawal) can never interleave an unpublish with the
    /// other's rebuild.
    publish_lock: Mutex<()>,
    /// Held by maintenance for a whole load-approvals / withdraw / publish
    /// step, so a refresh can never publish a list that a withdrawal has just
    /// changed (or read an object file a withdrawal has just removed).
    maintenance: Mutex<()>,
    /// What this node's public service offers about the owner: the latest
    /// signed locator and retirement proofs. Attached to every view it
    /// publishes.
    evidence: Mutex<Option<Arc<EvidenceSet>>>,
    inner: Mutex<Inner>,
    pins_path: PathBuf,
    state_dir: PathBuf,
    connector: C,
    clock: fn() -> u64,
    /// Exclusive lock on the state directory, held for the node's lifetime so
    /// two nodes cannot overwrite each other's pins.
    _lock: File,
}

#[cfg(unix)]
fn private_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// No platform ACL is applied on other targets; the directories keep whatever
/// the parent grants. Contact files disclose which personas the owner reads.
#[cfg(not(unix))]
fn private_dir(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

fn read_bounded(path: &std::path::Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(crate::locator::MAX_KEL_PROOF_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > crate::locator::MAX_KEL_PROOF_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    Ok(bytes)
}

fn kel_file_name(kel: &Kel) -> Result<String> {
    let scid: String = kel
        .did()
        .scid()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    if scid.is_empty() {
        return Err(AnonError::Malformed);
    }
    Ok(format!("{scid}.kel"))
}

impl<C: AnonymousConnector> AnonNode<C> {
    /// A node, **offline**, with its rollback pins loaded from `state_dir`. A
    /// corrupt pin file is an error, never an empty store.
    pub fn new(
        network_id: [u8; 32],
        state_dir: PathBuf,
        connector: C,
        clock: fn() -> u64,
    ) -> Result<Self> {
        mini_durable::create_dir_all(&state_dir)?;
        private_dir(&state_dir)?;
        let lock = mini_durable::try_lock_exclusive(&state_dir.join("node.lock"))
            .map_err(|_| AnonError::Io("another node holds this state directory".into()))?;
        let pins_path = state_dir.join("locator-pins.bin");
        let pins = LocatorPins::load(&pins_path)?;
        // Re-establish key-history freshness from what earlier runs verified,
        // so a restart cannot make a stale (pre-revocation) history pass again.
        let mut freshness = FreshnessPins::new();
        let kels = state_dir.join("kels");
        if kels.is_dir() {
            let mut loaded = 0usize;
            for entry in std::fs::read_dir(&kels)? {
                let path = entry?.path();
                if path.extension().is_none_or(|e| e != "kel") {
                    continue;
                }
                loaded += 1;
                if loaded > MAX_STORED_KELS {
                    return Err(AnonError::LimitExceeded);
                }
                let kel = Kel::from_bytes(&read_bounded(&path)?)?;
                freshness.check_and_pin(&kel)?;
            }
        }
        Ok(Self {
            network_id,
            broker: NetworkBroker::offline(),
            policy: ExportPolicyHandle::new(),
            published: Arc::new(Mutex::new(None)),
            publish_lock: Mutex::new(()),
            maintenance: Mutex::new(()),
            evidence: Mutex::new(None),
            inner: Mutex::new(Inner {
                pins,
                freshness,
                contacts: HashMap::new(),
            }),
            pins_path,
            state_dir,
            connector,
            clock,
            _lock: lock,
        })
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Change the network profile. This one call governs outbound reads (open
    /// sessions are cancelled) *and* hosting (the public service refuses new
    /// requests and closes its open sockets): leaving `AnonymousOnly` ends both.
    pub fn set_profile(&self, profile: NetworkProfile) {
        self.broker.set_profile(profile);
    }

    /// The current profile.
    pub fn profile(&self) -> NetworkProfile {
        self.broker.profile()
    }

    /// The handle the public service serves from.
    pub fn public_host(&self) -> PublicHost {
        PublicHost {
            slot: self.published.clone(),
            policy: self.policy.clone(),
            gate: self.broker.hosting_gate(),
        }
    }

    /// The revocation handle views are built under (see
    /// [`crate::PublicExportBuilder`]); a view built under any other handle
    /// is refused by [`Self::publish`].
    pub fn policy(&self) -> ExportPolicyHandle {
        self.policy.clone()
    }

    /// Publish the approved view served to anonymous readers. It must have been
    /// built under this node's policy handle at its *current* generation, and
    /// nothing may already be published: to replace a view, [`Self::unpublish`]
    /// first, rebuild under the new generation, then publish. That order is
    /// what guarantees the old snapshot stops being served the instant it is
    /// withdrawn.
    pub fn publish(&self, view: PublicExportView) -> Result<()> {
        if !view.is_bound_to(&self.policy) || view.generation() != self.policy.generation() {
            return Err(AnonError::GrantInvalid);
        }
        let mut slot = self.published.lock().map_err(|_| AnonError::Protocol)?;
        if slot.is_some() {
            return Err(AnonError::GrantInvalid);
        }
        *slot = Some(view);
        Ok(())
    }

    /// Serialise one maintenance step (refresh, withdrawal). Hold it across the
    /// whole read-decide-publish sequence.
    pub(crate) fn lock_maintenance(&self) -> MutexGuard<'_, ()> {
        self.maintenance.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Withdraw what is published. Every snapshot already handed to a
    /// connection is revoked (its generation is no longer current) before the
    /// slot is cleared, so nothing more is disclosed from it.
    pub fn unpublish(&self) {
        let _serial = self.publish_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.unpublish_locked();
    }

    fn unpublish_locked(&self) {
        self.policy.revoke_all();
        if let Ok(mut slot) = self.published.lock() {
            *slot = None;
        }
    }

    fn kel_files(&self) -> usize {
        std::fs::read_dir(self.state_dir.join("kels"))
            .map(|d| {
                d.filter_map(std::result::Result::ok)
                    .filter(|e| e.path().extension().is_some_and(|x| x == "kel"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// Durably record a verified key history so freshness survives a restart.
    fn persist_kel(&self, kel: &Kel) -> Result<()> {
        let dir = self.state_dir.join("kels");
        mini_durable::create_dir_all(&dir)?;
        private_dir(&dir)?;
        mini_durable::atomic_replace(&dir.join(kel_file_name(kel)?), &kel.to_bytes())?;
        Ok(())
    }

    /// Add a contact from a bundle, as an evidence transaction:
    ///
    /// 1. the two key histories must be authentic and not older than what is
    ///    already known (a stale history is refused here);
    /// 2. they are made durable, and applied to every cached contact (one whose
    ///    delegation they revoke is dropped);
    /// 3. only then is the locator judged. A refused locator has already
    ///    contributed its history, and a validly signed equivocation is
    ///    recorded durably before the refusal is reported.
    ///
    /// Capacity is checked before anything is committed, so every accepted
    /// import leaves a state that restarts.
    pub fn add_contact(&self, bundle: &LocatorBundle) -> Result<()> {
        let now = (self.clock)();
        let persona_kel = Kel::from_bytes(&bundle.persona_kel)?;
        let delegate_kel = Kel::from_bytes(&bundle.delegate_kel)?;
        let mut inner = self.inner();

        let new_files = [&persona_kel, &delegate_kel]
            .iter()
            .filter(|k| {
                kel_file_name(k)
                    .map(|n| !self.state_dir.join("kels").join(n).exists())
                    .unwrap_or(true)
            })
            .count();
        if self.kel_files() + new_files > MAX_STORED_KELS {
            return Err(AnonError::LimitExceeded);
        }

        // Each history is judged on its own: authenticated revocation
        // evidence in one must not be lost because the other happens to be
        // stale. Whatever is acceptable is made durable and applied to cached
        // contacts first; only then is the first refusal reported.
        let persona_fresh = persona_kel
            .verify()
            .map(|_| ())
            .map_err(AnonError::from)
            .and_then(|()| {
                inner
                    .freshness
                    .check_and_pin(&persona_kel)
                    .map_err(AnonError::from)
            });
        if persona_fresh.is_ok() {
            // The newer authenticated history may revoke an already cached
            // contact. If it cannot be committed, continuing to serve the old
            // contact would use authority we now know is stale.
            if let Err(e) = self.persist_kel(&persona_kel) {
                self.stop_all();
                return Err(e);
            }
        }
        let delegate_fresh = delegate_kel
            .verify()
            .map(|_| ())
            .map_err(AnonError::from)
            .and_then(|()| {
                inner
                    .freshness
                    .check_and_pin(&delegate_kel)
                    .map_err(AnonError::from)
            });
        if delegate_fresh.is_ok() {
            if let Err(e) = self.persist_kel(&delegate_kel) {
                self.stop_all();
                return Err(e);
            }
        }
        for contact in inner.contacts.values_mut() {
            if persona_fresh.is_ok()
                && contact.persona_kel.scid() == persona_kel.scid()
                && persona_kel.len() >= contact.persona_kel.len()
            {
                contact.persona_kel = persona_kel.clone();
            }
            if delegate_fresh.is_ok()
                && contact.delegate_kel.scid() == delegate_kel.scid()
                && delegate_kel.len() >= contact.delegate_kel.len()
            {
                contact.delegate_kel = delegate_kel.clone();
            }
        }
        inner.contacts.retain(|_, c| c.authorised());
        persona_fresh?;
        delegate_fresh?;

        let Inner {
            pins,
            freshness,
            contacts,
        } = &mut *inner;
        let verified = match bundle.verify(self.network_id, now, freshness, pins) {
            Ok(v) => v,
            Err(e) => {
                if e == AnonError::SequenceConflict {
                    if let Err(persist_error) = pins.save(&self.pins_path) {
                        self.stop_all();
                        return Err(persist_error);
                    }
                }
                return Err(e);
            }
        };
        if let Err(e) = pins.save(&self.pins_path) {
            self.stop_all();
            return Err(e);
        }
        let key = PersonaLabel::from_did(verified.persona())?.hostname();
        let retired = contacts
            .get(&key)
            .map(|c| c.retired.clone())
            .unwrap_or_default();
        contacts.insert(
            key,
            Contact {
                locator: verified,
                persona_kel,
                delegate_kel,
                retired,
            },
        );
        Ok(())
    }

    /// Accept the persona root's endorsement of a *retired* publisher's
    /// content for an existing contact, so that content can be shown as
    /// historical. The manifest must verify against the contact's current
    /// persona key history, name this publisher, and the publisher must really
    /// be revoked (an active or current delegate is refused: that path is the
    /// ordinary one). Nothing here trusts a timestamp.
    pub fn add_retirement(&self, manifest: RetirementManifest, publisher_kel: &Kel) -> Result<()> {
        publisher_kel.verify()?;
        let key = PersonaLabel::from_did(&manifest.persona)?.hostname();
        let mut inner = self.inner();
        let contact = inner.contacts.get_mut(&key).ok_or(AnonError::NotApproved)?;
        manifest.verify_root(&contact.persona_kel)?;
        // The device must be one this persona's own history shows as delegated
        // and then revoked; a device that was never theirs, or is still the
        // active delegate, is refused.
        if publisher_kel.did() != manifest.publisher
            || manifest.publisher == contact.locator.locator().delegate
            || !crate::persona::was_delegated_then_revoked(&contact.persona_kel, publisher_kel)
        {
            return Err(AnonError::CapabilityDenied);
        }
        contact
            .retired
            .retain(|(m, _)| m.publisher != manifest.publisher);
        if contact.retired.len() >= crate::MAX_RETIRED_PUBLISHERS {
            return Err(AnonError::LimitExceeded);
        }
        contact.retired.push((manifest, publisher_kel.clone()));
        Ok(())
    }

    /// Replace what is published with exactly `approved` (the owner's explicit
    /// approval list), built under this node's policy at a fresh generation.
    /// Whatever was published stops being served first, so there is no moment
    /// at which both are live. Every object must be public and the persona's
    /// own (the builder checks), and everything it links to must be in the
    /// same list.
    pub fn replace_published(
        &self,
        persona: &Did,
        approved: Vec<Object>,
        ttl_ms: u64,
    ) -> Result<()> {
        let ids: Vec<ObjectId> = approved.iter().map(|o| o.id().clone()).collect();
        let now = (self.clock)();
        let _serial = self.publish_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.unpublish_locked();
        let view = PublicExportBuilder::build(
            persona,
            &ids,
            &ApprovedObjects(approved),
            &self.policy,
            now,
            now.saturating_add(ttl_ms),
        )?
        .with_evidence(self.evidence.lock().ok().and_then(|e| e.clone()));
        self.publish(view)
    }

    /// Offer the owner's latest signed locator and retirement proofs to
    /// readers through the public service. They are carried by the *next*
    /// published view (call [`Self::replace_published`], or the maintenance
    /// refresh, afterwards), so a withdrawn view takes them with it. Refused
    /// if the set is over its bounds or the locator is not this persona's.
    pub fn set_evidence(
        &self,
        locator: &LocatorBundle,
        retirements: &[RetirementBundle],
    ) -> Result<()> {
        let set = EvidenceSet {
            locator: locator.to_bytes()?,
            retirements: retirements
                .iter()
                .map(RetirementBundle::to_bytes)
                .collect::<Result<_>>()?,
        };
        if !set.within_limits() {
            return Err(AnonError::LimitExceeded);
        }
        *self.evidence.lock().map_err(|_| AnonError::Protocol)? = Some(Arc::new(set));
        Ok(())
    }

    /// Fold evidence a publisher served into an existing contact. Nothing in
    /// it is trusted for having been served: the locator goes through
    /// [`Self::add_contact`] (signatures, key histories, rollback pins) and
    /// must be the *same persona's* public-read locator, so a service cannot
    /// use this path to introduce anyone else; each retirement proof goes
    /// through [`Self::add_retirement`]. Individual refusals (a stale locator,
    /// a proof that does not verify) are counted, not fatal.
    fn apply_evidence(&self, contact: &Contact, evidence: &EvidenceSet) -> EvidenceOutcome {
        let mut outcome = EvidenceOutcome::default();
        if !evidence.within_limits() {
            outcome.rejected += 1;
            return outcome;
        }
        let same_persona_locator = LocatorBundle::from_bytes(&evidence.locator)
            .ok()
            .filter(|b| {
                ServiceLocatorV1::from_bytes(&b.locator).is_ok_and(|l| {
                    l.persona == *contact.locator.persona() && l.role == ServiceRole::PublicRead
                })
            });
        match same_persona_locator {
            Some(bundle) => match self.add_contact(&bundle) {
                Ok(()) => outcome.contact_refreshed = true,
                Err(_) => outcome.rejected += 1,
            },
            None => outcome.rejected += 1,
        }
        for bytes in &evidence.retirements {
            match RetirementBundle::from_bytes(bytes)
                .and_then(|b| self.add_retirement(b.manifest, &b.publisher_kel))
            {
                Ok(()) => outcome.retirements += 1,
                Err(_) => outcome.rejected += 1,
            }
        }
        outcome
    }

    /// How many contacts are currently usable.
    pub fn contact_count(&self) -> usize {
        self.inner().contacts.len()
    }

    /// Whether the node has been stopped.
    pub fn is_stopped(&self) -> bool {
        self.broker.is_stopped() || self.policy.is_stopped()
    }

    /// Global stop: the broker (open and future reads, hosting) and the
    /// export. Safe to call from any thread at any time.
    pub fn stop_all(&self) {
        self.broker.stop();
        self.policy.stop();
    }
}

/// The explicit approval list as an object source.
struct ApprovedObjects(Vec<Object>);

impl ObjectRead for ApprovedObjects {
    fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
        Ok(self.0.iter().find(|o| o.id() == id).cloned())
    }
}

/// Marker shown with content from a retired publisher.
const HISTORICAL_MARKER: &str = "[retired publisher, endorsed by the persona root] ";

fn shown(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.chars().take(MAX_SHOWN_TEXT).collect()
}

impl<C: AnonymousConnector + Send + Sync + 'static> LocalCore for AnonNode<C> {
    fn status(&self) -> String {
        let published = self
            .published
            .lock()
            .ok()
            .and_then(|v| v.as_ref().map(PublicExportView::len))
            .unwrap_or(0);
        let profile = match self.broker.profile() {
            NetworkProfile::Offline => "offline",
            NetworkProfile::AnonymousOnly => "anonymous-only",
            NetworkProfile::ExplicitLocalContact(_) => "local-contact",
        };
        format!(
            "profile={profile} stopped={} contacts={} published={published}",
            self.broker.is_stopped(),
            self.contact_count()
        )
    }

    fn read(&self, link: &MininetLink) -> Result<Vec<(String, String)>> {
        // Copy what is needed and let go of the lock: the network I/O below
        // can take as long as the deadline, and Stop must not wait for it.
        let contact = self
            .inner()
            .contacts
            .get(&link.persona.hostname())
            .cloned()
            .ok_or(AnonError::NotApproved)?;
        let now = (self.clock)();
        // Re-check at use time: the delegation may have been revoked since the
        // contact was added.
        if !contact.authorised() {
            return Err(AnonError::CapabilityDenied);
        }
        let locator = contact.locator.clone();
        let budget = OperationBudget {
            deadline_ms: now + READ_DEADLINE_MS,
            max_bytes: 4 * 1024 * 1024,
            max_objects: 64,
        };
        let grant = self.broker.authorize_anonymous(
            &locator,
            Purpose::PublicRead,
            IsolationContext::fresh()?,
            budget,
            now,
        )?;
        let session = self
            .connector
            .connect_public(&self.broker, &grant, &locator, now)?;
        match &link.object {
            Some(id) => {
                let batch = fetch_verified(session, &locator, std::slice::from_ref(id))?;
                // fetch_verified checks integrity and claimed authorship only.
                // Before anything is shown as this persona's, the signature and
                // delegation must verify against the contact's key histories,
                // and the signer must be the delegate the locator named.
                let mut historical = Vec::with_capacity(batch.objects.len());
                for o in &batch.objects {
                    let current = o.author_device == locator.locator().delegate
                        && mini_objects::verify_provenance(
                            o,
                            &contact.persona_kel,
                            &contact.delegate_kel,
                        )
                        .is_ok();
                    if current {
                        historical.push(false);
                        continue;
                    }
                    // Not from the current delegate: shown only if the persona
                    // root endorsed this exact object from a retired publisher.
                    let endorsed = contact
                        .retired
                        .iter()
                        .any(|(m, k)| m.verify_object(o, &contact.persona_kel, k).is_ok());
                    if !endorsed {
                        return Err(AnonError::NotApproved);
                    }
                    historical.push(true);
                }
                Ok(batch
                    .objects
                    .iter()
                    .zip(historical)
                    .map(|(o, old)| {
                        let text = match &o.payload {
                            mini_objects::Payload::Public(bytes) => shown(bytes),
                            mini_objects::Payload::Encrypted(_) => String::new(),
                        };
                        let text = if old {
                            format!("{HISTORICAL_MARKER}{text}")
                        } else {
                            text
                        };
                        (o.id().as_str().to_string(), text)
                    })
                    .collect())
            }
            None => {
                let mut session = session;
                let ids = list_approved_with(&mut session, &locator)?;
                // Opening a persona's page also asks its publisher for its
                // latest signed locator and retirement proofs, over the same
                // circuit. Best effort: the listing is already in hand, and
                // anything served is verified before it is believed.
                if let Ok(evidence) = fetch_evidence_with(&mut session, &locator) {
                    let _ = self.apply_evidence(&contact, &evidence);
                }
                Ok(ids
                    .into_iter()
                    .map(|id| (id.as_str().to_string(), String::new()))
                    .collect())
            }
        }
    }

    fn stop(&self) {
        self.stop_all();
    }
}

/// Connections the public service handles at once. Peers arriving through Tor
/// are indistinguishable, so this is a global bound, not a per-client one: one
/// stalled or slow client can no longer occupy the only worker and starve
/// everyone else, but a flood large enough to fill every slot still can. It is
/// not a claim of resistance to a determined denial of service.
pub const MAX_PUBLIC_WORKERS: usize = 16;

/// Marker for "this connection has not been handed a view yet".
const NOT_SERVING: u64 = u64::MAX;

/// Accept loop for the hidden service's loopback target. Returns when
/// `shutdown` is set or hosting is closed (stop, or the profile left
/// `AnonymousOnly`), after every worker has finished: workers are cancelled
/// by the same conditions, so none outlives the call.
pub fn serve_public(
    listener: &TcpListener,
    host: &PublicHost,
    budget: ReadBudget,
    clock: fn() -> u64,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    serve_public_with_deadline(listener, host, budget, clock, shutdown, CONNECTION_DEADLINE)
}

/// [`serve_public`] with an explicit absolute per-connection deadline.
pub fn serve_public_with_deadline(
    listener: &TcpListener,
    host: &PublicHost,
    budget: ReadBudget,
    clock: fn() -> u64,
    shutdown: &Arc<AtomicBool>,
    connection_deadline: Duration,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(AnonError::ProfileDenied);
    }
    listener.set_nonblocking(true)?;
    let active = AtomicUsize::new(0);
    std::thread::scope(|scope| -> Result<()> {
        while !shutdown.load(Ordering::SeqCst) && !host.policy.is_stopped() {
            match listener.accept() {
                Ok((stream, peer)) => {
                    // The hidden service forwards from loopback; anything else
                    // is not Tor and is dropped without a word. So is anything
                    // that arrives while hosting is closed or every worker is
                    // busy.
                    if !peer.ip().is_loopback()
                        || host.closed()
                        || active.load(Ordering::SeqCst) >= MAX_PUBLIC_WORKERS
                    {
                        continue;
                    }
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
                    active.fetch_add(1, Ordering::SeqCst);
                    let (active, shutdown) = (&active, shutdown.clone());
                    scope.spawn(move || {
                        let _ = serve_one_connection(
                            stream,
                            host,
                            budget,
                            clock,
                            &shutdown,
                            connection_deadline,
                        );
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })
}

/// One connection, end to end. A watchdog cuts the socket at the absolute
/// deadline, the moment hosting closes or the node shuts down, and the moment
/// the view being served is withdrawn or replaced (its policy generation is no
/// longer current); the reply is also written in chunks that re-check that,
/// so nothing further is sent after a withdrawal.
fn serve_one_connection(
    stream: std::net::TcpStream,
    host: &PublicHost,
    budget: ReadBudget,
    clock: fn() -> u64,
    shutdown: &Arc<AtomicBool>,
    connection_deadline: Duration,
) -> Result<()> {
    let serving = Arc::new(AtomicU64::new(NOT_SERVING));
    let cancelled: Arc<dyn Fn() -> bool + Send + Sync> = {
        let (host, serving, shutdown) = (host.clone(), serving.clone(), shutdown.clone());
        Arc::new(move || {
            if host.closed() || shutdown.load(Ordering::SeqCst) {
                return true;
            }
            let served = serving.load(Ordering::SeqCst);
            served != NOT_SERVING && host.policy.generation() != served
        })
    };
    let watch = cancelled.clone();
    let guard = DeadlineGuard::start(stream.try_clone()?, connection_deadline, move || watch());
    let mut bearer = PublicStream::new(stream, MAX_REQUEST_BYTES, cancelled);
    let _ = serve_connection(&mut bearer, MAX_REQUESTS_PER_CONNECTION, budget, || {
        let (view, now) = host.current(clock)?;
        serving.store(view.generation(), Ordering::SeqCst);
        Some((view, now))
    });
    drop(guard);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::TcpStream;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    use did_mini::{Capabilities, Controller};
    use mini_bearer::{Bearer, TcpBearer};
    use mini_objects::{Object, ObjectBuilder, ObjectId, ObjectType, Payload};

    use super::*;
    use crate::export::{ObjectRead, PublicExportBuilder};
    use crate::locator::{ServiceLocatorV1, ServiceRole};
    use crate::onion::OnionV3Endpoint;
    use crate::profile::AnonymousReadSession;
    use crate::proto::{PublicReadRequest, PublicReadResponse, Refusal};

    const NET: [u8; 32] = [3; 32];
    const NOW: u64 = 1_000_000;

    fn clock() -> u64 {
        NOW
    }

    /// Connects straight to a local listener (a test stand-in for Tor): it
    /// still has to be handed a broker-minted grant and the matching locator.
    struct Direct(std::net::SocketAddr);
    impl AnonymousConnector for Direct {
        fn connect_public(
            &self,
            broker: &NetworkBroker,
            grant: &crate::RouteGrant,
            locator: &VerifiedServiceLocator,
            now_ms: u64,
        ) -> Result<AnonymousReadSession> {
            broker.revalidate(grant, now_ms)?;
            if !grant.matches(locator) {
                return Err(AnonError::IdentityMismatch);
            }
            let stream = TcpStream::connect(self.0)?;
            AnonymousReadSession::mint(
                stream,
                grant.endpoint().clone(),
                grant.isolation().clone(),
                grant.live(now_ms),
            )
        }
    }

    /// Never connects: proves a refusal happened before any dial.
    struct Never(Arc<std::sync::atomic::AtomicUsize>);
    impl AnonymousConnector for Never {
        fn connect_public(
            &self,
            _: &NetworkBroker,
            _: &crate::RouteGrant,
            _: &VerifiedServiceLocator,
            _: u64,
        ) -> Result<AnonymousReadSession> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(AnonError::Io("test connector never connects".into()))
        }
    }

    struct Source(Object);
    impl ObjectRead for Source {
        fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
            Ok((self.0.id() == id).then(|| self.0.clone()))
        }
    }

    struct Many(Vec<Object>);
    impl ObjectRead for Many {
        fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
            Ok(self.0.iter().find(|o| o.id() == id).cloned())
        }
    }

    struct World {
        bundle: LocatorBundle,
        persona: did_mini::Did,
        object: Object,
    }

    fn view_for<C: AnonymousConnector>(w: &World, node: &AnonNode<C>) -> PublicExportView {
        PublicExportBuilder::build(
            &w.persona,
            &[w.object.id().clone()],
            &Source(w.object.clone()),
            &node.policy(),
            NOW,
            NOW + 600_000,
        )
        .unwrap()
    }

    fn world() -> World {
        let mut persona = Controller::incept_single_from_seeds(&[21; 32], &[22; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[23; 32], &[24; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let object = ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(b"<b>hello</b> node".to_vec()))
            .sign(&persona.did(), &delegate)
            .unwrap();
        let locator = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            &delegate,
            ServiceRole::PublicRead,
            1,
            OnionV3Endpoint::from_public_key([4; 32], 80).unwrap(),
            1,
            NOW - 1,
            NOW + 600_000,
        )
        .unwrap();
        let bundle = LocatorBundle::new(&locator, &persona.kel(), &delegate.kel()).unwrap();
        World {
            bundle,
            persona: persona.did(),
            object,
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mini-anon-node-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn node(name: &str, addr: &str) -> AnonNode<Direct> {
        AnonNode::new(NET, dir(name), Direct(addr.parse().unwrap()), clock).unwrap()
    }

    /// Start the public service for `node` on a loopback port.
    fn start_service<C: AnonymousConnector>(
        node: &AnonNode<C>,
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = node.public_host();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let h = thread::spawn(move || {
            serve_public(&listener, &host, ReadBudget::default(), clock, &flag).unwrap();
        });
        (addr, stop, h)
    }

    fn link(w: &World, with_object: bool) -> MininetLink {
        let locator = ServiceLocatorV1::from_bytes(&w.bundle.locator).unwrap();
        MininetLink {
            persona: PersonaLabel::from_did(&locator.persona).unwrap(),
            object: with_object.then(|| w.object.id().clone()),
        }
    }

    /// A raw client request, returning the typed reply (or the I/O error).
    fn raw_request(
        addr: std::net::SocketAddr,
        persona: &did_mini::Did,
    ) -> std::result::Result<PublicReadResponse, ()> {
        let stream = TcpStream::connect(addr).map_err(|_| ())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| ())?;
        let mut b = TcpBearer::from_stream(stream).map_err(|_| ())?;
        b.send(
            &PublicReadRequest::ListApproved {
                persona: persona.clone(),
                after: None,
            }
            .to_bytes()
            .unwrap(),
        )
        .map_err(|_| ())?;
        let frame = b.recv().map_err(|_| ())?;
        PublicReadResponse::from_bytes(&frame).map_err(|_| ())
    }

    #[test]
    fn a_new_node_is_offline_and_reads_nothing_until_the_owner_enables_it() {
        let w = world();
        let d = dir("offline");
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let node = AnonNode::new(NET, d.clone(), Never(dials.clone()), clock).unwrap();
        assert!(node.status().contains("profile=offline"));
        node.add_contact(&w.bundle).unwrap();
        assert_eq!(node.contact_count(), 1);
        assert_eq!(
            node.read(&link(&w, true)).unwrap_err(),
            AnonError::ProfileDenied
        );
        assert_eq!(dials.load(Ordering::SeqCst), 0, "refused before any dial");
        let other = MininetLink {
            persona: PersonaLabel::from_did(
                &Controller::incept_single_from_seeds(&[90; 32], &[91; 32])
                    .unwrap()
                    .did(),
            )
            .unwrap(),
            object: None,
        };
        node.set_profile(NetworkProfile::AnonymousOnly);
        assert_eq!(node.read(&other).unwrap_err(), AnonError::NotApproved);
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn two_nodes_publish_and_read_end_to_end_with_policy_enforced() {
        let w = world();
        let publisher = node("pub", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        publisher.publish(view_for(&w, &publisher)).unwrap();
        assert!(publisher.status().contains("published=1"));
        let (addr, stop, service) = start_service(&publisher);

        let reader = AnonNode::new(NET, dir("read"), Direct(addr), clock).unwrap();
        reader.add_contact(&w.bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);

        let listed = reader.read(&link(&w, false)).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, w.object.id().as_str());
        let items = reader.read(&link(&w, true)).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].1, "<b>hello</b> node");

        reader.stop_all();
        assert_eq!(
            reader.read(&link(&w, true)).unwrap_err(),
            AnonError::Stopped
        );
        publisher.stop_all();
        service.join().unwrap();
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn hosting_is_closed_unless_the_profile_is_anonymous_only() {
        let w = world();
        let publisher = node("host-gate", "127.0.0.1:9");
        publisher.publish(view_for(&w, &publisher)).unwrap();
        let (addr, stop, service) = start_service(&publisher);
        // Offline (the default): a populated publisher serves nothing.
        assert!(
            !matches!(
                raw_request(addr, &w.persona),
                Ok(PublicReadResponse::Approved { .. })
            ),
            "an offline node must not serve its approved list"
        );
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        assert!(matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { ids, .. }) if ids.len() == 1
        ));
        // Leaving AnonymousOnly closes hosting again, without a Stop.
        publisher.set_profile(NetworkProfile::Offline);
        assert!(!matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { .. })
        ));
        // And an *open* connection is cut the moment hosting closes.
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        let idle = TcpStream::connect(addr).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        thread::sleep(Duration::from_millis(100));
        publisher.set_profile(NetworkProfile::Offline);
        let started = std::time::Instant::now();
        let mut b = TcpBearer::from_stream(idle).unwrap();
        assert!(b.recv().is_err(), "the idle connection should be cut");
        assert!(started.elapsed() < Duration::from_secs(3));
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn a_withdrawn_view_is_not_served_even_to_a_connection_opened_before_it() {
        let w = world();
        let publisher = node("withdraw", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        publisher.publish(view_for(&w, &publisher)).unwrap();
        let (addr, stop, service) = start_service(&publisher);
        // Connect first, request only after the owner withdraws.
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut b = TcpBearer::from_stream(stream).unwrap();
        thread::sleep(Duration::from_millis(100));
        publisher.unpublish();
        b.send(
            &PublicReadRequest::ListApproved {
                persona: w.persona.clone(),
                after: None,
            }
            .to_bytes()
            .unwrap(),
        )
        .unwrap();
        // A closed connection without a reply is also a refusal.
        if let Ok(frame) = b.recv() {
            assert!(
                matches!(
                    PublicReadResponse::from_bytes(&frame),
                    Ok(PublicReadResponse::Refused(_))
                ),
                "a withdrawn view was served"
            );
        }
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn publishing_requires_the_current_generation_and_an_empty_slot() {
        let w = world();
        let node = node("generation", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        // Built under another policy.
        let foreign = PublicExportBuilder::build(
            &w.persona,
            &[w.object.id().clone()],
            &Source(w.object.clone()),
            &ExportPolicyHandle::new(),
            NOW,
            NOW + 1000,
        )
        .unwrap();
        assert_eq!(node.publish(foreign).unwrap_err(), AnonError::GrantInvalid);

        let first = view_for(&w, &node);
        let stale = view_for(&w, &node);
        node.publish(first).unwrap();
        // The slot is occupied: replacing is unpublish-then-publish.
        assert_eq!(
            node.publish(view_for(&w, &node)).unwrap_err(),
            AnonError::GrantInvalid
        );
        node.unpublish();
        // A view built before the unpublish belongs to the old generation and
        // cannot be put back.
        assert_eq!(node.publish(stale).unwrap_err(), AnonError::GrantInvalid);
        assert!(node.publish(view_for(&w, &node)).is_ok());
        // Revoking through the node's own handle revokes what is published.
        node.policy().revoke_all();
        assert!(!node.public_host().current(clock).unwrap().0.is_live(NOW));
    }

    #[test]
    fn unpublishing_makes_the_service_refuse_new_reads() {
        let w = world();
        let publisher = node("pub2", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        publisher.publish(view_for(&w, &publisher)).unwrap();
        let (addr, stop, service) = start_service(&publisher);
        let reader = AnonNode::new(NET, dir("read2"), Direct(addr), clock).unwrap();
        reader.add_contact(&w.bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        assert!(reader.read(&link(&w, true)).is_ok());
        publisher.unpublish();
        assert!(reader.read(&link(&w, true)).is_err());
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn a_contact_is_pinned_durably_and_a_restart_still_refuses_a_rollback() {
        let w = world();
        let d = dir("pins");
        {
            let node = AnonNode::new(
                NET,
                d.clone(),
                Direct("127.0.0.1:9".parse().unwrap()),
                clock,
            )
            .unwrap();
            node.add_contact(&w.bundle).unwrap();
        }
        assert!(d.join("locator-pins.bin").exists());
        let node = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        assert!(node.add_contact(&w.bundle).is_ok());
        let other = rival_bundle(5);
        assert_eq!(
            node.add_contact(&other).unwrap_err(),
            AnonError::SequenceConflict
        );
        drop(node);
        std::fs::write(d.join("locator-pins.bin"), b"garbage").unwrap();
        assert!(AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock
        )
        .is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// A second validly signed record at the same sequence as `world()`'s.
    fn rival_bundle(endpoint_key: u8) -> LocatorBundle {
        let mut persona = Controller::incept_single_from_seeds(&[21; 32], &[22; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[23; 32], &[24; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let l = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            &delegate,
            ServiceRole::PublicRead,
            1,
            OnionV3Endpoint::from_public_key([endpoint_key; 32], 80).unwrap(),
            1,
            NOW - 1,
            NOW + 600_000,
        )
        .unwrap();
        LocatorBundle::new(&l, &persona.kel(), &delegate.kel()).unwrap()
    }

    #[test]
    fn the_public_service_refuses_a_non_loopback_listener() {
        let node = node("nonloop", "127.0.0.1:9");
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        assert_eq!(
            serve_public(
                &listener,
                &node.public_host(),
                ReadBudget::default(),
                clock,
                &stop
            )
            .unwrap_err(),
            AnonError::ProfileDenied
        );
    }

    #[test]
    fn two_nodes_cannot_share_a_state_directory() {
        let d = dir("lock");
        let first = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        let second = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        );
        assert!(matches!(second, Err(AnonError::Io(_))));
        drop(first);
        assert!(AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock
        )
        .is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    fn rotating_persona() -> (Controller, Controller) {
        let mut persona = Controller::incept_single_from_seeds(&[31; 32], &[32; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[33; 32], &[34; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        (persona, delegate)
    }

    fn issue(p: &Controller, d: &Controller, role: ServiceRole, key: u8) -> LocatorBundle {
        let l = ServiceLocatorV1::issue(
            NET,
            &p.did(),
            d,
            role,
            1,
            OnionV3Endpoint::from_public_key([key; 32], 80).unwrap(),
            1,
            NOW - 1,
            NOW + 600_000,
        )
        .unwrap();
        LocatorBundle::new(&l, &p.kel(), &d.kel()).unwrap()
    }

    #[test]
    fn key_history_freshness_survives_a_restart() {
        let (mut persona, delegate) = rotating_persona();
        let old = issue(&persona, &delegate, ServiceRole::PublicRead, 8);
        persona.rotate().unwrap();
        let new = issue(&persona, &delegate, ServiceRole::Replica, 8);
        let d = dir("fresh");
        {
            let node = AnonNode::new(
                NET,
                d.clone(),
                Direct("127.0.0.1:9".parse().unwrap()),
                clock,
            )
            .unwrap();
            node.add_contact(&new).unwrap();
        }
        let node = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        assert!(
            node.add_contact(&old).is_err(),
            "a stale history must not pass again after a restart"
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn authenticated_revocation_with_failed_key_history_persistence_stops_the_node() {
        let (mut persona, delegate) = rotating_persona();
        let initial = issue(&persona, &delegate, ServiceRole::PublicRead, 8);
        let d = dir("revocation-write-failure");
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let node = AnonNode::new(NET, d.clone(), Never(dials.clone()), clock).unwrap();
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.add_contact(&initial).unwrap();
        assert_eq!(node.contact_count(), 1);

        // A verified, newer persona history now revokes the old delegate.
        // Simulate local persistence failure with a non-directory in the KEL
        // store's path: this does not depend on running CI as root/nonroot.
        persona.revoke_device(&delegate.did()).unwrap();
        let revoking = issue(&persona, &delegate, ServiceRole::PublicRead, 9);
        let kels = d.join("kels");
        std::fs::remove_dir_all(&kels).unwrap();
        std::fs::write(&kels, b"blocked").unwrap();
        let err = node.add_contact(&revoking).unwrap_err();
        assert!(matches!(err, AnonError::Io(_)), "{err}");
        // No old cached contact may remain reachable after we have verified
        // a revocation that cannot yet be made durable.
        assert!(node.is_stopped());
        assert!(node.public_host().current(clock).is_none());
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        drop(node);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_revoking_history_cuts_off_the_cached_contact_even_when_its_own_locator_is_unusable() {
        let (mut persona, delegate) = rotating_persona();
        let good = issue(&persona, &delegate, ServiceRole::PublicRead, 8);
        let d = dir("revoke");
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let node = AnonNode::new(NET, d.clone(), Never(dials.clone()), clock).unwrap();
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.add_contact(&good).unwrap();
        assert_eq!(node.contact_count(), 1);

        // The persona revokes the delegate. The bundle carrying that newer
        // history has a locator that cannot itself be accepted (the revoked
        // delegate signed it), but the *history* must still take effect.
        persona.revoke_device(&delegate.did()).unwrap();
        let revoking = issue(&persona, &delegate, ServiceRole::PublicRead, 9);
        assert!(node.add_contact(&revoking).is_err());
        assert_eq!(node.contact_count(), 0, "the revoked contact must be gone");
        let label = MininetLink {
            persona: PersonaLabel::from_did(&persona.did()).unwrap(),
            object: None,
        };
        assert_eq!(node.read(&label).unwrap_err(), AnonError::NotApproved);
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "no dial for a revoked contact"
        );
        drop(node);

        // A restart cannot restore the revoked authority: the older bundle is
        // refused against the persisted newer history.
        let node = AnonNode::new(NET, d.clone(), Never(dials), clock).unwrap();
        assert!(node.add_contact(&good).is_err());
        assert_eq!(node.contact_count(), 0);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_stored_history_capacity_is_checked_before_anything_is_committed() {
        let w = world();
        let d = dir("capacity");
        let node = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        let kels = d.join("kels");
        std::fs::create_dir_all(&kels).unwrap();
        // Fill to one short of the limit with placeholder history files.
        for i in 0..MAX_STORED_KELS - 1 {
            std::fs::write(kels.join(format!("filler{i}.kel")), b"x").unwrap();
        }
        // A bundle needs room for two new histories: refused up front...
        assert_eq!(
            node.add_contact(&w.bundle).unwrap_err(),
            AnonError::LimitExceeded
        );
        // ...with nothing half-written: no contact, no pins, no new history.
        assert_eq!(node.contact_count(), 0);
        assert!(!d.join("locator-pins.bin").exists());
        assert_eq!(
            std::fs::read_dir(&kels).unwrap().count(),
            MAX_STORED_KELS - 1
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn content_that_does_not_verify_as_the_personas_is_never_shown() {
        let w = world();
        let persona_did = w.persona.clone();
        let rogue = Controller::incept_device_single_from_seeds(&persona_did, &[61; 32], &[62; 32])
            .unwrap();
        let forged = ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(b"forged".to_vec()))
            .sign(&persona_did, &rogue)
            .unwrap();
        let publisher = node("forge-pub", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        let view = PublicExportBuilder::build(
            &persona_did,
            &[forged.id().clone()],
            &Many(vec![forged.clone()]),
            &publisher.policy(),
            NOW,
            NOW + 1000,
        )
        .unwrap();
        publisher.publish(view).unwrap();
        let (addr, stop, service) = start_service(&publisher);
        let reader = AnonNode::new(NET, dir("forge-read"), Direct(addr), clock).unwrap();
        reader.add_contact(&w.bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        let link = MininetLink {
            persona: PersonaLabel::from_did(&persona_did).unwrap(),
            object: Some(forged.id().clone()),
        };
        assert_eq!(reader.read(&link).unwrap_err(), AnonError::NotApproved);
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn a_client_that_trickles_bytes_cannot_hold_the_service_past_the_deadline() {
        use std::io::Write;
        let w = world();
        let node = node("trickle", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        // A valid, live view is published: the slow client is slow, not idle.
        node.publish(view_for(&w, &node)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = node.public_host();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let service = thread::spawn(move || {
            serve_public_with_deadline(
                &listener,
                &host,
                ReadBudget::default(),
                clock,
                &flag,
                Duration::from_millis(600),
            )
            .unwrap();
        });
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(&[0, 0, 0, 200]).unwrap();
        let started = std::time::Instant::now();
        let mut closed = false;
        for _ in 0..40 {
            thread::sleep(Duration::from_millis(100));
            if slow.write_all(&[1]).is_err() {
                closed = true;
                break;
            }
        }
        assert!(closed, "the connection should have been cut");
        assert!(started.elapsed() < Duration::from_secs(3));
        // The loop is free again: an honest request is answered.
        assert!(matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { .. })
        ));
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn stop_releases_a_reader_blocked_on_a_silent_service() {
        let w = world();
        // A service that accepts and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let reader = Arc::new(AnonNode::new(NET, dir("silent"), Direct(addr), clock).unwrap());
        reader.add_contact(&w.bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        let (r2, l) = (reader.clone(), link(&w, true));
        let t = thread::spawn(move || r2.read(&l));
        let (_held, _) = silent.accept().unwrap();
        thread::sleep(Duration::from_millis(200));
        let started = std::time::Instant::now();
        reader.stop_all();
        let res = t.join().unwrap();
        assert!(res.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "stop must release the blocked read promptly, not wait for its deadline"
        );
    }

    #[test]
    fn a_grant_from_another_broker_is_refused_by_the_connector() {
        let w = world();
        let a = node("brk-a", "127.0.0.1:9");
        let b = node("brk-b", "127.0.0.1:9");
        a.set_profile(NetworkProfile::AnonymousOnly);
        b.set_profile(NetworkProfile::AnonymousOnly);
        let locator = ServiceLocatorV1::from_bytes(&w.bundle.locator).unwrap();
        let mut freshness = FreshnessPins::new();
        let mut pins = LocatorPins::new();
        let verified = w
            .bundle
            .verify(NET, NOW, &mut freshness, &mut pins)
            .unwrap();
        let _ = locator;
        let grant = a
            .broker
            .authorize_anonymous(
                &verified,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    deadline_ms: NOW + 10_000,
                    max_bytes: 1024,
                    max_objects: 4,
                },
                NOW,
            )
            .unwrap();
        assert_eq!(
            b.broker.revalidate(&grant, NOW).unwrap_err(),
            AnonError::GrantInvalid
        );
        assert!(a.broker.revalidate(&grant, NOW).is_ok());
    }

    #[test]
    fn equivocation_evidence_is_durable_even_though_the_contact_is_rejected() {
        let w = world();
        let d = dir("evidence");
        let node = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        node.add_contact(&w.bundle).unwrap();
        assert_eq!(
            node.add_contact(&rival_bundle(5)).unwrap_err(),
            AnonError::SequenceConflict
        );
        drop(node);
        let reloaded = LocatorPins::load(&d.join("locator-pins.bin")).unwrap();
        assert_eq!(reloaded.conflicts().len(), 1);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_retired_publishers_content_is_shown_only_with_the_roots_endorsement() {
        use crate::persona::Persona;
        let mut p = Persona::create().unwrap();
        let did = p.did();
        let post = |p: &Persona, text: &str| {
            ObjectBuilder::new(ObjectType::POST)
                .payload(Payload::Public(text.as_bytes().to_vec()))
                .sign(&p.did(), p.publisher().unwrap())
                .unwrap()
        };
        let old_post = post(&p, "from the old publisher");
        let other_old = post(&p, "never endorsed");
        let old_kel = p.publisher_kel().unwrap();
        p.revoke_publisher().unwrap();
        p.replace_publisher().unwrap();
        let new_post = post(&p, "from the new publisher");
        let publisher_ctl = p.publisher().unwrap();
        let locator = ServiceLocatorV1::issue(
            NET,
            &did,
            publisher_ctl,
            ServiceRole::PublicRead,
            1,
            OnionV3Endpoint::from_public_key([4; 32], 80).unwrap(),
            1,
            NOW - 1,
            NOW + 600_000,
        )
        .unwrap();
        let bundle = LocatorBundle::new(&locator, &p.root_kel(), &publisher_ctl.kel()).unwrap();

        // The publisher serves all three approved objects.
        let publisher = node("hist-pub", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        publisher
            .replace_published(
                &did,
                vec![old_post.clone(), other_old.clone(), new_post.clone()],
                600_000,
            )
            .unwrap();
        let (addr, stop, service) = start_service(&publisher);
        let reader = AnonNode::new(NET, dir("hist-read"), Direct(addr), clock).unwrap();
        reader.add_contact(&bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        let link_to = |o: &Object| MininetLink {
            persona: PersonaLabel::from_did(&did).unwrap(),
            object: Some(o.id().clone()),
        };

        // Current content is shown; old content is not, without evidence.
        assert_eq!(
            reader.read(&link_to(&new_post)).unwrap()[0].1,
            "from the new publisher"
        );
        assert_eq!(
            reader.read(&link_to(&old_post)).unwrap_err(),
            AnonError::NotApproved
        );

        // The root endorses exactly one old object.
        let manifest = p
            .endorse_retired_content(&old_kel.did(), std::slice::from_ref(old_post.id()), NOW)
            .unwrap();
        // A stranger's endorsement, and the *current* delegate as "retired",
        // are refused.
        let stranger = Persona::create().unwrap();
        let mut s2 = Persona::create().unwrap();
        let s2_kel = s2.publisher_kel().unwrap();
        s2.revoke_publisher().unwrap();
        let foreign = s2
            .endorse_retired_content(&s2_kel.did(), std::slice::from_ref(old_post.id()), NOW)
            .unwrap();
        assert!(reader.add_retirement(foreign, &s2_kel).is_err());
        assert!(reader
            .add_retirement(manifest.clone(), &stranger.root_kel())
            .is_err());
        assert!(reader
            .add_retirement(manifest.clone(), &publisher_ctl.kel())
            .is_err());
        reader.add_retirement(manifest, &old_kel).unwrap();

        let shown_old = reader.read(&link_to(&old_post)).unwrap();
        assert!(
            shown_old[0].1.starts_with(HISTORICAL_MARKER),
            "{:?}",
            shown_old
        );
        assert!(shown_old[0].1.ends_with("from the old publisher"));
        // The object the root did not name stays refused, though the same
        // revoked key signed it.
        assert_eq!(
            reader.read(&link_to(&other_old)).unwrap_err(),
            AnonError::NotApproved
        );
        // Current content is unaffected and unmarked.
        assert_eq!(
            reader.read(&link_to(&new_post)).unwrap()[0].1,
            "from the new publisher"
        );
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn replacing_what_is_published_withdraws_the_old_snapshot_first() {
        let w = world();
        let node = node("replace", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.replace_published(&w.persona, vec![w.object.clone()], 600_000)
            .unwrap();
        let first = node.public_host().current(clock).unwrap().0;
        assert!(first.is_live(NOW));
        // Replacing revokes the old snapshot a connection may still hold.
        node.replace_published(&w.persona, vec![w.object.clone()], 600_000)
            .unwrap();
        assert!(!first.is_live(NOW), "the superseded snapshot must be dead");
        assert!(node.public_host().current(clock).unwrap().0.is_live(NOW));
        // Someone else's objects are refused and nothing stays published.
        let stranger = Controller::incept_single_from_seeds(&[70; 32], &[71; 32]).unwrap();
        assert!(node
            .replace_published(&stranger.did(), vec![w.object.clone()], 600_000)
            .is_err());
        assert!(node.public_host().current(clock).is_none());
    }

    #[test]
    fn revocation_evidence_survives_a_stale_delegate_history_in_the_same_bundle() {
        let (mut persona, mut delegate) = rotating_persona();
        // A locator signed before the delegate rotated, carrying the delegate's
        // *older* history.
        let stale_locator_bundle_parts = {
            let l = ServiceLocatorV1::issue(
                NET,
                &persona.did(),
                &delegate,
                ServiceRole::Replica,
                1,
                OnionV3Endpoint::from_public_key([6; 32], 80).unwrap(),
                1,
                NOW - 1,
                NOW + 600_000,
            )
            .unwrap();
            (l, delegate.kel())
        };
        delegate.rotate().unwrap();
        let good = issue(&persona, &delegate, ServiceRole::PublicRead, 8);

        let d = dir("stale-delegate");
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let node = AnonNode::new(NET, d.clone(), Never(dials.clone()), clock).unwrap();
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.add_contact(&good).unwrap();
        assert_eq!(node.contact_count(), 1);

        // The persona revokes the delegate. The only bundle that carries that
        // news pairs it with the delegate's stale history, so the bundle as a
        // whole is refused -- but the authenticated revocation must still land.
        persona.revoke_device(&delegate.did()).unwrap();
        let (l, old_delegate_kel) = stale_locator_bundle_parts;
        let carrier = LocatorBundle::new(&l, &persona.kel(), &old_delegate_kel).unwrap();
        assert!(node.add_contact(&carrier).is_err());
        assert_eq!(node.contact_count(), 0, "the revoked contact must be gone");
        let label = MininetLink {
            persona: PersonaLabel::from_did(&persona.did()).unwrap(),
            object: None,
        };
        assert_eq!(node.read(&label).unwrap_err(), AnonError::NotApproved);
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        drop(node);

        // After a restart the revocation is still known: the pre-revocation
        // bundle cannot bring the contact back.
        let node = AnonNode::new(NET, d.clone(), Never(dials), clock).unwrap();
        assert!(node.add_contact(&good).is_err());
        assert_eq!(node.contact_count(), 0);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn an_oversized_request_is_refused_from_its_header_without_reading_the_body() {
        use std::io::{Read, Write};
        let w = world();
        let node = node("big-request", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.publish(view_for(&w, &node)).unwrap();
        let (addr, stop, service) = start_service(&node);
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Claim a 12 MiB request and send only the header, then wait: a server
        // that waited for the body would hold this open until its deadline.
        s.write_all(&(12u32 << 20).to_be_bytes()).unwrap();
        let started = std::time::Instant::now();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "the connection should simply be closed");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "refused from the header, not after the body"
        );
        // One byte over the request limit is refused the same way, and the
        // limit itself is accepted.
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&((MAX_REQUEST_BYTES as u32) + 1).to_be_bytes())
            .unwrap();
        assert_eq!(s.read(&mut buf).unwrap_or(0), 0);
        // The service is still fine for an honest client.
        assert!(matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { .. })
        ));
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn a_reply_stops_being_written_the_moment_it_is_cancelled() {
        use std::io::Read;
        use std::sync::atomic::AtomicUsize;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let checks = Arc::new(AtomicUsize::new(0));
        let c2 = checks.clone();
        let server = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            // Allow exactly three chunks, then report "withdrawn".
            let mut out = PublicStream::new(
                s,
                MAX_REQUEST_BYTES,
                Arc::new(move || c2.fetch_add(1, Ordering::SeqCst) >= 3),
            );
            out.send(&vec![7u8; 4 * 1024 * 1024])
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut received = Vec::new();
        let _ = c.read_to_end(&mut received);
        assert!(
            server.join().unwrap().is_err(),
            "the send must report cancellation"
        );
        // Three 32 KiB chunks at most (the first carries the 4-byte header).
        assert!(received.len() <= 3 * 32 * 1024, "{} bytes", received.len());
        assert!(received.len() < 4 * 1024 * 1024 / 8);
    }

    #[test]
    fn withdrawing_the_publication_stops_a_large_reply_in_flight() {
        use std::io::Read;
        let mut persona = Controller::incept_single_from_seeds(&[51; 32], &[52; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[53; 32], &[54; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        // About 7.5 MiB of public objects, all requested at once.
        let objects: Vec<Object> = (0..7u8)
            .map(|i| {
                ObjectBuilder::new(ObjectType::POST)
                    .payload(Payload::Public(vec![b'a' + i; 1_040_000]))
                    .sign(&persona.did(), &delegate)
                    .unwrap()
            })
            .collect();
        let node = node("inflight", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.replace_published(&persona.did(), objects.clone(), 600_000)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = node.public_host();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let service = thread::spawn(move || {
            let big = ReadBudget {
                max_objects: 64,
                max_bytes: 7_900_000,
            };
            serve_public(&listener, &host, big, clock, &flag).unwrap();
        });

        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut writer = TcpBearer::from_stream(stream.try_clone().unwrap()).unwrap();
        let request = PublicReadRequest::FetchObjects {
            persona: persona.did(),
            ids: objects.iter().map(|o| o.id().clone()).collect(),
        }
        .to_bytes()
        .unwrap();
        writer.send(&request).unwrap();
        // Read a little, so the reply is demonstrably under way, then stop
        // reading long enough for the server to block on a full socket.
        let mut reader = stream;
        let mut got = vec![0u8; 64 * 1024];
        reader.read_exact(&mut got).unwrap();
        thread::sleep(Duration::from_millis(400));
        node.unpublish();
        // Drain whatever was already buffered; the rest must never arrive.
        let mut total = got.len();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        let full = 7 * 1_040_000;
        eprintln!("received {total} of about {full} bytes after withdrawal");
        assert!(
            total < full,
            "the whole reply was delivered after the view was withdrawn ({total} bytes)"
        );
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn stalled_clients_do_not_starve_an_honest_reader_and_stop_ends_them_promptly() {
        use std::io::Write;
        let w = world();
        let node = node("starve", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.publish(view_for(&w, &node)).unwrap();
        let (addr, stop, service) = start_service(&node);
        // Several clients that connect, send half a header, and hold the line.
        let mut stalled = Vec::new();
        for _ in 0..6 {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(&[0, 0]).unwrap();
            stalled.push(s);
        }
        thread::sleep(Duration::from_millis(100));
        let started = std::time::Instant::now();
        assert!(matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { .. })
        ));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "an honest reader waited behind stalled clients"
        );
        // Stop ends the service without waiting out the 15 s connection deadline.
        let t = std::time::Instant::now();
        node.stop_all();
        service.join().unwrap();
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        stop.store(true, Ordering::SeqCst);
        drop(stalled);
    }

    #[test]
    fn new_connections_are_dropped_only_when_every_worker_is_busy() {
        use std::io::Write;
        let w = world();
        let node = node("saturate", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        node.publish(view_for(&w, &node)).unwrap();
        let (addr, stop, service) = start_service(&node);
        let mut held = Vec::new();
        for _ in 0..MAX_PUBLIC_WORKERS {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(&[0]).unwrap();
            held.push(s);
        }
        thread::sleep(Duration::from_millis(300));
        // Saturated: an honest request gets nothing (documented limit).
        assert!(!matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { .. })
        ));
        // Releasing the slots restores service.
        drop(held);
        thread::sleep(Duration::from_millis(300));
        assert!(matches!(
            raw_request(addr, &w.persona),
            Ok(PublicReadResponse::Approved { .. })
        ));
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    /// A persona with a delegate, a verified locator bundle, and `n` signed
    /// public posts.
    fn many_posts(n: usize) -> (did_mini::Did, LocatorBundle, Vec<Object>) {
        let mut persona = Controller::incept_single_from_seeds(&[81; 32], &[82; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[83; 32], &[84; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let objects = (0..n)
            .map(|i| {
                ObjectBuilder::new(ObjectType::POST)
                    .payload(Payload::Public(format!("post {i}").into_bytes()))
                    .sign(&persona.did(), &delegate)
                    .unwrap()
            })
            .collect();
        let bundle = issue(&persona, &delegate, ServiceRole::PublicRead, 8);
        (persona.did(), bundle, objects)
    }

    #[test]
    fn a_listing_larger_than_one_page_is_fully_traversable_in_order() {
        let (did, bundle, objects) = many_posts(150);
        let publisher = node("pages-pub", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        publisher
            .replace_published(&did, objects.clone(), 600_000)
            .unwrap();
        let (addr, stop, service) = start_service(&publisher);
        let reader = AnonNode::new(NET, dir("pages-read"), Direct(addr), clock).unwrap();
        reader.add_contact(&bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        let listed = reader
            .read(&MininetLink {
                persona: PersonaLabel::from_did(&did).unwrap(),
                object: None,
            })
            .unwrap();
        assert_eq!(listed.len(), 150, "every approved id, across 3 pages");
        let ids: Vec<&str> = listed.iter().map(|(id, _)| id.as_str()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ids, sorted, "ascending, no repeats");
        let mut expected: Vec<String> = objects
            .iter()
            .map(|o| o.id().as_str().to_string())
            .collect();
        expected.sort();
        assert_eq!(ids, expected.iter().map(String::as_str).collect::<Vec<_>>());
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    /// A one-connection stand-in service that answers each request with
    /// whatever `reply` says (request number, request) -> response.
    fn scripted_service(
        reply: impl Fn(usize, PublicReadRequest) -> PublicReadResponse + Send + 'static,
    ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut b = TcpBearer::from_stream(s).unwrap();
            let mut n = 0;
            while let Ok(frame) = b.recv() {
                let Ok(req) = PublicReadRequest::from_bytes(&frame) else {
                    break;
                };
                let out = reply(n, req).to_bytes().unwrap();
                n += 1;
                if b.send(&out).is_err() {
                    break;
                }
            }
        });
        (addr, h)
    }

    #[test]
    fn a_hostile_service_cannot_corrupt_or_stretch_a_listing() {
        let (did, bundle, objects) = many_posts(8);
        let mut ids: Vec<ObjectId> = objects.iter().map(|o| o.id().clone()).collect();
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let link = MininetLink {
            persona: PersonaLabel::from_did(&did).unwrap(),
            object: None,
        };
        let read_against = |name: &str, svc: (std::net::SocketAddr, thread::JoinHandle<()>)| {
            let reader = AnonNode::new(NET, dir(name), Direct(svc.0), clock).unwrap();
            reader.add_contact(&bundle).unwrap();
            reader.set_profile(NetworkProfile::AnonymousOnly);
            let out = reader.read(&link);
            drop(reader);
            let _ = svc.1.join();
            out
        };

        // Descending ids.
        let (a, b) = (ids[1].clone(), ids[0].clone());
        let out = read_against(
            "evil-order",
            scripted_service(move |_, _| PublicReadResponse::Approved {
                ids: vec![a.clone(), b.clone()],
                more: false,
            }),
        );
        assert_eq!(out.unwrap_err(), AnonError::Protocol);

        // A repeated id across pages (the cursor must advance).
        let first = ids[0].clone();
        let out = read_against(
            "evil-repeat",
            scripted_service(move |_, _| PublicReadResponse::Approved {
                ids: vec![first.clone()],
                more: true,
            }),
        );
        assert_eq!(out.unwrap_err(), AnonError::Protocol);

        // "More" with nothing in the page.
        let out = read_against(
            "evil-empty",
            scripted_service(|_, _| PublicReadResponse::Approved {
                ids: vec![],
                more: true,
            }),
        );
        assert_eq!(out.unwrap_err(), AnonError::Protocol);

        // An endless listing: always ascending, always "more".
        let many: Vec<ObjectId> = {
            let (_, _, objs) = many_posts(400);
            let mut v: Vec<ObjectId> = objs.iter().map(|o| o.id().clone()).collect();
            v.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            v
        };
        let out = read_against(
            "evil-endless",
            scripted_service(move |n, _| PublicReadResponse::Approved {
                ids: vec![many[n].clone()],
                more: true,
            }),
        );
        assert_eq!(out.unwrap_err(), AnonError::LimitExceeded);
    }

    #[test]
    fn a_publication_that_changes_between_pages_never_skips_or_repeats_a_surviving_id() {
        let (did, _bundle, objects) = many_posts(10);
        let node = node("page-change", "127.0.0.1:9");
        node.set_profile(NetworkProfile::AnonymousOnly);
        let small = ReadBudget {
            max_objects: 4,
            max_bytes: 1 << 20,
        };
        node.replace_published(&did, objects.clone(), 600_000)
            .unwrap();
        let ask = |after: Option<ObjectId>| {
            let view = node.public_host().current(clock).unwrap().0;
            let req = PublicReadRequest::ListApproved {
                persona: did.clone(),
                after,
            }
            .to_bytes()
            .unwrap();
            match PublicReadResponse::from_bytes(&crate::proto::serve(&view, &req, small, NOW))
                .unwrap()
            {
                PublicReadResponse::Approved { ids, more } => (ids, more),
                other => panic!("{other:?}"),
            }
        };
        let (page1, more1) = ask(None);
        assert_eq!((page1.len(), more1), (4, true));
        // Between pages the owner withdraws the first object and publishes
        // the rest: the cursor is an id, so page two continues from there.
        let removed = page1[0].clone();
        let rest: Vec<Object> = objects
            .iter()
            .filter(|o| *o.id() != removed)
            .cloned()
            .collect();
        node.replace_published(&did, rest, 600_000).unwrap();
        let mut seen: Vec<ObjectId> = page1.clone();
        let mut after = page1.last().cloned();
        loop {
            let (ids, more) = ask(after.clone());
            seen.extend(ids.clone());
            after = ids.last().cloned();
            if !more {
                break;
            }
        }
        let mut uniq: Vec<&str> = seen.iter().map(ObjectId::as_str).collect();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), seen.len(), "no id repeated");
        for o in &objects {
            assert!(
                seen.iter().any(|s| s == o.id()),
                "an id that stayed published was skipped"
            );
        }
    }

    fn locator_at(
        persona: &crate::persona::Persona,
        endpoint_key: u8,
        sequence: u64,
        role: ServiceRole,
    ) -> LocatorBundle {
        let publisher = persona.publisher().unwrap();
        let l = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            publisher,
            role,
            1,
            OnionV3Endpoint::from_public_key([endpoint_key; 32], 80).unwrap(),
            sequence,
            NOW - 1,
            NOW + 600_000,
        )
        .unwrap();
        LocatorBundle::new(&l, &persona.root_kel(), &publisher.kel()).unwrap()
    }

    fn endpoint_of(node: &AnonNode<Direct>, did: &did_mini::Did) -> OnionV3Endpoint {
        node.inner()
            .contacts
            .get(&PersonaLabel::from_did(did).unwrap().hostname())
            .unwrap()
            .locator
            .endpoint()
            .clone()
    }

    #[test]
    fn opening_a_persona_refreshes_its_contact_and_endorsements_from_what_the_publisher_serves() {
        use crate::persona::Persona;
        let mut p = Persona::create().unwrap();
        let did = p.did();
        let sign = |p: &Persona, t: &str| {
            ObjectBuilder::new(ObjectType::POST)
                .payload(Payload::Public(t.as_bytes().to_vec()))
                .sign(&p.did(), p.publisher().unwrap())
                .unwrap()
        };
        let old_post = sign(&p, "from the first publisher");
        let old_kel = p.publisher_kel().unwrap();
        p.revoke_publisher().unwrap();
        p.replace_publisher().unwrap();
        let new_post = sign(&p, "from the second publisher");

        // The reader only has an early locator (sequence 1, one onion).
        let v1 = locator_at(&p, 41, 1, ServiceRole::PublicRead);
        // The publisher serves a newer one (sequence 2, a different onion) and
        // the root's endorsement of the old post.
        let v2 = locator_at(&p, 42, 2, ServiceRole::PublicRead);
        let endorsement = p
            .retirement_bundle(&old_kel.did(), std::slice::from_ref(old_post.id()), NOW)
            .unwrap();

        let publisher = node("evid-pub", "127.0.0.1:9");
        publisher.set_profile(NetworkProfile::AnonymousOnly);
        publisher.set_evidence(&v2, &[endorsement]).unwrap();
        publisher
            .replace_published(&did, vec![old_post.clone(), new_post.clone()], 600_000)
            .unwrap();
        let (addr, stop, service) = start_service(&publisher);

        let reader = AnonNode::new(NET, dir("evid-read"), Direct(addr), clock).unwrap();
        reader.add_contact(&v1).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        let link = |o: Option<&Object>| MininetLink {
            persona: PersonaLabel::from_did(&did).unwrap(),
            object: o.map(|o| o.id().clone()),
        };
        assert_eq!(
            endpoint_of(&reader, &did),
            OnionV3Endpoint::from_public_key([41; 32], 80).unwrap()
        );
        // The old post is not readable yet: no endorsement is known.
        assert_eq!(
            reader.read(&link(Some(&old_post))).unwrap_err(),
            AnonError::NotApproved
        );

        // Opening the persona lists it *and* pulls the publisher's evidence.
        assert_eq!(reader.read(&link(None)).unwrap().len(), 2);
        assert_eq!(
            endpoint_of(&reader, &did),
            OnionV3Endpoint::from_public_key([42; 32], 80).unwrap(),
            "the contact moved to the newer signed locator"
        );
        let shown = reader.read(&link(Some(&old_post))).unwrap();
        assert!(shown[0].1.starts_with(HISTORICAL_MARKER), "{shown:?}");
        assert_eq!(
            reader.read(&link(Some(&new_post))).unwrap()[0].1,
            "from the second publisher"
        );
        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn evidence_from_a_hostile_service_cannot_introduce_roll_back_or_replace_anything() {
        use crate::persona::Persona;
        let p = Persona::create().unwrap();
        let did = p.did();
        let post = ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(b"hello".to_vec()))
            .sign(&did, p.publisher().unwrap())
            .unwrap();
        let v2 = locator_at(&p, 42, 2, ServiceRole::PublicRead);
        let other = Persona::create().unwrap();
        let strangers = locator_at(&other, 77, 1, ServiceRole::PublicRead);
        let replica = locator_at(&p, 43, 9, ServiceRole::Replica);
        let older = locator_at(&p, 40, 1, ServiceRole::PublicRead);
        let link = MininetLink {
            persona: PersonaLabel::from_did(&did).unwrap(),
            object: None,
        };
        let id = post.id().clone();
        let attempt = |name: &str, evidence: EvidenceSet| {
            let listing_id = id.clone();
            let svc = scripted_service(move |_, req| match req {
                PublicReadRequest::ListApproved { .. } => PublicReadResponse::Approved {
                    ids: vec![listing_id.clone()],
                    more: false,
                },
                _ => PublicReadResponse::Evidence(evidence.clone()),
            });
            let reader = AnonNode::new(NET, dir(name), Direct(svc.0), clock).unwrap();
            reader.add_contact(&v2).unwrap();
            reader.set_profile(NetworkProfile::AnonymousOnly);
            let before = endpoint_of(&reader, &did);
            let listing = reader.read(&link).unwrap();
            assert_eq!(listing.len(), 1, "the listing itself still works");
            let after = endpoint_of(&reader, &did);
            assert_eq!(reader.contact_count(), 1, "{name}: nothing was added");
            drop(reader);
            let _ = svc.1.join();
            (before, after)
        };
        let bytes = |b: &LocatorBundle| b.to_bytes().unwrap();
        for (name, evidence) in [
            (
                "stranger",
                EvidenceSet {
                    locator: bytes(&strangers),
                    retirements: vec![],
                },
            ),
            (
                "replica",
                EvidenceSet {
                    locator: bytes(&replica),
                    retirements: vec![],
                },
            ),
            (
                "rollback",
                EvidenceSet {
                    locator: bytes(&older),
                    retirements: vec![],
                },
            ),
            (
                "garbage",
                EvidenceSet {
                    locator: vec![9; 300],
                    retirements: vec![vec![1; 50]; 3],
                },
            ),
            ("empty", EvidenceSet::default()),
        ] {
            let (before, after) = attempt(&format!("hostile-{name}"), evidence);
            assert_eq!(before, after, "{name}: the contact must not change");
        }
    }

    #[test]
    fn an_unavailable_reply_is_a_typed_refusal_not_a_hang() {
        // Sanity for the wire shape the gate tests rely on.
        let r = PublicReadResponse::Refused(Refusal::Unavailable);
        assert_eq!(
            PublicReadResponse::from_bytes(&r.to_bytes().unwrap()).unwrap(),
            r
        );
    }
}
