//! The public export view: the only thing an anonymous reader can ever see.
//!
//! An anonymous public-read service never reads the live store directly. The
//! owner builds an immutable [`PublicExportView`] from an explicit list of
//! approved object ids; the view snapshots those objects' canonical bytes and
//! serves nothing else. Objects are accepted only if they are
//! `Payload::Public`, authored by the persona being exported, within size caps,
//! and every link target is itself approved (bounded dependencies, so a reader
//! can never be led from an approved object to an unapproved one).
//!
//! Revocation is a policy-generation bump or global stop, checked on every
//! object served, so a long transfer stops mid-way. A request for an object
//! that is absent and one that is merely unapproved are indistinguishable.
//!
//! What this is not: it does not hide that the persona exists or publishes, and
//! content already served cannot be recalled.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use did_mini::Did;
use mini_objects::{Object, ObjectId, Payload};
use mini_store::{Backend, Store};

use crate::{AnonError, Result};

/// Most objects one view may approve.
pub const MAX_EXPORT_OBJECTS: usize = 4096;
/// Largest single approved object, in encoded bytes.
pub const MAX_EXPORT_OBJECT_BYTES: usize = 1024 * 1024;
/// Largest total snapshot.
pub const MAX_EXPORT_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Read access to a local object source (a `mini_store::Store` or a test fake).
pub trait ObjectRead {
    /// The object with `id`, if held.
    fn read_object(&self, id: &ObjectId) -> Result<Option<Object>>;
}

impl<B: Backend> ObjectRead for Store<B> {
    fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
        if !self
            .contains(id)
            .map_err(|e| AnonError::Object(e.to_string()))?
        {
            return Ok(None);
        }
        self.get(id)
            .map(Some)
            .map_err(|e| AnonError::Object(e.to_string()))
    }
}

/// Shared revocation state. Cloning shares the same state, so the owner's
/// "stop" reaches every in-flight view.
#[derive(Debug, Clone, Default)]
pub struct ExportPolicyHandle {
    inner: Arc<PolicyInner>,
}

#[derive(Debug, Default)]
struct PolicyInner {
    generation: AtomicU64,
    stopped: AtomicBool,
}

impl ExportPolicyHandle {
    /// A fresh policy at generation 0, not stopped.
    pub fn new() -> Self {
        Self::default()
    }
    /// Whether `other` is this very handle (shared state), not merely equal.
    pub fn same_as(&self, other: &ExportPolicyHandle) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
    /// Current generation.
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::SeqCst)
    }
    /// Revoke every view built before now.
    pub fn revoke_all(&self) {
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
    }
    /// Global stop.
    pub fn stop(&self) {
        self.inner.stopped.store(true, Ordering::SeqCst);
    }
    /// Lift a global stop (views built earlier stay revoked only if revoked).
    pub fn resume(&self) {
        self.inner.stopped.store(false, Ordering::SeqCst);
    }
    /// Whether stopped.
    pub fn is_stopped(&self) -> bool {
        self.inner.stopped.load(Ordering::SeqCst)
    }
}

/// Most retirement proofs one evidence set carries.
pub const MAX_EVIDENCE_RETIREMENTS: usize = 8;
/// Largest total size of one evidence set, so a reply stays well inside a
/// grant's byte allowance.
pub const MAX_EVIDENCE_BYTES: usize = 1024 * 1024;

/// What a publisher offers about *itself*, verifiable by anyone who already
/// trusts nothing but the persona's key history: its latest signed locator
/// bundle and the root's retirement endorsements. These are the same canonical
/// files an operator would otherwise copy by hand; a reader treats them as
/// untrusted bytes and runs them through the normal verification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EvidenceSet {
    /// A canonical locator bundle.
    pub locator: Vec<u8>,
    /// Canonical retirement bundles.
    pub retirements: Vec<Vec<u8>>,
}

impl EvidenceSet {
    /// Whether the set is within its bounds.
    pub fn within_limits(&self) -> bool {
        self.locator.len() <= crate::locator::MAX_BUNDLE_BYTES
            && self.retirements.len() <= MAX_EVIDENCE_RETIREMENTS
            && self
                .retirements
                .iter()
                .all(|r| r.len() <= crate::persona::MAX_RETIREMENT_BUNDLE_BYTES)
            && self.locator.len() + self.retirements.iter().map(Vec::len).sum::<usize>()
                <= MAX_EVIDENCE_BYTES
    }
}

/// An immutable, expiring set of approved public objects.
#[derive(Debug, Clone)]
pub struct PublicExportView {
    persona: Did,
    /// Shared, immutable evidence about the publisher, if it has any.
    evidence: Option<std::sync::Arc<EvidenceSet>>,
    /// Shared, immutable: cloning a view is constant-time however large it is.
    objects: std::sync::Arc<HashMap<ObjectId, Vec<u8>>>,
    generation: u64,
    expires_at_ms: u64,
    policy: ExportPolicyHandle,
}

/// Builds a view from an explicit approval list.
pub struct PublicExportBuilder;

impl PublicExportBuilder {
    /// Snapshot `approved` objects of `persona` from `source`.
    pub fn build(
        persona: &Did,
        approved: &[ObjectId],
        source: &dyn ObjectRead,
        policy: &ExportPolicyHandle,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<PublicExportView> {
        if expires_at_ms <= now_ms {
            return Err(AnonError::Expired);
        }
        if approved.is_empty() || approved.len() > MAX_EXPORT_OBJECTS {
            return Err(AnonError::LimitExceeded);
        }
        let mut objects = HashMap::new();
        let mut total = 0usize;
        let mut links = Vec::new();
        for id in approved {
            let object = source.read_object(id)?.ok_or(AnonError::NotApproved)?;
            if object.id() != id {
                return Err(AnonError::Object("id mismatch".into()));
            }
            // A source may hand back an object whose public fields were
            // changed after construction; the bytes must still hash to the id.
            object
                .verify_integrity(id)
                .map_err(|e| AnonError::Object(e.to_string()))?;
            if !matches!(object.payload, Payload::Public(_)) {
                return Err(AnonError::NotApproved);
            }
            if object.author_human != *persona {
                return Err(AnonError::IdentityMismatch);
            }
            let bytes = object.to_bytes();
            if bytes.len() > MAX_EXPORT_OBJECT_BYTES {
                return Err(AnonError::LimitExceeded);
            }
            total += bytes.len();
            if total > MAX_EXPORT_TOTAL_BYTES {
                return Err(AnonError::LimitExceeded);
            }
            links.extend(object.links.iter().map(|l| l.target.clone()));
            objects.insert(id.clone(), bytes);
        }
        // Bounded dependencies: nothing an approved object links to may be
        // outside the approved set.
        if links.iter().any(|t| !objects.contains_key(t)) {
            return Err(AnonError::NotApproved);
        }
        Ok(PublicExportView {
            persona: persona.clone(),
            evidence: None,
            objects: std::sync::Arc::new(objects),
            generation: policy.generation(),
            expires_at_ms,
            policy: policy.clone(),
        })
    }
}

impl PublicExportView {
    /// Attach evidence to serve alongside the objects. It lives and dies with
    /// the view, so a withdrawn or replaced view stops serving it too.
    #[must_use]
    pub fn with_evidence(mut self, evidence: Option<std::sync::Arc<EvidenceSet>>) -> Self {
        self.evidence = evidence.filter(|e| e.within_limits());
        self
    }

    /// The evidence this view serves, if any (checked live by the caller).
    pub fn evidence(&self) -> Option<&EvidenceSet> {
        self.evidence.as_deref()
    }

    /// The exported persona.
    pub fn persona(&self) -> &Did {
        &self.persona
    }
    /// How many objects are approved.
    pub fn len(&self) -> usize {
        self.objects.len()
    }
    /// Whether the view approves nothing (never true for a built view).
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
    /// Approved ids, sorted for a stable listing.
    pub fn ids(&self) -> Vec<ObjectId> {
        let mut ids: Vec<ObjectId> = self.objects.keys().cloned().collect();
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        ids
    }

    fn check_live(&self, now_ms: u64) -> Result<()> {
        if self.policy.is_stopped() {
            return Err(AnonError::Stopped);
        }
        if self.policy.generation() != self.generation {
            return Err(AnonError::GrantInvalid);
        }
        if now_ms > self.expires_at_ms {
            return Err(AnonError::Expired);
        }
        Ok(())
    }

    /// Serve one object's canonical bytes. `Ok(None)` for absent *and*
    /// unapproved alike. Policy is re-checked on every call.
    pub fn fetch(&self, id: &ObjectId, now_ms: u64) -> Result<Option<&[u8]>> {
        self.check_live(now_ms)?;
        Ok(self.objects.get(id).map(Vec::as_slice))
    }

    /// The policy generation this view was built under.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether this view was built under `policy` (so that policy's stop and
    /// revocation actually govern it).
    pub fn is_bound_to(&self, policy: &ExportPolicyHandle) -> bool {
        self.policy.same_as(policy)
    }

    /// Whether the view is still servable.
    pub fn is_live(&self, now_ms: u64) -> bool {
        self.check_live(now_ms).is_ok()
    }
}

/// Per-operation read limits the *server* applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadBudget {
    /// Most objects in one response.
    pub max_objects: usize,
    /// Most bytes in one response.
    pub max_bytes: usize,
}

impl Default for ReadBudget {
    fn default() -> Self {
        Self {
            max_objects: 64,
            max_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Collect the requested objects under `budget`. Unapproved/absent ids are
/// simply omitted, so a response reveals nothing about what else exists.
pub fn serve_objects(
    view: &PublicExportView,
    ids: &[ObjectId],
    budget: ReadBudget,
    now_ms: u64,
) -> Result<Vec<Vec<u8>>> {
    if ids.len() > budget.max_objects {
        return Err(AnonError::LimitExceeded);
    }
    // A repeated id is a malformed request, not a way to be charged twice.
    let mut distinct = HashSet::new();
    if !ids.iter().all(|id| distinct.insert(id)) {
        return Err(AnonError::Malformed);
    }
    // The encoded response (framing included) must fit the wire limit.
    let max_bytes = budget
        .max_bytes
        .min(crate::proto::MAX_RESPONSE_BYTES - crate::proto::RESPONSE_FRAMING_ALLOWANCE);
    let mut out = Vec::new();
    let mut total = 0usize;
    for id in ids {
        // Re-checked per object so a stop or revocation lands mid-transfer.
        if let Some(bytes) = view.fetch(id, now_ms)? {
            total += bytes.len();
            if total > max_bytes {
                return Err(AnonError::Budget);
            }
            out.push(bytes.to_vec());
        }
    }
    Ok(out)
}

/// Objects a reader received and checked.
#[derive(Debug)]
pub struct VerifiedPublicBatch {
    /// Objects whose bytes matched their content id, are public, and were
    /// authored by the persona asked about.
    pub objects: Vec<Object>,
}

/// Check what a service returned. The reader trusts nothing from the service:
/// every object must decode, match a *requested* id, carry a public payload,
/// and be authored by the expected persona. (Signature provenance is verified
/// by the ingest pipeline against the persona's KEL, as for any object.)
pub fn verify_public_batch(
    expected_persona: &Did,
    requested: &[ObjectId],
    returned: &[Vec<u8>],
    max_objects: u32,
    max_bytes: u64,
) -> Result<VerifiedPublicBatch> {
    if returned.len() > max_objects as usize || returned.len() > requested.len() {
        return Err(AnonError::LimitExceeded);
    }
    let mut total = 0u64;
    let mut objects = Vec::new();
    let mut seen = HashSet::new();
    for bytes in returned {
        total += bytes.len() as u64;
        if total > max_bytes || bytes.len() > MAX_EXPORT_OBJECT_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let object = Object::from_bytes(bytes).map_err(|e| AnonError::Object(e.to_string()))?;
        object
            .verify_integrity(object.id())
            .map_err(|e| AnonError::Object(e.to_string()))?;
        if !requested.contains(object.id()) || !seen.insert(object.id().clone()) {
            return Err(AnonError::NotApproved);
        }
        if !matches!(object.payload, Payload::Public(_)) {
            return Err(AnonError::NotApproved);
        }
        if object.author_human != *expected_persona {
            return Err(AnonError::IdentityMismatch);
        }
        objects.push(object);
    }
    Ok(VerifiedPublicBatch { objects })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use did_mini::{Capabilities, Controller};
    use mini_objects::{ObjectBuilder, ObjectType};

    use super::*;

    struct Fake(HashMap<ObjectId, Object>);
    impl ObjectRead for Fake {
        fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
            Ok(self.0.get(id).cloned())
        }
    }

    fn actor(seed: u8) -> (Controller, Controller) {
        let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        let dev = Controller::incept_device_single_from_seeds(
            &root.did(),
            &[seed + 2; 32],
            &[seed + 3; 32],
        )
        .unwrap();
        root.delegate_device(&dev.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        (root, dev)
    }

    fn post(
        root: &Controller,
        dev: &Controller,
        tag: u8,
        p: Payload,
        link: Option<ObjectId>,
    ) -> Object {
        let mut b = ObjectBuilder::new(ObjectType::POST)
            .payload(p)
            .timestamp_ms(tag as u64);
        if let Some(l) = link {
            b = b.link("re", l);
        }
        b.sign(&root.did(), dev).unwrap()
    }

    fn fake(objs: &[&Object]) -> Fake {
        Fake(
            objs.iter()
                .map(|o| (o.id().clone(), (*o).clone()))
                .collect(),
        )
    }

    #[test]
    fn only_approved_public_authored_objects_are_exported() {
        let (root, dev) = actor(1);
        let (other_root, other_dev) = actor(20);
        let a = post(&root, &dev, 1, Payload::Public(b"a".to_vec()), None);
        let secret = post(&root, &dev, 2, Payload::Encrypted(b"x".to_vec()), None);
        let foreign = post(
            &other_root,
            &other_dev,
            3,
            Payload::Public(b"f".to_vec()),
            None,
        );
        let unapproved = post(&root, &dev, 4, Payload::Public(b"u".to_vec()), None);
        let src = fake(&[&a, &secret, &foreign, &unapproved]);
        let pol = ExportPolicyHandle::new();

        let view = PublicExportBuilder::build(&root.did(), &[a.id().clone()], &src, &pol, 0, 1000)
            .unwrap();
        assert_eq!(view.len(), 1);
        assert!(view.fetch(a.id(), 1).unwrap().is_some());
        // Unapproved and absent are indistinguishable.
        assert!(view.fetch(unapproved.id(), 1).unwrap().is_none());
        let absent = post(&root, &dev, 99, Payload::Public(b"z".to_vec()), None);
        assert!(view.fetch(absent.id(), 1).unwrap().is_none());

        assert_eq!(
            PublicExportBuilder::build(&root.did(), &[secret.id().clone()], &src, &pol, 0, 1000)
                .unwrap_err(),
            AnonError::NotApproved
        );
        assert_eq!(
            PublicExportBuilder::build(&root.did(), &[foreign.id().clone()], &src, &pol, 0, 1000)
                .unwrap_err(),
            AnonError::IdentityMismatch
        );
        assert!(PublicExportBuilder::build(&root.did(), &[], &src, &pol, 0, 1000).is_err());
        assert!(
            PublicExportBuilder::build(&root.did(), &[a.id().clone()], &src, &pol, 5, 5).is_err()
        );
    }

    #[test]
    fn dependencies_must_be_approved_too() {
        let (root, dev) = actor(1);
        let parent = post(&root, &dev, 1, Payload::Public(b"p".to_vec()), None);
        let child = post(
            &root,
            &dev,
            2,
            Payload::Public(b"c".to_vec()),
            Some(parent.id().clone()),
        );
        let src = fake(&[&parent, &child]);
        let pol = ExportPolicyHandle::new();
        // Child alone would lead a reader to an unapproved parent.
        assert_eq!(
            PublicExportBuilder::build(&root.did(), &[child.id().clone()], &src, &pol, 0, 10)
                .unwrap_err(),
            AnonError::NotApproved
        );
        assert!(PublicExportBuilder::build(
            &root.did(),
            &[child.id().clone(), parent.id().clone()],
            &src,
            &pol,
            0,
            10
        )
        .is_ok());
    }

    #[test]
    fn revocation_stop_and_expiry_apply_per_object_mid_transfer() {
        let (root, dev) = actor(1);
        let a = post(&root, &dev, 1, Payload::Public(b"a".to_vec()), None);
        let b = post(&root, &dev, 2, Payload::Public(b"b".to_vec()), None);
        let src = fake(&[&a, &b]);
        let pol = ExportPolicyHandle::new();
        let view = PublicExportBuilder::build(
            &root.did(),
            &[a.id().clone(), b.id().clone()],
            &src,
            &pol,
            0,
            100,
        )
        .unwrap();
        let ids = [a.id().clone(), b.id().clone()];
        assert_eq!(
            serve_objects(&view, &ids, ReadBudget::default(), 1)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            serve_objects(&view, &ids, ReadBudget::default(), 101).unwrap_err(),
            AnonError::Expired
        );
        pol.stop();
        assert_eq!(
            serve_objects(&view, &ids, ReadBudget::default(), 1).unwrap_err(),
            AnonError::Stopped
        );
        pol.resume();
        assert!(view.is_live(1));
        pol.revoke_all();
        assert_eq!(
            serve_objects(&view, &ids, ReadBudget::default(), 1).unwrap_err(),
            AnonError::GrantInvalid,
            "a revoked view stays revoked even after resume"
        );
    }

    #[test]
    fn server_budgets_are_enforced() {
        let (root, dev) = actor(1);
        let a = post(&root, &dev, 1, Payload::Public(vec![0; 2000]), None);
        let b = post(&root, &dev, 2, Payload::Public(vec![1; 2000]), None);
        let src = fake(&[&a, &b]);
        let pol = ExportPolicyHandle::new();
        let view = PublicExportBuilder::build(
            &root.did(),
            &[a.id().clone(), b.id().clone()],
            &src,
            &pol,
            0,
            10,
        )
        .unwrap();
        let ids = [a.id().clone(), b.id().clone()];
        assert_eq!(
            serve_objects(
                &view,
                &ids,
                ReadBudget {
                    max_objects: 1,
                    max_bytes: 1 << 20
                },
                1
            )
            .unwrap_err(),
            AnonError::LimitExceeded
        );
        assert_eq!(
            serve_objects(
                &view,
                &ids,
                ReadBudget {
                    max_objects: 8,
                    max_bytes: 1000
                },
                1
            )
            .unwrap_err(),
            AnonError::Budget
        );
    }

    #[test]
    fn the_reader_rejects_unrequested_foreign_duplicate_or_private_objects() {
        let (root, dev) = actor(1);
        let (orootb, odev) = actor(20);
        let a = post(&root, &dev, 1, Payload::Public(b"a".to_vec()), None);
        let extra = post(&root, &dev, 2, Payload::Public(b"x".to_vec()), None);
        let foreign = post(&orootb, &odev, 3, Payload::Public(b"f".to_vec()), None);
        let enc = post(&root, &dev, 4, Payload::Encrypted(b"e".to_vec()), None);
        let want = [a.id().clone(), foreign.id().clone(), enc.id().clone()];
        let ok = verify_public_batch(&root.did(), &want[..1], &[a.to_bytes()], 8, 1 << 20).unwrap();
        assert_eq!(ok.objects.len(), 1);
        // A service that adds something we did not ask for is rejected.
        assert!(
            verify_public_batch(&root.did(), &want[..1], &[extra.to_bytes()], 8, 1 << 20).is_err()
        );
        // Duplicates, wrong author, private payloads, garbage, oversize count.
        assert!(verify_public_batch(
            &root.did(),
            &want,
            &[a.to_bytes(), a.to_bytes()],
            8,
            1 << 20
        )
        .is_err());
        assert_eq!(
            verify_public_batch(&root.did(), &want, &[foreign.to_bytes()], 8, 1 << 20).unwrap_err(),
            AnonError::IdentityMismatch
        );
        assert!(verify_public_batch(&root.did(), &want, &[enc.to_bytes()], 8, 1 << 20).is_err());
        assert!(verify_public_batch(&root.did(), &want, &[vec![1, 2, 3]], 8, 1 << 20).is_err());
        assert!(verify_public_batch(&root.did(), &want, &[a.to_bytes()], 8, 4).is_err());
    }

    #[test]
    fn duplicate_ids_and_oversized_budgets_cannot_produce_an_unreadable_response() {
        let (root, dev) = actor(1);
        let a = post(&root, &dev, 1, Payload::Public(b"a".to_vec()), None);
        let src = fake(&[&a]);
        let pol = ExportPolicyHandle::new();
        let view =
            PublicExportBuilder::build(&root.did(), &[a.id().clone()], &src, &pol, 0, 10).unwrap();
        let dup = [a.id().clone(), a.id().clone()];
        assert_eq!(
            serve_objects(&view, &dup, ReadBudget::default(), 1).unwrap_err(),
            AnonError::Malformed
        );
        // A budget above the wire limit is clamped, not honoured.
        let huge = ReadBudget {
            max_objects: 64,
            max_bytes: usize::MAX,
        };
        assert!(serve_objects(&view, &[a.id().clone()], huge, 1).is_ok());
    }

    #[test]
    fn an_object_altered_after_construction_is_not_exported() {
        let (root, dev) = actor(1);
        let mut a = post(&root, &dev, 1, Payload::Public(b"a".to_vec()), None);
        let id = a.id().clone();
        a.payload = Payload::Public(b"tampered".to_vec());
        let src = Fake([(id.clone(), a)].into());
        let pol = ExportPolicyHandle::new();
        assert!(matches!(
            PublicExportBuilder::build(&root.did(), &[id], &src, &pol, 0, 10).unwrap_err(),
            AnonError::Object(_)
        ));
    }
}
