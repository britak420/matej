//! The node: policy, contacts, the published view and the two loopback
//! services, composed.
//!
//! [`AnonNode`] holds *state and policy only*. Everything it can do to the
//! network goes through the types that already enforce the rules: reads need a
//! [`RouteGrant`](crate::RouteGrant) from the broker and an
//! [`AnonymousConnector`]; contacts enter only as verified, rollback-pinned
//! locators; what the public service can serve is whatever approved
//! [`PublicExportView`] the owner has published, re-checked per object.
//!
//! A new node is **offline**. Nothing here turns networking on by itself: the
//! owner must set the profile. There is no command that changes the profile
//! through the browser adapter (its command set is closed to `status`, `read`
//! and `stop`).
//!
//! [`serve_public`] is the accept loop the hidden service forwards to. It
//! accepts only loopback peers, handles one connection at a time under hard
//! timeouts, and ends on global stop. One-at-a-time is a deliberate
//! simplification, not a performance claim: a slow client holds the loop until
//! its timeout.
//!
//! Not here: building the export view from a store or persona (the owner does
//! that and calls [`AnonNode::publish`]), per-OS secrets, URI handlers, OS
//! egress rules, and any live-Tor test.

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use did_mini::FreshnessPins;
use mini_bearer::TcpBearer;

use crate::adapter::LocalCore;
use crate::export::{ExportPolicyHandle, PublicExportView, ReadBudget};
use crate::locator::{LocatorBundle, LocatorPins, VerifiedServiceLocator};
use crate::name::{MininetLink, PersonaLabel};
use crate::profile::{
    AnonymousConnector, IsolationContext, NetworkBroker, NetworkProfile, OperationBudget, Purpose,
};
use crate::service::{fetch_verified, list_approved, serve_connection};
use crate::{AnonError, Result};

/// The published view, shared with the public service thread.
pub type ViewSlot = Arc<Mutex<Option<PublicExportView>>>;

/// Most characters of one object's text shown to the browser.
const MAX_SHOWN_TEXT: usize = 64 * 1024;
/// Deadline for one browser-initiated read.
const READ_DEADLINE_MS: u64 = 30_000;
/// Requests served on one public connection.
const MAX_REQUESTS_PER_CONNECTION: usize = 8;

/// The node's state. Generic over the connector so tests can use a fake and
/// the binary uses [`crate::TorProvider`].
pub struct AnonNode<C: AnonymousConnector> {
    network_id: [u8; 32],
    broker: NetworkBroker,
    policy: ExportPolicyHandle,
    view: ViewSlot,
    pins: LocatorPins,
    pins_path: PathBuf,
    freshness: FreshnessPins,
    contacts: HashMap<String, VerifiedServiceLocator>,
    connector: C,
    clock: fn() -> u64,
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
        std::fs::create_dir_all(&state_dir)?;
        let pins_path = state_dir.join("locator-pins.bin");
        let pins = LocatorPins::load(&pins_path)?;
        Ok(Self {
            network_id,
            broker: NetworkBroker::offline(),
            policy: ExportPolicyHandle::new(),
            view: Arc::new(Mutex::new(None)),
            pins,
            pins_path,
            freshness: FreshnessPins::new(),
            contacts: HashMap::new(),
            connector,
            clock,
        })
    }

    /// Change the network profile (invalidates every earlier grant and open
    /// session).
    pub fn set_profile(&mut self, profile: NetworkProfile) {
        self.broker.set_profile(profile);
    }

    /// The current profile.
    pub fn profile(&self) -> NetworkProfile {
        self.broker.profile()
    }

    /// Shared revocation state for the public service.
    pub fn policy(&self) -> ExportPolicyHandle {
        self.policy.clone()
    }

    /// The slot the public service reads the published view from.
    pub fn view_slot(&self) -> ViewSlot {
        self.view.clone()
    }

    /// Publish (replace) the approved view served to anonymous readers.
    pub fn publish(&mut self, view: PublicExportView) -> Result<()> {
        *self.view.lock().map_err(|_| AnonError::Protocol)? = Some(view);
        Ok(())
    }

    /// Add a contact from a bundle. It is verified (network, key histories,
    /// freshness, delegation, signature) and pinned; the pins are written
    /// durably *before* the contact becomes usable, so a crash cannot forget a
    /// pin that was relied on.
    pub fn add_contact(&mut self, bundle: &LocatorBundle) -> Result<()> {
        let now = (self.clock)();
        let verified = bundle.verify(self.network_id, now, &mut self.freshness, &mut self.pins)?;
        self.pins.save(&self.pins_path)?;
        let key = PersonaLabel::from_did(verified.persona())?.hostname();
        self.contacts.insert(key, verified);
        Ok(())
    }

    /// How many contacts are loaded.
    pub fn contact_count(&self) -> usize {
        self.contacts.len()
    }

    /// Global stop: the broker (open and future reads) and the public service.
    pub fn stop_all(&mut self) {
        self.broker.stop();
        self.policy.stop();
    }
}

fn shown(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.chars().take(MAX_SHOWN_TEXT).collect()
}

impl<C: AnonymousConnector> LocalCore for AnonNode<C> {
    fn status(&self) -> String {
        let published = self
            .view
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
            self.contacts.len()
        )
    }

    fn read(&mut self, link: &MininetLink) -> Result<Vec<(String, String)>> {
        let locator = self
            .contacts
            .get(&link.persona.hostname())
            .cloned()
            .ok_or(AnonError::NotApproved)?;
        let now = (self.clock)();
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
                Ok(batch
                    .objects
                    .iter()
                    .map(|o| {
                        let text = match &o.payload {
                            mini_objects::Payload::Public(bytes) => shown(bytes),
                            mini_objects::Payload::Encrypted(_) => String::new(),
                        };
                        (o.id().as_str().to_string(), text)
                    })
                    .collect())
            }
            None => Ok(list_approved(session, &locator)?
                .into_iter()
                .map(|id| (id.as_str().to_string(), String::new()))
                .collect()),
        }
    }

    fn stop(&mut self) {
        self.stop_all();
    }
}

/// Accept loop for the hidden service's loopback target. Returns when
/// `shutdown` is set or the policy is stopped.
pub fn serve_public(
    listener: &TcpListener,
    view: &ViewSlot,
    policy: &ExportPolicyHandle,
    budget: ReadBudget,
    clock: fn() -> u64,
    shutdown: &AtomicBool,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(AnonError::ProfileDenied);
    }
    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::SeqCst) && !policy.is_stopped() {
        match listener.accept() {
            Ok((stream, peer)) => {
                // The hidden service forwards from loopback; anything else is
                // not Tor and is dropped without a word.
                if !peer.ip().is_loopback() {
                    continue;
                }
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                stream.set_write_timeout(Some(Duration::from_secs(10)))?;
                let Ok(mut bearer) = TcpBearer::from_stream(stream) else {
                    continue;
                };
                let _ = serve_connection(&mut bearer, MAX_REQUESTS_PER_CONNECTION, budget, || {
                    if policy.is_stopped() {
                        return None;
                    }
                    let current = view.lock().ok()?.clone()?;
                    Some((current, clock()))
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::TcpStream;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    use did_mini::{Capabilities, Controller};
    use mini_objects::{Object, ObjectBuilder, ObjectId, ObjectType, Payload};

    use super::*;
    use crate::export::{ObjectRead, PublicExportBuilder};
    use crate::locator::{ServiceLocatorV1, ServiceRole};
    use crate::onion::OnionV3Endpoint;
    use crate::profile::AnonymousReadSession;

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

    struct Source(Object);
    impl ObjectRead for Source {
        fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
            Ok((self.0.id() == id).then(|| self.0.clone()))
        }
    }

    struct World {
        bundle: LocatorBundle,
        view: PublicExportView,
        object: Object,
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
        let view = PublicExportBuilder::build(
            &persona.did(),
            &[object.id().clone()],
            &Source(object.clone()),
            &ExportPolicyHandle::new(),
            NOW,
            NOW + 600_000,
        )
        .unwrap();
        World {
            bundle,
            view,
            object,
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mini-anon-node-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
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
        let (view, policy) = (node.view_slot(), node.policy());
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let h = thread::spawn(move || {
            serve_public(
                &listener,
                &view,
                &policy,
                ReadBudget::default(),
                clock,
                &flag,
            )
            .unwrap();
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

    #[test]
    fn a_new_node_is_offline_and_reads_nothing_until_the_owner_enables_it() {
        let w = world();
        let d = dir("offline");
        let mut node = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        assert!(node.status().contains("profile=offline"));
        node.add_contact(&w.bundle).unwrap();
        assert_eq!(node.contact_count(), 1);
        // Offline: refused before any connection is attempted.
        assert_eq!(
            node.read(&link(&w, true)).unwrap_err(),
            AnonError::ProfileDenied
        );
        // An unknown persona is "not available", same as unapproved.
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
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn two_nodes_publish_and_read_end_to_end_with_policy_enforced() {
        let w = world();
        // Publisher side.
        let mut publisher = AnonNode::new(
            NET,
            dir("pub"),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        publisher.publish(w.view.clone()).unwrap();
        assert!(publisher.status().contains("published=1"));
        let (addr, stop, service) = start_service(&publisher);

        // Reader side, pointed at that service.
        let mut reader = AnonNode::new(NET, dir("read"), Direct(addr), clock).unwrap();
        reader.add_contact(&w.bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);

        let listed = reader.read(&link(&w, false)).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, w.object.id().as_str());
        let items = reader.read(&link(&w, true)).unwrap();
        assert_eq!(items.len(), 1);
        // Peer content is data: markup is carried verbatim for the page to
        // render as text, never interpreted here.
        assert_eq!(items[0].1, "<b>hello</b> node");

        // Global stop on the reader refuses the next read before it connects.
        reader.stop_all();
        assert_eq!(
            reader.read(&link(&w, true)).unwrap_err(),
            AnonError::Stopped
        );

        // Stopping the publisher ends the service.
        publisher.stop_all();
        service.join().unwrap();
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn unpublishing_makes_the_service_refuse_new_reads() {
        let w = world();
        let mut publisher = AnonNode::new(
            NET,
            dir("pub2"),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        publisher.publish(w.view.clone()).unwrap();
        let (addr, stop, service) = start_service(&publisher);
        let mut reader = AnonNode::new(NET, dir("read2"), Direct(addr), clock).unwrap();
        reader.add_contact(&w.bundle).unwrap();
        reader.set_profile(NetworkProfile::AnonymousOnly);
        assert!(reader.read(&link(&w, true)).is_ok());

        // Clearing the slot is how the owner unpublishes.
        *publisher.view_slot().lock().unwrap() = None;
        assert!(reader.read(&link(&w, true)).is_err());

        stop.store(true, Ordering::SeqCst);
        service.join().unwrap();
    }

    #[test]
    fn a_contact_is_pinned_durably_and_a_restart_still_refuses_a_rollback() {
        let w = world();
        let d = dir("pins");
        {
            let mut node = AnonNode::new(
                NET,
                d.clone(),
                Direct("127.0.0.1:9".parse().unwrap()),
                clock,
            )
            .unwrap();
            node.add_contact(&w.bundle).unwrap();
        }
        assert!(d.join("locator-pins.bin").exists());
        // A restarted node loads the pin; the same record at the same sequence
        // verifies (identical bytes), but a different record at that sequence
        // is refused.
        let mut node = AnonNode::new(
            NET,
            d.clone(),
            Direct("127.0.0.1:9".parse().unwrap()),
            clock,
        )
        .unwrap();
        assert!(node.add_contact(&w.bundle).is_ok());
        let other = {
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
                OnionV3Endpoint::from_public_key([5; 32], 80).unwrap(), // different endpoint
                1,
                NOW - 1,
                NOW + 600_000,
            )
            .unwrap();
            LocatorBundle::new(&l, &persona.kel(), &delegate.kel()).unwrap()
        };
        assert_eq!(
            node.add_contact(&other).unwrap_err(),
            AnonError::SequenceConflict
        );
        // A corrupt pin file is an error, never "no pins".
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

    #[test]
    fn the_public_service_refuses_a_non_loopback_listener() {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let view: ViewSlot = Arc::new(Mutex::new(None));
        let stop = AtomicBool::new(false);
        assert_eq!(
            serve_public(
                &listener,
                &view,
                &ExportPolicyHandle::new(),
                ReadBudget::default(),
                clock,
                &stop
            )
            .unwrap_err(),
            AnonError::ProfileDenied
        );
    }
}
