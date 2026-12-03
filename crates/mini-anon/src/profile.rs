//! Network profile, route capability and the broker that enforces them.
//!
//! The point of this module is that exposure is a *capability*, not a
//! preference. A [`RouteGrant`] cannot be built from a boolean, a privacy tier
//! or a caller-chosen string: only [`NetworkBroker::authorize_anonymous`] mints
//! one, and only from a [`VerifiedServiceLocator`] while the current profile is
//! [`NetworkProfile::AnonymousOnly`] and the node is not stopped. A connector
//! that dials without a grant does not type-check, and a grant for one
//! endpoint cannot be used for another.
//!
//! There is deliberately no fallback. Failure to reach Tor yields an error or a
//! queued result; nothing here ever produces a `Direct`, custom-relay, QUIC,
//! LAN or UPnP route, and a queued intent created under one profile is never
//! silently run under a more revealing one.
//!
//! What a grant is *not*: cryptographic proof that no adversary can correlate
//! traffic. It is local evidence that the provider was asked, under the owner's
//! current policy, to reach exactly this verified endpoint.

use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use did_mini::Did;

use crate::locator::{ServiceRole, VerifiedServiceLocator};
use crate::onion::OnionV3Endpoint;
use crate::{AnonError, Result};

/// Opaque id of an owner-granted local/contact exposure.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalGrantId([u8; 16]);

impl LocalGrantId {
    /// A fresh random id.
    pub fn fresh() -> Result<Self> {
        let r = mini_crypto::random_32()?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&r[..16]);
        Ok(Self(id))
    }
}

impl LocalGrantId {
    /// The id's bytes, for persisting a queued intent.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.0
    }
    /// Rebuild from stored bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Debug for LocalGrantId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LocalGrantId(..)")
    }
}

/// How this node may touch the network. Exposure and application identity are
/// separate dimensions: this is only the former.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkProfile {
    /// No networking at all. The default for a new install.
    Offline,
    /// Internet Mininet traffic only through the anonymous provider.
    AnonymousOnly,
    /// An explicit, owner-granted local/contact exposure. Never anonymous, and
    /// never the profile an anonymous request is silently downgraded to.
    ExplicitLocalContact(LocalGrantId),
}

/// Why a connection is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Receipt-free public reading. No reader identity is involved.
    PublicRead,
    /// An identified operation as a selected persona (for example publishing).
    IdentifiedPublish,
}

/// A local, opaque isolation context so unrelated personas/sessions do not
/// share a circuit, address, cache or auth state. Not a DID; never sent to a
/// peer or directory; redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IsolationContext([u8; 16]);

impl IsolationContext {
    /// A fresh random context.
    pub fn fresh() -> Result<Self> {
        let r = mini_crypto::random_32()?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&r[..16]);
        Ok(Self(id))
    }

    /// Lowercase hex token for the provider's stream-isolation credential.
    #[allow(dead_code)]
    pub(crate) fn token(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl core::fmt::Debug for IsolationContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IsolationContext(..)")
    }
}

/// Absolute per-operation limits. Service-owned: a peer cannot raise them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationBudget {
    /// Absolute deadline (ms).
    pub deadline_ms: u64,
    /// Most bytes to move in total.
    pub max_bytes: u64,
    /// Most objects to accept.
    pub max_objects: u32,
}

/// Hard ceilings no caller-supplied budget may exceed.
pub const MAX_OPERATION_BYTES: u64 = 64 * 1024 * 1024;
/// Hard ceiling on objects per operation.
pub const MAX_OPERATION_OBJECTS: u32 = 4096;

impl OperationBudget {
    fn validate(&self, now_ms: u64) -> Result<()> {
        if self.deadline_ms <= now_ms
            || self.max_bytes == 0
            || self.max_bytes > MAX_OPERATION_BYTES
            || self.max_objects == 0
            || self.max_objects > MAX_OPERATION_OBJECTS
        {
            return Err(AnonError::LimitExceeded);
        }
        Ok(())
    }
}

/// Permission to reach exactly one verified endpoint for one purpose under one
/// policy generation. Only the broker can make one.
#[derive(Debug, Clone)]
pub struct RouteGrant {
    endpoint: OnionV3Endpoint,
    persona: Did,
    purpose: Purpose,
    isolation: IsolationContext,
    /// The deadline here is already clamped to the locator's expiry.
    budget: OperationBudget,
    generation: u64,
    #[allow(dead_code)] // read by `live()`, which the provider uses
    shared: Arc<SharedPolicy>,
}

/// Policy state shared between the broker and every grant/session it minted,
/// so a stop or profile change reaches work already in flight.
#[derive(Debug, Default)]
struct SharedPolicy {
    generation: AtomicU64,
    stopped: AtomicBool,
    anonymous: AtomicBool,
}

/// What a live session re-checks before and after every exchange.
#[derive(Debug, Clone)]
pub(crate) struct LiveGrant {
    shared: Arc<SharedPolicy>,
    generation: u64,
    deadline: Instant,
    max_bytes: u64,
    max_objects: u32,
}

impl LiveGrant {
    /// Whether policy (stop, profile, generation) has withdrawn this grant,
    /// ignoring the clock. Cheap; polled by deadline guards.
    pub(crate) fn withdrawn(&self) -> bool {
        self.shared.stopped.load(Ordering::SeqCst)
            || !self.shared.anonymous.load(Ordering::SeqCst)
            || self.shared.generation.load(Ordering::SeqCst) != self.generation
    }

    /// Time left, or why the session may no longer be used.
    pub(crate) fn remaining(&self) -> Result<Duration> {
        if self.shared.stopped.load(Ordering::SeqCst) {
            return Err(AnonError::Stopped);
        }
        if !self.shared.anonymous.load(Ordering::SeqCst) {
            return Err(AnonError::ProfileDenied);
        }
        if self.shared.generation.load(Ordering::SeqCst) != self.generation {
            return Err(AnonError::GrantInvalid);
        }
        let now = Instant::now();
        if now >= self.deadline {
            return Err(AnonError::Expired);
        }
        Ok(self.deadline - now)
    }
}

impl RouteGrant {
    /// The one endpoint this grant covers.
    pub fn endpoint(&self) -> &OnionV3Endpoint {
        &self.endpoint
    }
    /// The persona whose verified locator produced it.
    pub fn persona(&self) -> &Did {
        &self.persona
    }
    /// Why it was granted.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
    /// The isolation context.
    pub fn isolation(&self) -> &IsolationContext {
        &self.isolation
    }
    /// The budget.
    pub fn budget(&self) -> &OperationBudget {
        &self.budget
    }
    /// The policy generation it was minted under.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// The live-enforcement view handed to the session a connector opens.
    #[allow(dead_code)] // used by the connector that opens sessions
    pub(crate) fn live(&self, now_ms: u64) -> LiveGrant {
        LiveGrant {
            shared: self.shared.clone(),
            generation: self.generation,
            deadline: Instant::now()
                + Duration::from_millis(self.budget.deadline_ms.saturating_sub(now_ms)),
            max_bytes: self.budget.max_bytes,
            max_objects: self.budget.max_objects,
        }
    }
    /// Whether this grant is for the locator's endpoint (a connector must check).
    pub fn matches(&self, locator: &VerifiedServiceLocator) -> bool {
        self.endpoint == *locator.endpoint() && self.persona == *locator.persona()
    }
}

/// The only place a profile decision is made.
#[derive(Debug)]
pub struct NetworkBroker {
    profile: std::sync::Mutex<NetworkProfile>,
    shared: Arc<SharedPolicy>,
}

/// Whether hosting (serving anonymous readers) is currently allowed by the
/// owner's network profile. Cheap to clone and check from any thread; it flips
/// the moment the profile leaves `AnonymousOnly` or the node is stopped, so a
/// running service can close its sockets instead of waiting for its own
/// deadline.
#[derive(Debug, Clone)]
pub struct HostingGate {
    shared: Arc<SharedPolicy>,
}

impl HostingGate {
    /// Whether serving is allowed right now.
    pub fn allowed(&self) -> bool {
        self.shared.anonymous.load(Ordering::SeqCst) && !self.shared.stopped.load(Ordering::SeqCst)
    }
}

impl NetworkBroker {
    /// A broker starting in `profile`.
    pub fn new(profile: NetworkProfile) -> Self {
        let shared = Arc::new(SharedPolicy::default());
        shared
            .anonymous
            .store(profile == NetworkProfile::AnonymousOnly, Ordering::SeqCst);
        Self {
            profile: std::sync::Mutex::new(profile),
            shared,
        }
    }

    /// A new install: offline until the owner enables networking.
    pub fn offline() -> Self {
        Self::new(NetworkProfile::Offline)
    }

    /// Current profile.
    pub fn profile(&self) -> NetworkProfile {
        *self.profile.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// The gate hosting code checks (and watches) so that going Offline or
    /// stopping the node also ends serving, not only outbound reads.
    pub fn hosting_gate(&self) -> HostingGate {
        HostingGate {
            shared: self.shared.clone(),
        }
    }
    /// Policy generation; changes whenever the profile or stop state changes.
    pub fn generation(&self) -> u64 {
        self.shared.generation.load(Ordering::SeqCst)
    }
    /// Whether global stop is in effect.
    pub fn is_stopped(&self) -> bool {
        self.shared.stopped.load(Ordering::SeqCst)
    }

    /// Change the profile. Invalidates every grant and open session minted
    /// before.
    pub fn set_profile(&self, profile: NetworkProfile) {
        *self.profile.lock().unwrap_or_else(|p| p.into_inner()) = profile;
        self.shared
            .anonymous
            .store(profile == NetworkProfile::AnonymousOnly, Ordering::SeqCst);
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Global stop: preempts serving, retries, discovery and reads, including
    /// sessions already open.
    pub fn stop(&self) {
        self.shared.stopped.store(true, Ordering::SeqCst);
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Lift a global stop. The profile is unchanged (a stop never alters what
    /// the owner chose; it only suspends it).
    pub fn resume(&self) {
        self.shared.stopped.store(false, Ordering::SeqCst);
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Mint a route grant for a verified locator, or refuse. This is the only
    /// constructor of [`RouteGrant`].
    pub fn authorize_anonymous(
        &self,
        locator: &VerifiedServiceLocator,
        purpose: Purpose,
        isolation: IsolationContext,
        budget: OperationBudget,
        now_ms: u64,
    ) -> Result<RouteGrant> {
        if self.is_stopped() {
            return Err(AnonError::Stopped);
        }
        if self.profile() != NetworkProfile::AnonymousOnly {
            return Err(AnonError::ProfileDenied);
        }
        if now_ms > locator.expires_at_ms() {
            return Err(AnonError::Expired);
        }
        // Refuse a locator for a protocol this node does not speak before any
        // route exists, instead of dialing it with the wrong framing.
        if locator.locator().protocol_version != u16::from(crate::proto::PUBLIC_READ_VERSION) {
            return Err(AnonError::UnsupportedVersion);
        }
        let role_ok = match purpose {
            Purpose::PublicRead => {
                matches!(
                    locator.role(),
                    ServiceRole::PublicRead | ServiceRole::Replica
                )
            }
            Purpose::IdentifiedPublish => locator.role() == ServiceRole::PublicRead,
        };
        if !role_ok {
            return Err(AnonError::ProfileDenied);
        }
        budget.validate(now_ms)?;
        // A grant never outlives the signed authorization it came from.
        let budget = OperationBudget {
            deadline_ms: budget.deadline_ms.min(locator.expires_at_ms()),
            ..budget
        };
        Ok(RouteGrant {
            endpoint: locator.endpoint().clone(),
            persona: locator.persona().clone(),
            purpose,
            isolation,
            budget,
            generation: self.generation(),
            shared: self.shared.clone(),
        })
    }

    /// Re-check a grant at use time: stop, profile, policy generation and
    /// deadline. A grant never outlives the policy it was minted under.
    pub fn revalidate(&self, grant: &RouteGrant, now_ms: u64) -> Result<()> {
        if self.is_stopped() {
            return Err(AnonError::Stopped);
        }
        if self.profile() != NetworkProfile::AnonymousOnly {
            return Err(AnonError::ProfileDenied);
        }
        // A grant is only good at the broker that issued it: same shared
        // policy state, not merely an equal-looking profile and generation.
        if !Arc::ptr_eq(&grant.shared, &self.shared) {
            return Err(AnonError::GrantInvalid);
        }
        if grant.generation != self.generation() {
            return Err(AnonError::GrantInvalid);
        }
        if now_ms > grant.budget.deadline_ms {
            return Err(AnonError::Expired);
        }
        Ok(())
    }
}

/// What a queued operation requires. Persisted with the operation so a restart
/// or a mode change cannot quietly broaden it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRequirement {
    /// Must run anonymously.
    Anonymous,
    /// Must run under exactly this explicit local/contact grant.
    LocalContact(LocalGrantId),
}

/// A queued operation's durable network and identity requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedIntent {
    required: ProfileRequirement,
    persona: Did,
}

impl QueuedIntent {
    /// Queue an operation that must run anonymously.
    pub fn anonymous(persona: Did) -> Self {
        Self {
            required: ProfileRequirement::Anonymous,
            persona,
        }
    }

    /// Queue an operation that requires one specific local/contact grant.
    pub fn local_contact(persona: Did, grant: LocalGrantId) -> Self {
        Self {
            required: ProfileRequirement::LocalContact(grant),
            persona,
        }
    }

    /// The persona this operation was created for; immutable.
    pub fn persona(&self) -> &Did {
        &self.persona
    }

    /// What the operation requires.
    pub fn requirement(&self) -> ProfileRequirement {
        self.required
    }

    /// Canonical, bounded encoding for a durable queue.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = crate::codec::Writer::new();
        w.u8(1);
        match self.required {
            ProfileRequirement::Anonymous => w.u8(1),
            ProfileRequirement::LocalContact(g) => {
                w.u8(2);
                w.raw(&g.to_bytes());
            }
        }
        w.string(self.persona.as_str())?;
        Ok(w.finish())
    }

    /// Strict decoding of [`Self::to_bytes`]; anything else is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = crate::codec::Reader::new(bytes);
        if r.u8()? != 1 {
            return Err(AnonError::UnsupportedVersion);
        }
        let required = match r.u8()? {
            1 => ProfileRequirement::Anonymous,
            2 => {
                let id: [u8; 16] = r.take(16)?.try_into().map_err(|_| AnonError::Malformed)?;
                ProfileRequirement::LocalContact(LocalGrantId::from_bytes(id))
            }
            _ => return Err(AnonError::Malformed),
        };
        let persona = Did::parse(r.string(256)?).map_err(|_| AnonError::Malformed)?;
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(Self { required, persona })
    }

    /// May this run now? It only runs under the profile it was created for:
    /// Offline queues it, stop suspends it, and no change ever *upgrades* its
    /// exposure (a local-contact intent never runs anonymously, an anonymous
    /// one never runs over a local-contact route).
    pub fn revalidate(&self, broker: &NetworkBroker) -> Result<()> {
        if broker.is_stopped() {
            return Err(AnonError::Stopped);
        }
        let ok = match (self.required, broker.profile()) {
            (ProfileRequirement::Anonymous, NetworkProfile::AnonymousOnly) => true,
            (
                ProfileRequirement::LocalContact(want),
                NetworkProfile::ExplicitLocalContact(have),
            ) => want == have,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(AnonError::ProfileDenied)
        }
    }
}

/// Shuts a socket down at an absolute deadline, or as soon as `cancelled`
/// reports true (a stop, a profile change, revocation), unless dropped first.
/// Per-read timeouts alone let a peer that trickles a byte just before each
/// timeout hold a blocking read indefinitely, and nothing else could interrupt
/// a read in progress when the owner presses Stop; this bounds the whole
/// exchange and makes cancellation prompt (within ~25 ms).
pub(crate) struct DeadlineGuard {
    done: Arc<AtomicBool>,
}

impl DeadlineGuard {
    pub(crate) fn start(
        stream: TcpStream,
        limit: Duration,
        cancelled: impl Fn() -> bool + Send + 'static,
    ) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let flag = done.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + limit;
            while !flag.load(Ordering::SeqCst) {
                if Instant::now() >= deadline || cancelled() {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });
        Self { done }
    }
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

/// Slack above the byte budget for response framing.
const RESPONSE_SLACK: u64 = 4 * 1024;

/// A stream the provider actually established to the expected onion service,
/// with the grant that authorised it still attached.
///
/// Its constructor is crate-private: a caller cannot turn a raw `TcpStream`, or
/// a claimed relay tier, into one. The raw stream is never handed out; every
/// exchange goes through [`Self::request`], which re-checks stop, profile,
/// policy generation and the operation deadline before and after, closes the
/// socket promptly if any of them changes mid-read, reads the response frame
/// header first and refuses a frame that would exceed what the grant still
/// allows *before* reading its body, and refuses all I/O once the allowance is
/// spent or the framing is in doubt.
#[derive(Debug)]
pub struct AnonymousReadSession {
    stream: TcpStream,
    endpoint: OnionV3Endpoint,
    isolation: IsolationContext,
    live: LiveGrant,
    received: u64,
    /// Set after any error: a half-read or refused frame leaves the stream in
    /// an unknown framing state, so the session is finished.
    poisoned: bool,
}

impl AnonymousReadSession {
    #[allow(dead_code)]
    pub(crate) fn mint(
        stream: TcpStream,
        endpoint: OnionV3Endpoint,
        isolation: IsolationContext,
        live: LiveGrant,
    ) -> Result<Self> {
        Ok(Self {
            stream,
            endpoint,
            isolation,
            live,
            received: 0,
            poisoned: false,
        })
    }

    /// The endpoint reached.
    pub fn endpoint(&self) -> &OnionV3Endpoint {
        &self.endpoint
    }

    /// The isolation context it was opened under.
    pub fn isolation(&self) -> &IsolationContext {
        &self.isolation
    }

    /// The most objects the authorising grant allows.
    pub fn max_objects(&self) -> u32 {
        self.live.max_objects
    }

    /// The most payload bytes the authorising grant allows in total.
    pub fn max_bytes(&self) -> u64 {
        self.live.max_bytes
    }

    fn allowance(&self) -> u64 {
        self.live
            .max_bytes
            .saturating_add(RESPONSE_SLACK)
            .saturating_sub(self.received)
    }

    /// Send one request frame and read one response frame, under the grant.
    pub fn request(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        use std::io::{Read, Write};
        if self.poisoned {
            return Err(AnonError::Protocol);
        }
        let result = (|| {
            // No further I/O once the allowance is spent.
            if self.allowance() == 0 {
                return Err(AnonError::Budget);
            }
            let remaining = self.live.remaining()?;
            self.stream.set_read_timeout(Some(remaining))?;
            self.stream.set_write_timeout(Some(remaining))?;
            let live = self.live.clone();
            let guard = DeadlineGuard::start(self.stream.try_clone()?, remaining, move || {
                live.withdrawn()
            });
            let frame =
                mini_bearer::encode_frame(request).map_err(|e| AnonError::Io(e.to_string()))?;
            let outcome: std::io::Result<Vec<u8>> = (|| {
                self.stream.write_all(&frame)?;
                let mut header = [0u8; 4];
                self.stream.read_exact(&mut header)?;
                let len = u32::from_be_bytes(header) as u64;
                // The declared length is checked against what is still
                // allowed before a single byte of the body is read.
                if len > self.allowance() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "frame exceeds the granted allowance",
                    ));
                }
                let mut body = vec![0u8; len as usize];
                self.stream.read_exact(&mut body)?;
                Ok(body)
            })();
            drop(guard);
            // A stop, profile change or expiry wins over whatever the I/O said.
            self.live.remaining()?;
            match outcome {
                Ok(body) => {
                    self.received = self.received.saturating_add(body.len() as u64 + 4);
                    Ok(body)
                }
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err(AnonError::Budget),
                Err(e) => Err(AnonError::Io(e.to_string())),
            }
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

/// Opens an anonymous public-read session. Implementations live in the
/// provider; they must refuse a grant that does not match the locator and must
/// never fall back to another route.
pub trait AnonymousConnector {
    /// Connect for `grant`, to the endpoint of `locator`. The broker is
    /// consulted again at use time, so a stop or profile change since the
    /// grant was minted refuses the connection.
    fn connect_public(
        &self,
        broker: &NetworkBroker,
        grant: &RouteGrant,
        locator: &VerifiedServiceLocator,
        now_ms: u64,
    ) -> Result<AnonymousReadSession>;
}

#[cfg(test)]
mod tests {
    use did_mini::{Capabilities, Controller, FreshnessPins};

    use super::*;
    use crate::locator::{LocatorPins, ServiceLocatorV1};

    const NET: [u8; 32] = [5; 32];
    const NOW: u64 = 10_000;

    fn verified(role: ServiceRole) -> VerifiedServiceLocator {
        let mut persona = Controller::incept_single_from_seeds(&[1; 32], &[2; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[3; 32], &[4; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN)
            .unwrap();
        let endpoint = OnionV3Endpoint::from_public_key([6; 32], 80).unwrap();
        let l = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            &delegate,
            role,
            1,
            endpoint,
            1,
            NOW - 1,
            NOW + 60_000,
        )
        .unwrap();
        l.verify(
            NET,
            NOW,
            &persona.kel(),
            &delegate.kel(),
            &mut FreshnessPins::new(),
            &mut LocatorPins::new(),
        )
        .unwrap()
    }

    fn budget() -> OperationBudget {
        OperationBudget {
            deadline_ms: NOW + 30_000,
            max_bytes: 1 << 20,
            max_objects: 64,
        }
    }

    fn ask(b: &NetworkBroker, l: &VerifiedServiceLocator, p: Purpose) -> Result<RouteGrant> {
        b.authorize_anonymous(l, p, IsolationContext::fresh().unwrap(), budget(), NOW)
    }

    #[test]
    fn a_new_node_is_offline_and_will_not_mint_any_route() {
        let b = NetworkBroker::offline();
        assert_eq!(
            ask(&b, &verified(ServiceRole::PublicRead), Purpose::PublicRead).unwrap_err(),
            AnonError::ProfileDenied
        );
    }

    #[test]
    fn only_the_anonymous_profile_mints_a_grant_for_exactly_the_verified_endpoint() {
        let b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let l = verified(ServiceRole::PublicRead);
        let g = ask(&b, &l, Purpose::PublicRead).unwrap();
        assert!(g.matches(&l));
        assert_eq!(g.endpoint(), l.endpoint());
        assert!(b.revalidate(&g, NOW).is_ok());
    }

    #[test]
    fn an_explicit_local_contact_profile_never_mints_an_anonymous_grant() {
        let b = NetworkBroker::new(NetworkProfile::ExplicitLocalContact(
            LocalGrantId::fresh().unwrap(),
        ));
        assert_eq!(
            ask(&b, &verified(ServiceRole::PublicRead), Purpose::PublicRead).unwrap_err(),
            AnonError::ProfileDenied
        );
    }

    #[test]
    fn a_profile_change_or_stop_invalidates_grants_minted_before() {
        let b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let g = ask(&b, &verified(ServiceRole::PublicRead), Purpose::PublicRead).unwrap();
        b.stop();
        assert_eq!(b.revalidate(&g, NOW).unwrap_err(), AnonError::Stopped);
        b.resume();
        assert_eq!(
            b.revalidate(&g, NOW).unwrap_err(),
            AnonError::GrantInvalid,
            "resuming does not resurrect a grant from before the stop"
        );
        let g2 = ask(&b, &verified(ServiceRole::PublicRead), Purpose::PublicRead).unwrap();
        b.set_profile(NetworkProfile::Offline);
        assert_eq!(
            b.revalidate(&g2, NOW).unwrap_err(),
            AnonError::ProfileDenied
        );
    }

    #[test]
    fn stop_blocks_minting_and_a_grant_expires_at_its_deadline() {
        let b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let g = ask(&b, &verified(ServiceRole::PublicRead), Purpose::PublicRead).unwrap();
        assert_eq!(
            b.revalidate(&g, NOW + 30_001).unwrap_err(),
            AnonError::Expired
        );
        b.stop();
        assert_eq!(
            ask(&b, &verified(ServiceRole::PublicRead), Purpose::PublicRead).unwrap_err(),
            AnonError::Stopped
        );
    }

    #[test]
    fn roles_and_budgets_are_enforced_before_a_grant_exists() {
        let b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        // A replica can serve public reads but is not where identified writes go.
        assert!(ask(&b, &verified(ServiceRole::Replica), Purpose::PublicRead).is_ok());
        assert!(ask(
            &b,
            &verified(ServiceRole::Replica),
            Purpose::IdentifiedPublish
        )
        .is_err());
        let l = verified(ServiceRole::PublicRead);
        for bad in [
            OperationBudget {
                deadline_ms: NOW,
                ..budget()
            },
            OperationBudget {
                max_bytes: 0,
                ..budget()
            },
            OperationBudget {
                max_bytes: MAX_OPERATION_BYTES + 1,
                ..budget()
            },
            OperationBudget {
                max_objects: 0,
                ..budget()
            },
            OperationBudget {
                max_objects: MAX_OPERATION_OBJECTS + 1,
                ..budget()
            },
        ] {
            assert!(b
                .authorize_anonymous(
                    &l,
                    Purpose::PublicRead,
                    IsolationContext::fresh().unwrap(),
                    bad,
                    NOW
                )
                .is_err());
        }
        // An expired locator mints nothing.
        assert_eq!(
            b.authorize_anonymous(
                &l,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    deadline_ms: NOW + 200_000,
                    ..budget()
                },
                NOW + 100_000
            )
            .unwrap_err(),
            AnonError::Expired
        );
    }

    #[test]
    fn a_queued_intent_is_never_upgraded_or_downgraded_across_a_mode_change() {
        let persona = Controller::incept_single_from_seeds(&[8; 32], &[9; 32])
            .unwrap()
            .did();
        let grant = LocalGrantId::fresh().unwrap();
        let anon = QueuedIntent::anonymous(persona.clone());
        let local = QueuedIntent::local_contact(persona.clone(), grant);
        let b = NetworkBroker::offline();
        // Offline: both wait.
        assert!(anon.revalidate(&b).is_err() && local.revalidate(&b).is_err());
        // Anonymous profile: only the anonymous intent runs.
        b.set_profile(NetworkProfile::AnonymousOnly);
        assert!(anon.revalidate(&b).is_ok());
        assert!(local.revalidate(&b).is_err());
        // Local-contact profile: only the matching local intent runs.
        b.set_profile(NetworkProfile::ExplicitLocalContact(grant));
        assert!(
            anon.revalidate(&b).is_err(),
            "anonymous work is not routed directly"
        );
        assert!(local.revalidate(&b).is_ok());
        // A different local grant does not satisfy it.
        b.set_profile(NetworkProfile::ExplicitLocalContact(
            LocalGrantId::fresh().unwrap(),
        ));
        assert!(local.revalidate(&b).is_err());
        // Stop suspends everything.
        b.set_profile(NetworkProfile::AnonymousOnly);
        b.stop();
        assert_eq!(anon.revalidate(&b).unwrap_err(), AnonError::Stopped);
        assert_eq!(anon.persona(), &persona, "the persona never changes");
    }

    #[test]
    fn debug_output_never_prints_the_isolation_context_or_grant_ids() {
        let i = IsolationContext::fresh().unwrap();
        assert_eq!(format!("{i:?}"), "IsolationContext(..)");
        assert_eq!(
            format!("{:?}", LocalGrantId::fresh().unwrap()),
            "LocalGrantId(..)"
        );
    }

    #[test]
    fn a_grant_never_outlives_the_locator_that_authorised_it() {
        let b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        let l = verified(ServiceRole::PublicRead);
        // The locator expires at NOW + 60_000; ask for a deadline far beyond it.
        let grant = b
            .authorize_anonymous(
                &l,
                Purpose::PublicRead,
                IsolationContext::fresh().unwrap(),
                OperationBudget {
                    deadline_ms: NOW + 10_000_000,
                    ..budget()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(grant.budget().deadline_ms, l.expires_at_ms());
        assert!(b.revalidate(&grant, l.expires_at_ms()).is_ok());
        assert_eq!(
            b.revalidate(&grant, l.expires_at_ms() + 1).unwrap_err(),
            AnonError::Expired
        );
    }

    #[test]
    fn a_locator_for_another_protocol_version_gets_no_grant() {
        let mut persona = Controller::incept_single_from_seeds(&[1; 32], &[2; 32]).unwrap();
        let delegate =
            Controller::incept_device_single_from_seeds(&persona.did(), &[3; 32], &[4; 32])
                .unwrap();
        persona
            .delegate_device(&delegate.did(), Capabilities::SIGN)
            .unwrap();
        let endpoint = OnionV3Endpoint::from_public_key([6; 32], 80).unwrap();
        let l = ServiceLocatorV1::issue(
            NET,
            &persona.did(),
            &delegate,
            ServiceRole::PublicRead,
            2, // not the wire version this node speaks
            endpoint,
            1,
            NOW - 1,
            NOW + 60_000,
        )
        .unwrap()
        .verify(
            NET,
            NOW,
            &persona.kel(),
            &delegate.kel(),
            &mut FreshnessPins::new(),
            &mut LocatorPins::new(),
        )
        .unwrap();
        let b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
        assert_eq!(
            ask(&b, &l, Purpose::PublicRead).unwrap_err(),
            AnonError::UnsupportedVersion
        );
    }

    #[test]
    fn a_queued_intent_round_trips_and_refuses_anything_else() {
        let persona = Controller::incept_single_from_seeds(&[8; 32], &[9; 32])
            .unwrap()
            .did();
        let grant = LocalGrantId::fresh().unwrap();
        for intent in [
            QueuedIntent::anonymous(persona.clone()),
            QueuedIntent::local_contact(persona.clone(), grant),
        ] {
            let bytes = intent.to_bytes().unwrap();
            assert_eq!(QueuedIntent::from_bytes(&bytes).unwrap(), intent);
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(QueuedIntent::from_bytes(&trailing).is_err());
            assert!(QueuedIntent::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        }
        assert_eq!(
            QueuedIntent::local_contact(persona, grant).requirement(),
            ProfileRequirement::LocalContact(grant)
        );
        assert!(QueuedIntent::from_bytes(&[9, 1]).is_err());
        assert!(QueuedIntent::from_bytes(&[1, 7]).is_err());
    }
}
