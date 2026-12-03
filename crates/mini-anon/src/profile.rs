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

use did_mini::Did;
use mini_bearer::TcpBearer;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteGrant {
    endpoint: OnionV3Endpoint,
    persona: Did,
    purpose: Purpose,
    isolation: IsolationContext,
    budget: OperationBudget,
    generation: u64,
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
    /// Whether this grant is for the locator's endpoint (a connector must check).
    pub fn matches(&self, locator: &VerifiedServiceLocator) -> bool {
        self.endpoint == *locator.endpoint() && self.persona == *locator.persona()
    }
}

/// The only place a profile decision is made.
#[derive(Debug)]
pub struct NetworkBroker {
    profile: NetworkProfile,
    generation: u64,
    stopped: bool,
}

impl NetworkBroker {
    /// A broker starting in `profile`.
    pub fn new(profile: NetworkProfile) -> Self {
        Self {
            profile,
            generation: 0,
            stopped: false,
        }
    }

    /// A new install: offline until the owner enables networking.
    pub fn offline() -> Self {
        Self::new(NetworkProfile::Offline)
    }

    /// Current profile.
    pub fn profile(&self) -> NetworkProfile {
        self.profile
    }
    /// Policy generation; changes whenever the profile or stop state changes.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Whether global stop is in effect.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Change the profile. Invalidates every grant minted before.
    pub fn set_profile(&mut self, profile: NetworkProfile) {
        self.profile = profile;
        self.generation += 1;
    }

    /// Global stop: preempts serving, retries, discovery and reads.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.generation += 1;
    }

    /// Lift a global stop. The profile is unchanged (a stop never alters what
    /// the owner chose; it only suspends it).
    pub fn resume(&mut self) {
        self.stopped = false;
        self.generation += 1;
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
        if self.stopped {
            return Err(AnonError::Stopped);
        }
        if self.profile != NetworkProfile::AnonymousOnly {
            return Err(AnonError::ProfileDenied);
        }
        if now_ms > locator.expires_at_ms() {
            return Err(AnonError::Expired);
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
        Ok(RouteGrant {
            endpoint: locator.endpoint().clone(),
            persona: locator.persona().clone(),
            purpose,
            isolation,
            budget,
            generation: self.generation,
        })
    }

    /// Re-check a grant at use time: stop, profile, policy generation and
    /// deadline. A grant never outlives the policy it was minted under.
    pub fn revalidate(&self, grant: &RouteGrant, now_ms: u64) -> Result<()> {
        if self.stopped {
            return Err(AnonError::Stopped);
        }
        if self.profile != NetworkProfile::AnonymousOnly {
            return Err(AnonError::ProfileDenied);
        }
        if grant.generation != self.generation {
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

/// A stream the provider actually established to the expected onion service.
/// Its constructor is crate-private: a caller cannot turn a raw `TcpStream`, or
/// a claimed relay tier, into one.
#[derive(Debug)]
pub struct AnonymousReadSession {
    stream: TcpStream,
    endpoint: OnionV3Endpoint,
    isolation: IsolationContext,
}

impl AnonymousReadSession {
    #[allow(dead_code)]
    pub(crate) fn mint(
        stream: TcpStream,
        endpoint: OnionV3Endpoint,
        isolation: IsolationContext,
    ) -> Self {
        Self {
            stream,
            endpoint,
            isolation,
        }
    }

    /// The endpoint reached.
    pub fn endpoint(&self) -> &OnionV3Endpoint {
        &self.endpoint
    }

    /// The isolation context it was opened under.
    pub fn isolation(&self) -> &IsolationContext {
        &self.isolation
    }

    /// Frame-bounded bearer over the established stream.
    pub fn into_bearer(self) -> Result<TcpBearer> {
        TcpBearer::from_stream(self.stream).map_err(|e| AnonError::Io(e.to_string()))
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
        let mut b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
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
        let mut b = NetworkBroker::new(NetworkProfile::AnonymousOnly);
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
        let mut b = NetworkBroker::offline();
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
}
