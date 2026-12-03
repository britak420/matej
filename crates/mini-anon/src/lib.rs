//! # mini-anon — anonymous public personal-node foundation
//!
//! Types and policy for a node that publishes public content from an
//! independent persona and is read over an anonymity network, with *no*
//! silent fallback to a revealing route.
//!
//! ## What is here
//!
//! * [`name`] — `.mininet.alt` persona labels and `mininet://` links (RFC 9476,
//!   no registry, no DNS); petnames are local only.
//! * [`onion`], [`locator`] — a strict Tor v3 endpoint type and a signed,
//!   rollback-pinned [`ServiceLocatorV1`] binding a persona to an onion
//!   endpoint, published by a delegate holding only `SIGN`.
//! * [`profile`] — `Offline | AnonymousOnly | ExplicitLocalContact` and the
//!   [`NetworkBroker`] that is the only way to mint a [`RouteGrant`]; a grant
//!   needs a verified locator, so a route cannot be named by string or tier.
//! * [`export`] — an immutable approved-only [`PublicExportView`] with
//!   revocation, global stop and bounded dependencies.
//! * [`proto`] — the receipt-free public-read protocol: no reader identity.
//! * [`persona`] — independent personas with a `SIGN|POST`-only publisher.
//!
//! ## What is NOT here, and NOT claimed
//!
//! * **No anonymity claim.** Nothing here makes a node anonymous; it only
//!   refuses to take a revealing route and refuses to put reader identity on
//!   the wire. Anonymity depends on Tor, the OS, behaviour, and the owner not
//!   linking personas by style, timing or content.
//! * The Tor process supervisor and SOCKS5 dialer, the loopback browser
//!   adapter, per-OS vaults and URI handlers are separate work and are not in
//!   this crate yet. No live Tor test has been run.
//! * Nothing is audited or independently reviewed. No real value may depend
//!   on it (D-0037/D-0047).
//! * Application-level controls cannot stop another process on the same host
//!   from opening a socket; only OS-level egress policy can, and that is not
//!   implemented here.

#![forbid(unsafe_code)]

mod base32;
mod codec;
mod error;

pub mod export;
pub mod locator;
pub mod name;
pub mod onion;
pub mod persona;
pub mod profile;
pub mod proto;

pub use error::{AnonError, Result};
pub use export::{
    serve_objects, verify_public_batch, ExportPolicyHandle, ObjectRead, PublicExportBuilder,
    PublicExportView, ReadBudget, VerifiedPublicBatch,
};
pub use locator::{
    LocatorBundle, LocatorPins, ServiceLocatorV1, ServiceRole, VerifiedServiceLocator,
};
pub use name::{MininetLink, PersonaLabel, Petnames};
pub use onion::OnionV3Endpoint;
pub use persona::{Persona, PersonaSecrets};
pub use profile::{
    AnonymousConnector, AnonymousReadSession, IsolationContext, LocalGrantId, NetworkBroker,
    NetworkProfile, OperationBudget, ProfileRequirement, Purpose, QueuedIntent, RouteGrant,
};
pub use proto::{serve, PublicReadRequest, PublicReadResponse, Refusal};
