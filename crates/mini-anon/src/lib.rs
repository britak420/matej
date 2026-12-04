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
//! * [`adapter`] — a loopback-only HTTP surface for the user's own browser: Host
//!   and Origin checks, a single-use launch token, `HttpOnly; SameSite=Strict`
//!   session, per-session CSRF token, a closed three-command set, strict HTTP
//!   parsing, a deny-everything CSP and a page that only uses `textContent`.
//! * [`tor`] — a SOCKS5 domain-CONNECT client to a
//!   loopback proxy, a fixed-shape torrc generator, a shell-free supervised
//!   `tor` process with a pinned binary digest, and the only
//!   [`AnonymousConnector`]. [`service`] frames the public-read protocol over a
//!   bearer. `inventory` (a test) fails the build if a socket or process
//!   constructor appears outside those modules.
//!
//! ## What is NOT here, and NOT claimed
//!
//! * **No anonymity claim.** Nothing here makes a node anonymous; it only
//!   refuses to take a revealing route and refuses to put reader identity on
//!   the wire. Anonymity depends on Tor, the OS, behaviour, and the owner not
//!   linking personas by style, timing or content.
//! * Per-OS vaults, `mininet://` URI handler registration and a wired node
//!   binary that runs the service and adapter are separate work and are not in
//!   this crate yet. The adapter has had no real-browser or fuzz testing here and
//!   does not defend against other processes running as the same OS user. **No live Tor test has been run**:
//!   the SOCKS and service paths are exercised only against an in-process fake
//!   proxy, so circuit building, onion reachability and real Tor error
//!   behaviour are unverified.
//! * Nothing is audited or independently reviewed. No real value may depend
//!   on it (D-0037/D-0047).
//! * Application-level controls cannot stop another process on the same host
//!   from opening a socket; only OS-level egress policy can, and that is not
//!   implemented here.

#![forbid(unsafe_code)]

mod base32;
mod codec;
mod error;

pub mod adapter;
pub mod export;
pub mod inbox;
pub mod locator;
pub mod maintenance;
pub mod name;
pub mod node;
pub mod onion;
pub mod owner;
mod persona;
pub mod profile;
pub mod proto;
pub mod publication;
pub mod service;
pub mod tor;

mod inventory;
mod socks5;

pub use adapter::{serve_loopback, Adapter, Command, LocalCore};
pub use did_mini::Did;
pub use error::{AnonError, Result};
pub use export::{
    serve_objects, verify_public_batch, EvidenceSet, ExportPolicyHandle, ObjectRead,
    PublicExportBuilder, PublicExportView, ReadBudget, VerifiedPublicBatch, MAX_EVIDENCE_BYTES,
    MAX_EVIDENCE_RETIREMENTS,
};
pub use inbox::{InboxStats, VerifiedInbox, MAX_INBOX_FILES};
pub use locator::{
    LocatorBundle, LocatorPins, ServiceLocatorV1, ServiceRole, VerifiedServiceLocator,
    MAX_BUNDLE_BYTES,
};
pub use maintenance::{
    apply_withdrawals, refresh_approved, renew_locator, request_withdrawal, withdrawal_dir,
    RENEW_INTERVAL,
};
pub use mini_objects::ObjectId;
pub use name::{MininetLink, PersonaLabel, Petnames};
pub use node::{
    serve_public, serve_public_with_deadline, AnonNode, PublicHost, MAX_PUBLIC_WORKERS,
    MAX_STORED_KELS,
};
pub use onion::OnionV3Endpoint;
pub use persona::{
    was_delegated_then_revoked, Persona, PersonaSecrets, RetirementBundle, RetirementManifest,
    SignerSecrets, MAX_MANIFEST_BYTES, MAX_MANIFEST_OBJECTS, MAX_RETIRED_PUBLISHERS,
    MAX_RETIREMENT_BUNDLE_BYTES,
};
pub use profile::{
    AnonymousConnector, AnonymousReadSession, HostingGate, IsolationContext, LocalGrantId,
    NetworkBroker, NetworkProfile, OperationBudget, ProfileRequirement, Purpose, QueuedIntent,
    RouteGrant,
};
pub use proto::{serve, PublicReadRequest, PublicReadResponse, Refusal};
pub use service::{
    exchange, fetch_evidence_with, fetch_verified, list_approved, list_approved_with,
    serve_connection, serve_one, PublicStream,
};
pub use tor::{
    bootstrap_progress, render_torrc, HiddenServicePorts, TorConfig, TorProcess, TorProvider,
    MAX_CONNECT_TIMEOUT,
};
