//! Public-read client and server over a framed bearer.
//!
//! Each connection carries independent request/response frames. There is no
//! login, no session identity and no per-reader state: the server answers each
//! request from the current [`PublicExportView`] and keeps nothing that names
//! the reader. A connection is limited to `max_requests` so a peer cannot hold
//! it open indefinitely.

use mini_bearer::Bearer;
use mini_objects::ObjectId;

use crate::export::{verify_public_batch, PublicExportView, ReadBudget, VerifiedPublicBatch};
use crate::locator::VerifiedServiceLocator;
use crate::profile::AnonymousReadSession;
use crate::proto::{
    serve, PublicReadRequest, PublicReadResponse, Refusal, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
};
use crate::{AnonError, Result};

/// Bytes written between cancellation checks while sending a reply.
const SEND_CHUNK_BYTES: usize = 32 * 1024;

/// The server's framed stream: like a TCP bearer, but with the two limits the
/// public service needs and a generic bearer cannot give.
///
/// * **Inbound** frames are bounded by `max_request` *from the four-byte
///   header*: an oversized claim is refused before any body byte is read or
///   allocated, so an anonymous peer cannot make the service buffer megabytes
///   to learn that a request was too large.
/// * **Outbound** frames are written in chunks, asking `cancelled` before each
///   one. When the owner withdraws what is being served, no further payload
///   is written. Bytes already handed to the kernel cannot be recalled.
pub struct PublicStream {
    stream: std::net::TcpStream,
    max_request: usize,
    cancelled: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
}

impl PublicStream {
    /// Wrap a connected stream.
    pub fn new(
        stream: std::net::TcpStream,
        max_request: usize,
        cancelled: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        Self {
            stream,
            max_request,
            cancelled,
        }
    }
}

impl Bearer for PublicStream {
    fn send(&mut self, frame: &[u8]) -> mini_bearer::Result<()> {
        use std::io::Write;
        let encoded = mini_bearer::encode_frame(frame)?;
        for chunk in encoded.chunks(SEND_CHUNK_BYTES) {
            if (self.cancelled)() {
                return Err(mini_bearer::BearerError::Closed);
            }
            self.stream.write_all(chunk)?;
        }
        Ok(())
    }

    fn recv(&mut self) -> mini_bearer::Result<Vec<u8>> {
        use std::io::Read;
        let mut header = [0u8; 4];
        match self.stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(mini_bearer::BearerError::Closed)
            }
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(header) as usize;
        if len > self.max_request {
            return Err(mini_bearer::BearerError::FrameTooLarge {
                max: self.max_request,
                got: len,
            });
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                mini_bearer::BearerError::Truncated
            } else {
                e.into()
            }
        })?;
        Ok(body)
    }

    fn try_recv(&mut self) -> mini_bearer::Result<Option<Vec<u8>>> {
        // The service is strictly request/response; there is no polling path.
        Err(mini_bearer::BearerError::Closed)
    }
}

fn bearer_err(e: mini_bearer::BearerError) -> AnonError {
    AnonError::Io(e.to_string())
}

/// Serve exactly one request on `bearer` from `view`. Oversized requests get a
/// typed refusal; nothing about the reader is recorded.
pub fn serve_one<B: Bearer>(
    bearer: &mut B,
    view: &PublicExportView,
    budget: ReadBudget,
    now_ms: u64,
) -> Result<()> {
    serve_one_with(bearer, budget, &mut || Some((view.clone(), now_ms)))
}

/// Serve one request, deciding what to serve only *after* the request has
/// been received. The view and the clock come from `current` at that moment,
/// so a view withdrawn, replaced or expired while the connection sat idle is
/// not served from an earlier snapshot. `None` means the service is no longer
/// available and the reader is told so.
pub fn serve_one_with<B: Bearer>(
    bearer: &mut B,
    budget: ReadBudget,
    current: &mut dyn FnMut() -> Option<(PublicExportView, u64)>,
) -> Result<()> {
    let request = bearer.recv().map_err(bearer_err)?;
    let mut reply = if request.len() > MAX_REQUEST_BYTES {
        PublicReadResponse::Refused(Refusal::BadRequest).to_bytes()?
    } else {
        match current() {
            Some((view, now_ms)) => serve(&view, &request, budget, now_ms),
            None => PublicReadResponse::Refused(Refusal::Unavailable).to_bytes()?,
        }
    };
    // Never send a frame the protocol's own reader would refuse.
    if reply.len() > MAX_RESPONSE_BYTES {
        reply = PublicReadResponse::Refused(Refusal::BadRequest).to_bytes()?;
    }
    bearer.send(&reply).map_err(bearer_err)
}

/// Serve up to `max_requests` requests, re-reading the view each time so a
/// revocation takes effect between requests. `view_now` returns the current
/// view and clock; returning `None` ends service (global stop).
pub fn serve_connection<B: Bearer>(
    bearer: &mut B,
    max_requests: usize,
    budget: ReadBudget,
    mut view_now: impl FnMut() -> Option<(PublicExportView, u64)>,
) -> Result<usize> {
    let mut served = 0;
    while served < max_requests {
        match serve_one_with(bearer, budget, &mut view_now) {
            Ok(()) => served += 1,
            Err(_) => break,
        }
    }
    Ok(served)
}

/// Run one request/response exchange as a reader.
pub fn exchange<B: Bearer>(
    bearer: &mut B,
    request: &PublicReadRequest,
) -> Result<PublicReadResponse> {
    bearer.send(&request.to_bytes()?).map_err(bearer_err)?;
    let frame = bearer.recv().map_err(bearer_err)?;
    if frame.len() > MAX_RESPONSE_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    PublicReadResponse::from_bytes(&frame)
}

/// One request/response over a session, under the grant that opened it.
fn session_exchange(
    session: &mut AnonymousReadSession,
    request: &PublicReadRequest,
) -> Result<PublicReadResponse> {
    let frame = session.request(&request.to_bytes()?)?;
    if frame.len() > MAX_RESPONSE_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    // Decode with the grant's own object limit, so an oversized count is
    // refused before any entry is parsed.
    PublicReadResponse::from_bytes_bounded(&frame, session.max_objects() as usize)
}

/// Fetch objects over an established anonymous session and verify them. The
/// session's endpoint must be the locator's; the reply is checked against the
/// ids actually requested and the persona in the locator, and the byte/object
/// limits are the ones the *grant* authorised, not a caller-supplied budget.
pub fn fetch_verified(
    mut session: AnonymousReadSession,
    locator: &VerifiedServiceLocator,
    ids: &[ObjectId],
) -> Result<VerifiedPublicBatch> {
    if session.endpoint() != locator.endpoint() {
        return Err(AnonError::IdentityMismatch);
    }
    if ids.is_empty()
        || ids.len() > crate::proto::MAX_REQUEST_IDS
        || ids.len() > session.max_objects() as usize
    {
        return Err(AnonError::LimitExceeded);
    }
    let mut distinct = std::collections::HashSet::new();
    if !ids.iter().all(|id| distinct.insert(id.as_str())) {
        return Err(AnonError::Malformed);
    }
    let request = PublicReadRequest::FetchObjects {
        persona: locator.persona().clone(),
        ids: ids.to_vec(),
    };
    match session_exchange(&mut session, &request)? {
        PublicReadResponse::Objects(objects) => verify_public_batch(
            locator.persona(),
            ids,
            &objects,
            session.max_objects(),
            session.max_bytes(),
        ),
        PublicReadResponse::Refused(Refusal::Unavailable) => Err(AnonError::Stopped),
        PublicReadResponse::Refused(_) => Err(AnonError::NotApproved),
        PublicReadResponse::Approved { .. } | PublicReadResponse::Evidence(_) => {
            Err(AnonError::Protocol)
        }
    }
}

/// Most pages one listing may take (a view holds at most
/// [`crate::export::MAX_EXPORT_OBJECTS`] ids).
const MAX_LIST_PAGES: usize = 128;

/// List the approved object ids over an established anonymous session, one
/// page per request, in ascending order. Every page is bounded by the grant's
/// object limit and counted against its byte allowance; ids must strictly
/// ascend (a service cannot repeat or reorder), a page that claims more but is
/// empty is a protocol violation, and the whole listing is capped.
pub fn list_approved(
    mut session: AnonymousReadSession,
    locator: &VerifiedServiceLocator,
) -> Result<Vec<ObjectId>> {
    list_approved_with(&mut session, locator)
}

/// [`list_approved`] on a session the caller keeps, so further requests (such
/// as [`fetch_evidence_with`]) can share its circuit and byte allowance.
pub fn list_approved_with(
    session: &mut AnonymousReadSession,
    locator: &VerifiedServiceLocator,
) -> Result<Vec<ObjectId>> {
    if session.endpoint() != locator.endpoint() {
        return Err(AnonError::IdentityMismatch);
    }
    let mut all: Vec<ObjectId> = Vec::new();
    for _ in 0..MAX_LIST_PAGES {
        let request = PublicReadRequest::ListApproved {
            persona: locator.persona().clone(),
            after: all.last().cloned(),
        };
        match session_exchange(session, &request)? {
            PublicReadResponse::Approved { ids, more } => {
                if ids.len() > session.max_objects() as usize {
                    return Err(AnonError::Budget);
                }
                let mut previous = all.last().map(|id| id.as_str().to_string());
                for id in &ids {
                    if previous.as_deref().is_some_and(|p| id.as_str() <= p) {
                        return Err(AnonError::Protocol);
                    }
                    previous = Some(id.as_str().to_string());
                }
                if more && ids.is_empty() {
                    return Err(AnonError::Protocol);
                }
                all.extend(ids);
                if all.len() > crate::export::MAX_EXPORT_OBJECTS {
                    return Err(AnonError::LimitExceeded);
                }
                if !more {
                    return Ok(all);
                }
            }
            PublicReadResponse::Refused(Refusal::Unavailable) => return Err(AnonError::Stopped),
            PublicReadResponse::Refused(_) => return Err(AnonError::NotApproved),
            PublicReadResponse::Objects(_) | PublicReadResponse::Evidence(_) => {
                return Err(AnonError::Protocol)
            }
        }
    }
    Err(AnonError::LimitExceeded)
}

/// Ask the publisher for its own signed locator and retirement proofs on a
/// session the caller keeps. The reply is untrusted bytes within hard bounds;
/// the caller verifies them like any imported file.
pub fn fetch_evidence_with(
    session: &mut AnonymousReadSession,
    locator: &VerifiedServiceLocator,
) -> Result<crate::export::EvidenceSet> {
    if session.endpoint() != locator.endpoint() {
        return Err(AnonError::IdentityMismatch);
    }
    let request = PublicReadRequest::FetchEvidence {
        persona: locator.persona().clone(),
    };
    match session_exchange(session, &request)? {
        PublicReadResponse::Evidence(e) if e.within_limits() => Ok(e),
        PublicReadResponse::Evidence(_) => Err(AnonError::LimitExceeded),
        PublicReadResponse::Refused(Refusal::Unavailable) => Err(AnonError::Stopped),
        PublicReadResponse::Refused(_) => Err(AnonError::NotApproved),
        _ => Err(AnonError::Protocol),
    }
}
