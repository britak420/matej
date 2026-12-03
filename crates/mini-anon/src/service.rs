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
        PublicReadResponse::Approved(_) => Err(AnonError::Protocol),
    }
}

/// List the approved object ids over an established anonymous session.
pub fn list_approved(
    mut session: AnonymousReadSession,
    locator: &VerifiedServiceLocator,
) -> Result<Vec<ObjectId>> {
    if session.endpoint() != locator.endpoint() {
        return Err(AnonError::IdentityMismatch);
    }
    let request = PublicReadRequest::ListApproved {
        persona: locator.persona().clone(),
    };
    match session_exchange(&mut session, &request)? {
        PublicReadResponse::Approved(ids) => {
            // The grant's object limit binds listings too; a service cannot
            // push thousands of entries through a small operation.
            if ids.len() > session.max_objects() as usize {
                return Err(AnonError::Budget);
            }
            Ok(ids)
        }
        PublicReadResponse::Refused(Refusal::Unavailable) => Err(AnonError::Stopped),
        PublicReadResponse::Refused(_) => Err(AnonError::NotApproved),
        PublicReadResponse::Objects(_) => Err(AnonError::Protocol),
    }
}
