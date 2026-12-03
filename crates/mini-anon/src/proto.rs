//! The anonymous public-read wire protocol.
//!
//! Deliberately its own protocol, not a mode of an identified one. A request
//! carries no reader identity, no device, no session or account field, and no
//! credentials: there is nothing in it a service could log that names the
//! reader. Responses are bounded, and a refusal never says whether an object is
//! absent or merely unapproved.
//!
//! [`serve`] is pure and never returns an error: any malformed or refused
//! request becomes a typed refusal, so a hostile peer cannot distinguish
//! internal failure modes.

use did_mini::Did;
use mini_objects::ObjectId;

use crate::codec::{Reader, Writer};
use crate::export::{serve_objects, PublicExportView, ReadBudget};
use crate::{AnonError, Result};

/// Wire version.
pub const PUBLIC_READ_VERSION: u8 = 1;
/// Most ids a single request may name.
pub const MAX_REQUEST_IDS: usize = 64;
/// Longest accepted object id string.
const MAX_ID_LEN: usize = 128;
/// Largest encoded request.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Largest encoded response.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Bytes reserved for response framing (version, tag, counts, length prefixes).
pub const RESPONSE_FRAMING_ALLOWANCE: usize = 4 * 1024;

/// What a reader may ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicReadRequest {
    /// List the approved object ids for a persona, one page at a time, in
    /// ascending id order. `after` is the last id of the previous page.
    ListApproved {
        /// The persona being read.
        persona: Did,
        /// Resume strictly after this id (`None` for the first page).
        after: Option<ObjectId>,
    },
    /// Fetch specific approved objects.
    FetchObjects {
        /// The persona being read.
        persona: Did,
        /// Requested ids.
        ids: Vec<ObjectId>,
    },
}

/// Why a request was refused. Intentionally coarse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not approved or not present (never distinguished).
    NotAvailable = 1,
    /// Request malformed or over a limit.
    BadRequest = 2,
    /// The service is stopped, revoked or expired.
    Unavailable = 3,
}

/// A service reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicReadResponse {
    /// One page of approved ids, ascending. `more` says the listing continues
    /// after the last id.
    Approved {
        /// The page.
        ids: Vec<ObjectId>,
        /// Whether further ids follow.
        more: bool,
    },
    /// Canonical object bytes.
    Objects(Vec<Vec<u8>>),
    /// Refused.
    Refused(Refusal),
}

impl PublicReadRequest {
    /// Canonical encoding.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(PUBLIC_READ_VERSION);
        match self {
            Self::ListApproved { persona, after } => {
                w.u8(1);
                w.string(persona.as_str())?;
                match after {
                    None => w.u8(0),
                    Some(id) => {
                        w.u8(1);
                        w.string(id.as_str())?;
                    }
                }
            }
            Self::FetchObjects { persona, ids } => {
                w.u8(2);
                w.string(persona.as_str())?;
                w.u16(ids.len() as u16);
                for id in ids {
                    w.string(id.as_str())?;
                }
            }
        }
        Ok(w.finish())
    }

    /// Strict decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != PUBLIC_READ_VERSION {
            return Err(AnonError::UnsupportedVersion);
        }
        let tag = r.u8()?;
        let persona = Did::parse(r.string(MAX_ID_LEN)?).map_err(|_| AnonError::Malformed)?;
        let req = match tag {
            1 => {
                let after = match r.u8()? {
                    0 => None,
                    1 => Some(
                        ObjectId::parse(r.string(MAX_ID_LEN)?).map_err(|_| AnonError::Malformed)?,
                    ),
                    _ => return Err(AnonError::Malformed),
                };
                Self::ListApproved { persona, after }
            }
            2 => {
                let n = r.u16()? as usize;
                if n > MAX_REQUEST_IDS {
                    return Err(AnonError::LimitExceeded);
                }
                let mut ids = Vec::with_capacity(n);
                for _ in 0..n {
                    ids.push(
                        ObjectId::parse(r.string(MAX_ID_LEN)?).map_err(|_| AnonError::Malformed)?,
                    );
                }
                let mut seen = std::collections::HashSet::new();
                if !ids.iter().all(|id| seen.insert(id.as_str())) {
                    return Err(AnonError::Malformed);
                }
                Self::FetchObjects { persona, ids }
            }
            _ => return Err(AnonError::Malformed),
        };
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(req)
    }
}

impl PublicReadResponse {
    /// Canonical encoding.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(PUBLIC_READ_VERSION);
        match self {
            Self::Approved { ids, more } => {
                w.u8(1);
                w.u32(ids.len() as u32);
                for id in ids {
                    w.string(id.as_str())?;
                }
                w.u8(u8::from(*more));
            }
            Self::Objects(objs) => {
                w.u8(2);
                w.u32(objs.len() as u32);
                for o in objs {
                    w.bytes(o)?;
                }
            }
            Self::Refused(r) => {
                w.u8(3);
                w.u8(*r as u8);
            }
        }
        Ok(w.finish())
    }

    /// Strict decoding with the reader's own limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_bounded(bytes, crate::export::MAX_EXPORT_OBJECTS)
    }

    /// As [`Self::from_bytes`], but a listing (or an object reply) may name at
    /// most `max_entries` entries: the count is checked before any entry is
    /// parsed, so an oversized claim costs nothing.
    pub fn from_bytes_bounded(bytes: &[u8], max_entries: usize) -> Result<Self> {
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != PUBLIC_READ_VERSION {
            return Err(AnonError::UnsupportedVersion);
        }
        let out = match r.u8()? {
            1 => {
                let n = r.u32()? as usize;
                if n > max_entries.min(crate::export::MAX_EXPORT_OBJECTS) {
                    return Err(AnonError::LimitExceeded);
                }
                let mut ids = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    ids.push(
                        ObjectId::parse(r.string(MAX_ID_LEN)?).map_err(|_| AnonError::Malformed)?,
                    );
                }
                let more = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(AnonError::Malformed),
                };
                Self::Approved { ids, more }
            }
            2 => {
                let n = r.u32()? as usize;
                if n > MAX_REQUEST_IDS.min(max_entries) {
                    return Err(AnonError::LimitExceeded);
                }
                let mut objs = Vec::with_capacity(n);
                for _ in 0..n {
                    objs.push(r.bytes(crate::export::MAX_EXPORT_OBJECT_BYTES)?.to_vec());
                }
                Self::Objects(objs)
            }
            3 => Self::Refused(match r.u8()? {
                1 => Refusal::NotAvailable,
                2 => Refusal::BadRequest,
                3 => Refusal::Unavailable,
                _ => return Err(AnonError::Malformed),
            }),
            _ => return Err(AnonError::Malformed),
        };
        if !r.finished() {
            return Err(AnonError::TrailingBytes);
        }
        Ok(out)
    }
}

/// Answer one request from raw bytes against the current view. Never errors.
pub fn serve(view: &PublicExportView, request: &[u8], budget: ReadBudget, now_ms: u64) -> Vec<u8> {
    let response = match PublicReadRequest::from_bytes(request) {
        Err(_) => PublicReadResponse::Refused(Refusal::BadRequest),
        Ok(req) => answer(view, req, budget, now_ms),
    };
    let encoded = response
        .to_bytes()
        .ok()
        .filter(|b| b.len() <= MAX_RESPONSE_BYTES);
    encoded.unwrap_or_else(|| {
        PublicReadResponse::Refused(Refusal::BadRequest)
            .to_bytes()
            .unwrap_or_default()
    })
}

fn answer(
    view: &PublicExportView,
    req: PublicReadRequest,
    budget: ReadBudget,
    now_ms: u64,
) -> PublicReadResponse {
    let persona = match &req {
        PublicReadRequest::ListApproved { persona, .. }
        | PublicReadRequest::FetchObjects { persona, .. } => persona,
    };
    if persona != view.persona() {
        return PublicReadResponse::Refused(Refusal::NotAvailable);
    }
    if !view.is_live(now_ms) {
        return PublicReadResponse::Refused(Refusal::Unavailable);
    }
    match req {
        PublicReadRequest::ListApproved { after, .. } => {
            // A page of the ascending approved ids strictly after the cursor,
            // never more than the server's own object limit. The cursor is an
            // id, not an offset, so a publication that changes between pages
            // cannot make a reader skip or repeat an id that is still there.
            let ids: Vec<ObjectId> = view
                .ids()
                .into_iter()
                .filter(|id| after.as_ref().is_none_or(|a| id.as_str() > a.as_str()))
                .collect();
            let more = ids.len() > budget.max_objects;
            let ids = ids.into_iter().take(budget.max_objects).collect();
            PublicReadResponse::Approved { ids, more }
        }
        PublicReadRequest::FetchObjects { ids, .. } => {
            match serve_objects(view, &ids, budget, now_ms) {
                Ok(objs) => PublicReadResponse::Objects(objs),
                Err(AnonError::Stopped | AnonError::GrantInvalid | AnonError::Expired) => {
                    PublicReadResponse::Refused(Refusal::Unavailable)
                }
                Err(_) => PublicReadResponse::Refused(Refusal::BadRequest),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use did_mini::{Capabilities, Controller};
    use mini_objects::{Object, ObjectBuilder, ObjectType, Payload};

    use super::*;
    use crate::export::{ExportPolicyHandle, ObjectRead, PublicExportBuilder};

    struct Fake(HashMap<ObjectId, Object>);
    impl ObjectRead for Fake {
        fn read_object(&self, id: &ObjectId) -> Result<Option<Object>> {
            Ok(self.0.get(id).cloned())
        }
    }

    fn setup() -> (Controller, PublicExportView, Object, ExportPolicyHandle) {
        let mut root = Controller::incept_single_from_seeds(&[1; 32], &[2; 32]).unwrap();
        let dev =
            Controller::incept_device_single_from_seeds(&root.did(), &[3; 32], &[4; 32]).unwrap();
        root.delegate_device(&dev.did(), Capabilities::SIGN.with(Capabilities::POST))
            .unwrap();
        let o = ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(b"hi".to_vec()))
            .sign(&root.did(), &dev)
            .unwrap();
        let src = Fake([(o.id().clone(), o.clone())].into());
        let pol = ExportPolicyHandle::new();
        let view =
            PublicExportBuilder::build(&root.did(), &[o.id().clone()], &src, &pol, 0, 100).unwrap();
        (root, view, o, pol)
    }

    #[test]
    fn list_and_fetch_round_trip() {
        let (root, view, o, _) = setup();
        let list = serve(
            &view,
            &PublicReadRequest::ListApproved {
                persona: root.did(),
                after: None,
            }
            .to_bytes()
            .unwrap(),
            ReadBudget::default(),
            1,
        );
        assert_eq!(
            PublicReadResponse::from_bytes(&list).unwrap(),
            PublicReadResponse::Approved {
                ids: vec![o.id().clone()],
                more: false
            }
        );
        let req = PublicReadRequest::FetchObjects {
            persona: root.did(),
            ids: vec![o.id().clone()],
        };
        assert_eq!(
            PublicReadRequest::from_bytes(&req.to_bytes().unwrap()).unwrap(),
            req
        );
        let resp = serve(&view, &req.to_bytes().unwrap(), ReadBudget::default(), 1);
        assert_eq!(
            PublicReadResponse::from_bytes(&resp).unwrap(),
            PublicReadResponse::Objects(vec![o.to_bytes()])
        );
    }

    #[test]
    fn wrong_persona_unknown_id_and_garbage_are_refused_without_detail() {
        let (_, view, _, _) = setup();
        let other = Controller::incept_single_from_seeds(&[9; 32], &[10; 32])
            .unwrap()
            .did();
        let wrong = serve(
            &view,
            &PublicReadRequest::ListApproved {
                persona: other,
                after: None,
            }
            .to_bytes()
            .unwrap(),
            ReadBudget::default(),
            1,
        );
        assert_eq!(
            PublicReadResponse::from_bytes(&wrong).unwrap(),
            PublicReadResponse::Refused(Refusal::NotAvailable)
        );
        let garbage = serve(&view, &[0xff; 40], ReadBudget::default(), 1);
        assert_eq!(
            PublicReadResponse::from_bytes(&garbage).unwrap(),
            PublicReadResponse::Refused(Refusal::BadRequest)
        );
    }

    #[test]
    fn stop_and_expiry_surface_as_unavailable() {
        let (root, view, o, pol) = setup();
        let req = PublicReadRequest::FetchObjects {
            persona: root.did(),
            ids: vec![o.id().clone()],
        }
        .to_bytes()
        .unwrap();
        let expired = serve(&view, &req, ReadBudget::default(), 101);
        assert_eq!(
            PublicReadResponse::from_bytes(&expired).unwrap(),
            PublicReadResponse::Refused(Refusal::Unavailable)
        );
        pol.stop();
        let stopped = serve(&view, &req, ReadBudget::default(), 1);
        assert_eq!(
            PublicReadResponse::from_bytes(&stopped).unwrap(),
            PublicReadResponse::Refused(Refusal::Unavailable)
        );
    }

    #[test]
    fn requests_have_no_reader_identity_and_reject_trailing_or_oversized_input() {
        let (root, _, o, _) = setup();
        let mut b = PublicReadRequest::ListApproved {
            persona: root.did(),
            after: None,
        }
        .to_bytes()
        .unwrap();
        b.push(0);
        assert!(PublicReadRequest::from_bytes(&b).is_err());
        let too_many = PublicReadRequest::FetchObjects {
            persona: root.did(),
            ids: vec![o.id().clone(); MAX_REQUEST_IDS + 1],
        }
        .to_bytes()
        .unwrap();
        assert!(PublicReadRequest::from_bytes(&too_many).is_err());
        assert!(PublicReadRequest::from_bytes(&vec![0; MAX_REQUEST_BYTES + 1]).is_err());
        // Wire version is checked on both directions.
        assert!(PublicReadRequest::from_bytes(&[9, 1]).is_err());
        assert!(PublicReadResponse::from_bytes(&[9, 3, 1]).is_err());
    }

    #[test]
    fn duplicate_ids_are_malformed_on_the_wire() {
        let (root, _, o, _) = setup();
        let dup = PublicReadRequest::FetchObjects {
            persona: root.did(),
            ids: vec![o.id().clone(), o.id().clone()],
        }
        .to_bytes()
        .unwrap();
        assert_eq!(
            PublicReadRequest::from_bytes(&dup).unwrap_err(),
            AnonError::Malformed
        );
    }
}
