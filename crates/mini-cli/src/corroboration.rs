//! Cross-peer corroboration for native release retrieval (D-0562, #435).
//!
//! One peer cannot prove that the governance history it served is complete: a
//! responder can withhold a later chain entry, an attestation, or one side of a
//! fork, and the closure it advertises still equals the (truncated) set it
//! chose to send. Asking *several* independently chosen peers for the same
//! release and comparing what each one served turns that silent omission into
//! a visible disagreement, with no new authority and no trusted peer.
//!
//! This module only compares. It decides nothing about trust: every object is
//! still verified before it is stored, and the governed release verifier still
//! runs on the local store afterwards. What corroboration adds is a signal
//! about *completeness*, which verification alone cannot give.
//!
//! What it does not prove: if every queried peer withholds the same object
//! (collusion, or an eclipse of the querying device), the peers agree and
//! corroboration holds while the history is still incomplete. It raises the
//! cost of withholding from "one peer" to "every peer the owner chose"; it is
//! not a completeness proof.

use std::collections::HashSet;

use mini_objects::ObjectId;

/// The closure one peer served, as derived from the objects it actually sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerClosure {
    /// The peer address as the owner supplied it.
    pub peer: String,
    /// The release closure derived from what this peer sent.
    pub closure: Vec<ObjectId>,
}

/// What one peer served less than the union of all peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shortfall {
    /// The peer address.
    pub peer: String,
    /// How many closure objects other peers served that this one did not.
    pub missing: usize,
}

/// The outcome of comparing what each queried peer served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completeness {
    /// Only one peer was asked, so nothing was compared. The history may be
    /// incomplete and nothing here says otherwise.
    SinglePeerUnverified,
    /// Two or more peers served exactly the same closure.
    Corroborated,
    /// At least one peer served less than another. The shortfalls name which
    /// peers were missing objects (a withholder, or simply a peer that lags).
    Disagree(Vec<Shortfall>),
}

impl Completeness {
    /// A stable machine-readable label for `--json` output.
    pub fn label(&self) -> &'static str {
        match self {
            Completeness::SinglePeerUnverified => "single-peer-unverified",
            Completeness::Corroborated => "corroborated",
            Completeness::Disagree(_) => "peers-disagree",
        }
    }
}

/// Compare the closures the queried peers served.
///
/// Peers that served a strict subset of the union appear in the shortfalls
/// with how many objects they lacked. The comparison is on object ids, which
/// are content addresses, so equal ids are byte-identical objects.
pub fn assess(peers: &[PeerClosure]) -> Completeness {
    // The same endpoint listed twice is one source consulted twice, not two
    // independent sources, so it cannot corroborate itself.
    let distinct: HashSet<&str> = peers.iter().map(|p| p.peer.as_str()).collect();
    if distinct.len() < 2 {
        return Completeness::SinglePeerUnverified;
    }
    let union: HashSet<&ObjectId> = peers.iter().flat_map(|p| p.closure.iter()).collect();
    let shortfalls: Vec<Shortfall> = peers
        .iter()
        .filter_map(|p| {
            let have: HashSet<&ObjectId> = p.closure.iter().collect();
            let missing = union.len() - have.len();
            (missing > 0).then(|| Shortfall {
                peer: p.peer.clone(),
                missing,
            })
        })
        .collect();
    if shortfalls.is_empty() {
        Completeness::Corroborated
    } else {
        Completeness::Disagree(shortfalls)
    }
}

#[cfg(test)]
mod tests {
    use did_mini::{Capabilities, Controller};
    use mini_objects::{ObjectBuilder, ObjectType, Payload};

    use super::*;

    fn id(tag: u8) -> ObjectId {
        let mut root = Controller::incept_single_from_seeds(&[7; 32], &[8; 32]).unwrap();
        let device =
            Controller::incept_device_single_from_seeds(&root.did(), &[9; 32], &[10; 32]).unwrap();
        root.delegate_device(&device.did(), Capabilities::primary())
            .unwrap();
        ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(vec![tag]))
            .sign(&root.did(), &device)
            .unwrap()
            .id()
            .clone()
    }

    fn peer(name: &str, ids: &[&ObjectId]) -> PeerClosure {
        PeerClosure {
            peer: name.to_string(),
            closure: ids.iter().map(|i| (*i).clone()).collect(),
        }
    }

    #[test]
    fn a_single_peer_is_never_called_corroborated() {
        let a = id(1);
        assert_eq!(
            assess(&[peer("p1", &[&a])]),
            Completeness::SinglePeerUnverified
        );
        assert_eq!(assess(&[]), Completeness::SinglePeerUnverified);
    }

    #[test]
    fn the_same_peer_listed_twice_never_corroborates_itself() {
        let (a, b) = (id(1), id(2));
        assert_eq!(
            assess(&[peer("p1", &[&a, &b]), peer("p1", &[&a, &b])]),
            Completeness::SinglePeerUnverified
        );
    }

    #[test]
    fn identical_closures_corroborate_regardless_of_order() {
        let (a, b, c) = (id(1), id(2), id(3));
        assert_eq!(
            assess(&[peer("p1", &[&a, &b, &c]), peer("p2", &[&c, &a, &b])]),
            Completeness::Corroborated
        );
    }

    #[test]
    fn a_withholding_peer_is_named_with_how_much_it_withheld() {
        let (a, b, c) = (id(1), id(2), id(3));
        // p2 withheld b and c; p1 and p3 are complete.
        let result = assess(&[
            peer("p1", &[&a, &b, &c]),
            peer("p2", &[&a]),
            peer("p3", &[&a, &b, &c]),
        ]);
        assert_eq!(
            result,
            Completeness::Disagree(vec![Shortfall {
                peer: "p2".into(),
                missing: 2
            }])
        );
    }

    #[test]
    fn disagreement_in_both_directions_names_both_peers() {
        let (a, b, c) = (id(1), id(2), id(3));
        // Each peer holds something the other lacks (a fork seen from two
        // sides): both are reported, and the union is what neither alone has.
        let result = assess(&[peer("p1", &[&a, &b]), peer("p2", &[&a, &c])]);
        assert_eq!(
            result,
            Completeness::Disagree(vec![
                Shortfall {
                    peer: "p1".into(),
                    missing: 1
                },
                Shortfall {
                    peer: "p2".into(),
                    missing: 1
                },
            ])
        );
    }

    #[test]
    fn agreeing_on_a_truncated_history_is_the_documented_residual() {
        // If every queried peer withholds the same object, they agree. This
        // test pins the limit: corroboration is not a completeness proof.
        let (a, b) = (id(1), id(2));
        let _the_object_everyone_withheld = &b;
        assert_eq!(
            assess(&[peer("p1", &[&a]), peer("p2", &[&a])]),
            Completeness::Corroborated
        );
    }

    #[test]
    fn labels_are_stable() {
        assert_eq!(
            Completeness::SinglePeerUnverified.label(),
            "single-peer-unverified"
        );
        assert_eq!(Completeness::Corroborated.label(), "corroborated");
        assert_eq!(Completeness::Disagree(vec![]).label(), "peers-disagree");
    }
}
