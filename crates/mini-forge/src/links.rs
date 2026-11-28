//! The one place governance, release and retrieval code reads object links.
//!
//! Every verifier in this crate reads links with a specific rule: some read the
//! *first* link of a relation (what `Iterator::find` gives), some ask whether
//! *any* link names a target, and one parser demands *exactly one*. Those
//! rules used to be spelled inline at each call site, so a reader (or the
//! release-retrieval selector, which must offer exactly the objects a verifier
//! will read) could not tell which rule a given relation followed, and two sites
//! could silently disagree.
//!
//! This module names each read. Callers use these accessors instead of
//! scanning `object.links` themselves, and [`SEMANTICS`] lists, in one table,
//! which rule every relation follows. The accessors are a behavior-preserving
//! extraction: each is exactly the expression it replaced, pinned by
//! differential tests below.
//!
//! This module decides nothing about trust. It reads links; it does not verify
//! signatures, authorship, quorum or canonicality.

use mini_objects::{Object, ObjectId};

/// How a relation's links are read. Used by the conformance tests that tie the
/// retrieval selector's edge rules to the verifiers' rules.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    /// Only the first link of the relation is read; later ones are ignored.
    First,
    /// A link of the relation naming a given target, anywhere in the list.
    Any,
    /// Exactly one link; zero or several make the object malformed.
    Strict,
}

/// First link of `rel`, or `None`. This is `links.iter().find(rel)`.
pub(crate) fn first<'a>(object: &'a Object, rel: &str) -> Option<&'a ObjectId> {
    object
        .links
        .iter()
        .find(|link| link.rel == rel)
        .map(|link| &link.target)
}

/// Whether any link of `rel` names `target`.
pub(crate) fn any_names(object: &Object, rel: &str, target: &ObjectId) -> bool {
    object
        .links
        .iter()
        .any(|link| link.rel == rel && link.target == *target)
}

/// The single link of `rel`; `None` when absent or repeated.
pub(crate) fn exactly_one<'a>(object: &'a Object, rel: &str) -> Option<&'a ObjectId> {
    let mut links = object.links.iter().filter(|link| link.rel == rel);
    let only = links.next()?;
    if links.next().is_some() {
        return None;
    }
    Some(&only.target)
}

/// Links of a release object.
pub(crate) mod release {
    use super::*;

    /// The project the release claims (first `project` link). Governed
    /// verification binds the release to this project.
    pub(crate) fn project(release: &Object) -> Option<&ObjectId> {
        first(release, "project")
    }

    /// The source commit the release claims (first `commit` link).
    pub(crate) fn commit(release: &Object) -> Option<&ObjectId> {
        first(release, "commit")
    }

    /// The artifact manifest the release claims (first `artifact` link).
    pub(crate) fn artifact(release: &Object) -> Option<&ObjectId> {
        first(release, "artifact")
    }

    /// Whether the release lists `project` among its `project` links, used by
    /// the release transparency log to decide which releases to list. This is
    /// deliberately an *any* read, unlike [`project`]: the log lists every
    /// release that names the project at all, while verification binds a
    /// release to its first claim.
    pub(crate) fn claims_project(release: &Object, project: &ObjectId) -> bool {
        any_names(release, "project", project)
    }
}

/// Links of a governance chain entry (`mini/chain-entry`).
pub(crate) mod chain {
    use super::*;

    /// The entry's first `prev` link.
    pub(crate) fn prev(entry: &Object) -> Option<&ObjectId> {
        first(entry, "prev")
    }

    /// The pull request a merge entry names (first `pr` link).
    pub(crate) fn pr(entry: &Object) -> Option<&ObjectId> {
        first(entry, "pr")
    }

    /// Whether some `prev` link names `tip`. The resolver asks this to find
    /// the entries that extend the current tip.
    pub(crate) fn extends(entry: &Object, tip: &ObjectId) -> bool {
        any_names(entry, "prev", tip)
    }

    /// Whether some `project` link names `project`.
    pub(crate) fn in_project(entry: &Object, project: &ObjectId) -> bool {
        any_names(entry, "project", project)
    }
}

/// Links of a pull request object (`mini/pr`).
pub(crate) mod pr {
    use super::*;

    /// The project the PR targets (first `project` link).
    pub(crate) fn project(pr: &Object) -> Option<&ObjectId> {
        first(pr, "project")
    }

    /// The entry the PR was built against (first `base` link).
    pub(crate) fn base(pr: &Object) -> Option<&ObjectId> {
        first(pr, "base")
    }

    /// The commit the PR proposes (first `head` link).
    pub(crate) fn head(pr: &Object) -> Option<&ObjectId> {
        first(pr, "head")
    }
}

/// Which rule each relation follows, for the objects whose links verification
/// and retrieval both read. This is the reference the retrieval selector's
/// edge tables are tested against; if a verifier's rule for a relation
/// changes, this table, the accessor above, and that test change together.
///
/// `(object kind, relation, rule)`
#[cfg(test)]
pub(crate) const SEMANTICS: &[(&str, &str, Read)] = &[
    ("release", "project", Read::First),
    ("release", "commit", Read::First),
    ("release", "artifact", Read::First),
    ("chain", "prev", Read::Any),
    ("chain", "project", Read::Any),
    ("chain", "pr", Read::First),
    ("pr", "project", Read::First),
    ("pr", "base", Read::First),
    ("pr", "head", Read::First),
    // The proposal-listing parser is stricter than the resolver: it requires
    // exactly one of each and exactly three links in total.
    ("pr_strict", "project", Read::Strict),
    ("pr_strict", "head", Read::Strict),
    ("pr_strict", "base", Read::Strict),
];

#[cfg(test)]
mod tests {
    use did_mini::{Capabilities, Controller};
    use mini_objects::{ObjectBuilder, ObjectType, Payload};

    use super::*;

    fn signer() -> (Controller, Controller) {
        let mut root = Controller::incept_single_from_seeds(&[3; 32], &[4; 32]).unwrap();
        let device =
            Controller::incept_device_single_from_seeds(&root.did(), &[5; 32], &[6; 32]).unwrap();
        root.delegate_device(&device.did(), Capabilities::primary())
            .unwrap();
        (root, device)
    }

    fn target(tag: u8) -> ObjectId {
        let (root, device) = signer();
        ObjectBuilder::new(ObjectType::POST)
            .payload(Payload::Public(vec![tag]))
            .sign(&root.did(), &device)
            .unwrap()
            .id()
            .clone()
    }

    fn with_links(links: &[(&str, &ObjectId)]) -> Object {
        let (root, device) = signer();
        let mut builder = ObjectBuilder::new(ObjectType::POST).payload(Payload::Public(vec![0]));
        for (rel, target) in links {
            builder = builder.link(rel, (*target).clone());
        }
        builder.sign(&root.did(), &device).unwrap()
    }

    // The expressions these accessors replaced, kept verbatim as the
    // reference for the differential tests.
    fn old_first(o: &Object, rel: &str) -> Option<ObjectId> {
        o.links
            .iter()
            .find(|l| l.rel == rel)
            .map(|l| l.target.clone())
    }
    fn old_any(o: &Object, rel: &str, t: &ObjectId) -> bool {
        o.links.iter().any(|l| l.rel == rel && l.target == *t)
    }

    #[test]
    fn accessors_match_the_expressions_they_replaced_over_every_link_shape() {
        let a = target(1);
        let b = target(2);
        let c = target(3);
        // Every ordered pair/triple shape of repeated and absent relations.
        let shapes: Vec<Vec<(&str, &ObjectId)>> = vec![
            vec![],
            vec![("project", &a)],
            vec![("project", &a), ("project", &b)],
            vec![("project", &b), ("project", &a)],
            vec![("prev", &a), ("project", &b), ("prev", &c)],
            vec![("pr", &c), ("pr", &a), ("pr", &b)],
            vec![("head", &a), ("base", &b), ("head", &c)],
            vec![("other", &a), ("project", &a)],
        ];
        for shape in &shapes {
            let o = with_links(shape);
            for rel in [
                "project", "commit", "artifact", "prev", "pr", "head", "base",
            ] {
                assert_eq!(
                    first(&o, rel).cloned(),
                    old_first(&o, rel),
                    "{shape:?} {rel}"
                );
                for t in [&a, &b, &c] {
                    assert_eq!(any_names(&o, rel, t), old_any(&o, rel, t));
                }
            }
            assert_eq!(release::project(&o).cloned(), old_first(&o, "project"));
            assert_eq!(release::commit(&o).cloned(), old_first(&o, "commit"));
            assert_eq!(release::artifact(&o).cloned(), old_first(&o, "artifact"));
            assert_eq!(chain::prev(&o).cloned(), old_first(&o, "prev"));
            assert_eq!(chain::pr(&o).cloned(), old_first(&o, "pr"));
            assert_eq!(pr::project(&o).cloned(), old_first(&o, "project"));
            assert_eq!(pr::base(&o).cloned(), old_first(&o, "base"));
            assert_eq!(pr::head(&o).cloned(), old_first(&o, "head"));
            for t in [&a, &b, &c] {
                assert_eq!(release::claims_project(&o, t), old_any(&o, "project", t));
                assert_eq!(chain::extends(&o, t), old_any(&o, "prev", t));
                assert_eq!(chain::in_project(&o, t), old_any(&o, "project", t));
            }
        }
    }

    #[test]
    fn exactly_one_rejects_absent_and_repeated_relations() {
        let a = target(1);
        let b = target(2);
        assert_eq!(exactly_one(&with_links(&[("pr", &a)]), "pr"), Some(&a));
        assert_eq!(exactly_one(&with_links(&[]), "pr"), None);
        assert_eq!(
            exactly_one(&with_links(&[("pr", &a), ("pr", &b)]), "pr"),
            None
        );
        // A different relation repeating does not matter.
        assert_eq!(
            exactly_one(&with_links(&[("pr", &a), ("x", &a), ("x", &b)]), "pr"),
            Some(&a)
        );
    }

    #[test]
    fn the_release_log_and_release_verification_differ_on_purpose() {
        let a = target(1);
        let b = target(2);
        // The release names project `b` first and `a` second.
        let o = with_links(&[("project", &b), ("project", &a)]);
        assert!(release::claims_project(&o, &a), "the log lists it for a");
        assert_eq!(release::project(&o), Some(&b), "verification binds to b");
    }

    #[test]
    fn the_semantics_table_has_no_duplicate_entries() {
        for (i, (owner, rel, _)) in SEMANTICS.iter().enumerate() {
            for (other_owner, other_rel, _) in &SEMANTICS[i + 1..] {
                assert!(
                    !(owner == other_owner && rel == other_rel),
                    "duplicate {owner}.{rel}"
                );
            }
        }
    }
}
