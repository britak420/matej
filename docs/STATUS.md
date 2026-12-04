# Implementation status

This is the living account of *what's actually built*, kept deliberately
separate from `docs/DECISION_LOG.md` (which records policy decisions and
their rationale, not ongoing status) per the founder's own review of these
two documents. If a decision log entry's "Implementation status" field and
this file ever disagree, **this file wins** — it's updated far more often
than any individual decision entry is revisited.

Organized by the same nine domains as `docs/INVARIANTS.md`, so a reviewer
can check "is this invariant enforced" and "how far along is the thing
that would enforce it" in one pass across both files.

Status legend: **shipped** (real code, tested) · **partial** (real code
for part of the claim, gap documented) · **prototype** (real code, but
explicitly founder-reviewed only, pending external audit) · **design-only**
(written design exists, no code yet) · **not started**.

## V3 validator path and read-only chain observer (D-0550)

**Shipped as code, not activated, unaudited:** `mini-shielded-verify` now has a V3
evidence pool and `ClaimVerifier` behind the existing canonical execution boundary,
proven through real quorum certificates, replay and snapshot restore
(`tests/canonical_chain_v3.rs`); V3 wallet scanning and amount disclosure in
`mini-private-payment`; a FROST legacy-quarantine guard; and `mini-chain-observer`
(read-only XRPL/Monero observation, no keys, no minting). **Not built:** claim-
evidence gossip/retention, a calibrated fee policy, the transparent-path retirement
and any state migration, fuzz targets, weak-device measurements, bridges. Real-value
release stays NO-GO. Map of what is tested and what is not:
[conformance](design/xrpl-monero-research-conformance.md); external-review hand-off:
[evidence packet](gates/v3-composition-evidence-packet.md).

## Proposed offline credit and account primitives (D-0529)

**Prototype, not activated:** reusable signed credit allowances, sender-side
cumulative enforcement with encrypted durable outbox, bounded Human Share debt
and repayment accounting, private cash-account projection and complete-input
finality checks. Settlement/issuance cadence is arithmetic only. Collective
issuance, private canonical credit proofs/storage, atomic repayment transfers and
wallet UI remain unimplemented. No guaranteed IOU payout or real-value readiness.
Scope and staged gates: [design](design/human-share-offline-credit.md).

## PR #332 audit correction (2026-09-09)

The original F-01–F-24 audit remains **PARTIAL**, and real value / real people remain **NO-GO**. Historical statements that all findings are closed are superseded as implementation status by the [current claim-to-executor evidence matrix](audits/PR332_REMEDIATION_STATUS.md). Passing structural checks does not establish semantic audit closure or external approval.

## The road to release (D-0453)

What stands between today and a public release is now written down in one
ordered place: [`ROADMAP_TO_RELEASE.md`](ROADMAP_TO_RELEASE.md), twenty items
in five phases, summarised on the README front page. **No date is set**, and
six of the twenty cannot be closed by this repository at all — they need an
auditor, counsel, a researcher, real hardware, or a founder decision.

This document stays the living account of *what is built*. The roadmap is the
account of *what is left*. `tools/check_roadmap.py` fails CI when the roadmap
and the README disagree, or when an item claims `done` without citing a
decision that exists.

## Top development priority (2026-07-18 founder direction)

*Recorded here rather than in `CLAUDE.md` because `CLAUDE.md` is an
instruction-surface file locked byte-identical to its canonical state by
`tools/check_governance.py`'s `governance-canonical`/`governance-baseline`
checks for as long as `governance/ai-charter-activation.json`'s `status`
is `"active"` (it has been since 2026-07-12, D-0084) — any PR that edits
`CLAUDE.md` fails those checks unconditionally, by design, regardless of
content. Changing that would require a formal charter-activation
amendment (a new final Decision re-pinning the activation record's
digests), not an ordinary docs PR, so this file carries the substance
instead.*

The founder has named **forge, storage, search, social network,
governance, and the crypto/anonymity/security stack** as the top
development priority, explicitly framed as finishing internet search and
the social network together with the forge as soon as reasonably
possible. Concretely, in priority order as founder-supplied
research/decisions land:

1. **Forge** — continue Batch 5/6 of `docs/design/
   self-hosted-forge-spine.md` (local object indexing at scale,
   production distributed build workers, GitHub import/export mirror
   automation). A bounded one-shot encrypted build-worker slice is implemented
   as proposed D-0409; discovery, chunking, scheduling, identity/reputation,
   multi-worker provenance, payment, and supervision remain open.
2. **Storage** — `mini-storage`/`mini-erasure`/`mini-spacetime`/
   `mini-porep` hardening plus the suppression-resistant replication
   path named in D-0311 (Track D5).
3. **Search** — MiniSearch (D-0312): `mini-web-types` → `mini-crawler`
   → sandboxed extraction → lexical index → transparent ranker → query
   CLI → federated/distributed layer (Tracks E/F, `docs/research/
   MININET_NATIVE_INTAKE_PUBLIC_COMMONS_AND_OPEN_WEB_SEARCH_20260718.md`).
4. **Social network** — `mini-social`/`mini-profile`/`mini-objects` wired
   to the free-commons entitlements (D-0311, Track C) and to Mininet
   Intake (Track B) as the native, clean-room (no Inbox-Ingestor
   code/dependency) document/evidence intake boundary.
5. **Governance** — `mini-forge::governance` is not to be re-proposed
   (it predates the audit and already exists); priority here is closing
   the remaining Batch 5/6 gaps, not inventing a new object model.
6. **Crypto + anonymity + security** — D-0098 (PIR research prep),
   D-0099 (anonymous resource-token doctrine), D-0305 (mix-network
   research), and the external-review gates (D-0047) that block all of
   the above from claiming real privacy/value guarantees before audit.

This is a large, multi-track, multi-month body of original engineering
(see `docs/research/
MININET_NATIVE_INTAKE_PUBLIC_COMMONS_AND_OPEN_WEB_SEARCH_20260718.md`
Part V's Tracks A-F for the full PR-by-PR breakdown) — it is sequenced
incrementally, one real narrowly-scoped deliverable per PR with the full
fmt/clippy/test/governance ritual every time, never "finished" in one
batch. Track A (D-0311/D-0312 doctrine) is the first slice; Track B1
(`mini-intake-types`, D-0313) is the first code slice — see the rest of
this file for what's actually shipped vs. still doctrine-only at any
given time.

## 1. Voice / value

- **shipped** — `ValidatorSet`/governance quorum counting has no weight
  field anywhere (`mini-chain`, `mini-forge::governance`).
- **shipped** — storage/seeding reward accrual (`mini-storage`,
  `mini-reward`), public walls (`mini-social::PublicWall`), base devices
  (`did-mini::BaseDeviceRole`) all confirmed to create no governance
  weight.
- **partial** — BFT finality *verification* is shipped
  (`mini-chain::verify_finality`), and `mini-consensus` now runs it as a
  **networked, multi-round Tendermint protocol** across processes (D-0200
  through D-0203): a full implementation of Algorithm 1 from
  Buchman/Kwon/Milosevic (arXiv:1807.04938) — proposer rotation,
  prevote/precommit steps, `nil` votes, `lockedValue`/`validValue` locking,
  POLC re-proposal, and round-timeout **view-change** — with the state
  machine kept clock- and socket-free and driven over a real, non-blocking
  `mini-bearer` TCP mesh. Two real-socket tests pass repeatedly: four
  independent ledgers converge to bit-identical state, and a four-validator
  cluster with **one proposer permanently offline** still finalizes every
  height by viewing-change to a fresh proposer (`tests/networked_consensus.rs`).
  Safety (never two conflicting decisions at one height) is complete,
  **proposals are signed** (D-0202: a node accepts a proposal only from a
  `VOTE`-capable device of the exact `proposer_for(height, round)`, closing
  the front-running gap), the mesh is **non-blocking and buffered**
  (D-0203, so a wedged peer cannot back-pressure honest nodes),
  **equivocation is detected** (D-0204: a validator that double-signs one
  `(height, round, phase)` is counted at most once and its conflicting vote
  is surfaced as verifiable `EquivocationEvidence`), and messages are
  **dedup-flooded (re-gossiped)** so consensus is live over any *connected*
  graph, not just a full mesh (D-0205 — proven by a real-socket four-node
  *line* topology test where endpoints reach quorum only via relay), and
  every link is now **confidential and tamper-evident**: each one runs a
  real `mini_bearer::Channel` handshake (ephemeral X25519 + HKDF-SHA256 +
  ChaCha20-Poly1305, forward-secret, anonymous) before any consensus byte
  crosses the wire, so an on-path observer can no longer read votes or
  proposals in cleartext or forge a frame the AEAD tag won't catch (D-0206,
  closing the founder's 2026-07-12 in-depth review's `5.3`/`5.4` "wire
  authenticated encrypted channels into consensus now" finding — no new
  cryptography, the same construction `mini-sync`/`mini-cli`'s `sync
  connect`/`listen` already use). **State-sync/catch-up now has two layers.** D-0093's
  bounded block-only `CatchupRequest`/`CatchupResponse` remains a compatibility
  path and still re-verifies every block through `apply_finalized_block`.
  **Implemented on the D-0443 proposal branch:** block-header v2 adds an exact
  `body_root`, so votes/QCs, persisted finalized blocks, catch-up, snapshots,
  and execution prove the exact body independently of its resulting
  `state_root`. Consensus message/proposal v3 also carries bounded monetary
  epoch plans losslessly; all prior outer formats fail closed and require the
  documented coordinated prelaunch migration.
  **Implemented in this PR (D-0207):** canonical complete
  `LedgerState` snapshots bind settlement-network id, exact monetary/payment
  state, finalized header, state commitment, and QC; receivers verify the QC
  against their own static validator set/KEL oracle before replacing state.
  `ConsensusArchive` adds a local non-authoritative cross-process-locked,
  journaled filesystem checkpoint plus count/byte-bounded suffix, atomic
  replacement, restart recovery, and pruning only behind a durable snapshot.
  `ConsensusNode` applies a whole snapshot/suffix on a cloned chain (a bad late
  block changes nothing), caps compatibility history, persists verified live
  block rows before chain swap without rewriting full-state journals per block,
  and can reopen from the same verified archive path. Real TCP tests prove a
  long-offline independent node reaches the source's exact height/commitment
  over the existing encrypted `Channel`. No peer or archive becomes a trust
  anchor. Honest limits: static validator set only; no historical set-transition
  or weak-subjectivity/long-range rule; exact transparent state capped at 8 MiB
  and one response at one bearer frame. **Chunked Merkle state transfer over
  real TCP now exists (D-0469):** `mini_consensus::chunked_snapshot`'s
  `SnapshotManifest`/`SnapshotChunker`/`SnapshotAssembler` split the same
  execution state into requester-chosen 1 KiB–1 MiB chunks, each
  independently verifiable against a Merkle root before the receiver trusts
  it, so a weak or lossy-linked device can re-fetch a single bad chunk
  instead of discarding a whole multi-megabyte transfer — the real, checked
  authority is still, unchanged, `header.state_root == state.commitment()`
  at full reassembly. `net::chunk_sync_over_tcp`/`serve_chunk_sync_over_tcp`
  carry the whole exchange over the same real, encrypted, one-shot
  connection every other state-sync helper uses, ending in the same
  `ConsensusNode::apply_state_sync` call an ordinary snapshot response
  already goes through. Honest limits: one peer, one pass, no retry; the
  chunked path only ever fetches the archive's latest snapshot, never the
  block suffix after it (a receiver may still need an ordinary
  `state_sync_over_tcp` call to close that last gap); no multi-peer
  sourcing, discovery/eclipse policy, external audit, or physical
  weakest-device measurements. **(D-0497, PR #327 finding F-22)** the
  finding's own concrete example -- a valid finalized header paired with a
  different, internally self-consistent chunk tree -- is now covered by a
  real adversarial test proving `finish()`'s final
  `header.state_root == state.commitment()` check rejects it, not any
  per-chunk proof. Snapshot-plus-suffix composition (closing the gap named
  just above) was investigated and explicitly declined for now: the
  chunked and un-chunked serving loops authenticate every message against
  a fixed, protocol-specific AEAD domain from the first message on, so a
  second ordinary `state_sync_over_tcp` call against a peer address
  currently serving chunk-sync fails authentication outright rather than
  composing -- closing this needs a real protocol-dispatch decision
  (multiplexing, a combined wire message, or a documented two-address
  convention), not a narrow fix. State-sync sockets have local I/O deadlines, but
  peer choice and retry remain host policy. The equivocation evidence is no longer silently dropped by
  the network driver (D-0088: `mini_consensus::EquivocatorRegistry`
  independently re-verifies and records every flagged root instead of
  discarding the emit), but nothing yet *acts* on a flagged root — no
  exclusion, no economic penalty, no slashing — since dynamic validator-set
  transitions don't exist yet. Peers are supplied not discovered,
  `Channel`'s handshake is anonymous so it proves nothing about *which*
  validator is on the other end, and the demonstration is threads over
  loopback. Wiring `mini-net`'s PEX discovery into mesh peer supply, acting
  on equivocation, and dynamic validator sets are the named next slices
  (roadmap Phase 5, [#36](../../issues/36)-[#45](../../issues/45);
  `docs/design/networked-consensus.md`).

## 2. Personhood

- **prototype** — `mini-uniqueness::status` (D-0038): open-ended
  multi-signal `HumanRecord`/`TrustWeights`/`PromotionPolicy` accumulator.
  Real, tested code. Hardened per the #18 Sybil review (D-0054): reaching
  `EvidenceQualifiedHuman` now requires a *live* seed-anchored vouching-graph signal,
  closing a farm-saturation bypass — see
  `docs/audits/issue-18-sybil-social-graph-review.md`. Renamed from
  `FullHuman` (D-0086, founder review's `personhood-honesty` finding):
  the old name could read as a verified-personhood guarantee this crate
  does not provide — Sybil resistance is still unsolved.
- **reviewed** — presence attack review ([#17](../../issues/17),
  `docs/audits/issue-17-presence-attack-review.md`): replay/binding/clone
  defended; active relay is NOT defended by software RTT alone (needs UWB
  distance-bounding) — presence is safe only as a *weighted* signal.
- **design-only / research-blocked** — signal (b), redefined by D-0075
  from raw behavioral/location entropy into a "Private Human Continuity
  Proof" (`docs/design/human-continuity-proof.md`). The redefinition is
  decided; no `EvidenceStamp` type, pairwise-pseudonym derivation,
  nullifier registry, or aggregate ZK proof exists yet. Not a code gap
  alone anymore — five implementation phases plus a separate funded
  research program (Tracks A-F) ([#21](../../issues/21)).
- **HARD LIMITATION, not partial** — every "verified identity" counted
  anywhere in this tree today is a verified `did:mini` root, not a
  verified human. See `docs/INVARIANTS.md`'s hard-limitation section.
  Sybil-resistance at real-world scale is unproven
  ([#18](../../issues/18)).
- **partial** — co-presence attestation (`mini-presence`) is shipped;
  the software RTT bound has no hardware ranging backing it yet in
  production use (UWB trait scaffolded, not wired to real hardware).
  `mini_presence::active_range` (D-0368) performs a real challenge-response
  round-trip exchange over the bound channel, replacing the hand-written
  RTT literal `mini-keystone::run_demo` used to sign — application-layer
  timing, not a formal distance-bounding protocol, but closing
  `docs/BETA_STATUS.md` item 2's specific gap. `FileReplayGuard` (D-0366)
  adds a durable, file-backed `ReplayGuard` alongside the existing
  `InMemoryReplayGuard` — replay resistance that survives a process
  restart. `mini-keystone::run_demo` now takes each side's `ReplayGuard`
  from the caller (D-0367) instead of constructing a throwaway one
  internally, so a real app can supply `FileReplayGuard` and actually get
  that durability, closing `docs/BETA_STATUS.md` item 3.
  **Durability hardened (D-0487):** `FileReplayGuard::check_and_record`
  previously accepted a nonce into memory *before* attempting the durable
  append, so a write failure (disk full, directory gone) still let the
  exchange verify, remembered only in that process's memory -- a
  crash/restart forgot it and the same nonce could be replayed and
  accepted again. Now durably writes first and accepts in memory only on
  success; `verify_presence` checks both parties' results and fails
  closed (`PresenceError::ReplayGuardWriteFailed`) on either failure.
  Separately, `decode_line`'s hex-field parser could panic on a corrupted
  line carrying a non-ASCII multi-byte UTF-8 sequence (byte-index slicing
  landing inside a character); it now validates ASCII hex digits byte-
  wise and never re-slices the original string, so malformed input is
  always a clean rejection, never a crash. A 64 MiB file-size cap now
  guards the eager read `open` performs. See `docs/DECISION_LOG.md`
  D-0487.
  **Hardware classification architecture, engineering remediation only
  (D-0510):** new `mini_presence::evidence_v2` module — `RangingEvidenceV2`
  (technology/security-profile/sidedness/registry-class/session-binding/
  distance-percentile/attack-indicator fields, with deliberately no
  self-reported assurance field), `HardwareCapabilityRegistryV1` (a
  versioned, in-code, capability-class registry, not a device allowlist,
  no online lookup), `PresencePolicyV2` (fixed, non-caller-configurable
  bound constants), and `classify_ranging_evidence` (a pure, deterministic
  function deriving a `PresenceAssuranceV2` level from raw evidence plus
  the registry — never from a caller's own claim). `verify::
  verify_presence_v2` layers on top of the existing, unmodified
  `verify_presence` (every KEL/signature/nonce/replay/software-RTT check
  still applies), additionally rejecting `TransportKind::InProcess`
  unconditionally (stricter than V1's `is_proximity()`, which allows it
  for CI), requiring evidence to be cryptographically bound to the
  specific attestation session, and always recomputing assurance itself.
  This is architecture only, not gate closure or hardware validation —
  see `docs/DECISION_LOG.md` D-0510 for the full honest-limits list
  (no real UWB/Channel-Sounding stack wired in, registry classes
  unvalidated against real devices, no platform shell produces
  `RangingEvidenceV2` yet).
- **doc-only** — `docs/design/credential-taxonomy.md` (D-0089, founder
  review's `credential-separation` finding) names and separates
  `ParticipantCredential`/`HumanEvidence`/`RoleCredential`/
  `ResourceCredential` against mechanisms that already exist above; it
  introduces no new type and states plainly that `UniqueHumanCredential`
  remains unbuilt Phase 2 work.
- **doc-only** — `docs/design/human-evidence-taxonomy-reconciliation.md`
  (D-0303, lane L5 of the privacy/cost-doctrine parallel plan): maps the
  founder research's five confidence classes onto `HumanStatus` without
  adding a rival type — `HumanEvidenceQualified`→`VouchedHuman`,
  `StrongHumanEvidence`→`EvidenceQualifiedHuman`, `ActiveParticipant` and
  `ExternalUniquenessBacked` map to nothing (behavior and external
  provenance are not `HumanStatus` axes). `mini-uniqueness` is otherwise
  unmodified.

## 3. Identity & key custody

- **shipped** — `did-mini`: KEL, pre-rotation, device delegation,
  detached signing, decoder hardening, and now **lost-device/death
  recovery** (`Controller::recover_from_kel`, D-0053) from escrowed
  next-key seeds. Security-audited ([#12](../../issues/12),
  [#13](../../issues/13)): 3 findings fixed
  (threshold-policy rewrite, delegated-acting-as-root, seed scrubbing).
  Logic-complete, hardened, tested.
- **partial / launch-blocking** — KEL freshness & duplicity detection: a
  stale root KEL still accepts a revoked device (audit #12 F4). The
  interim rule (pin highest sn seen per SCID) is now real code —
  `did_mini::FreshnessPins` (D-0088) — not only a documented
  recommendation, closing the case where a verifier has already seen a
  fresher KEL. The harder case — a verifier who has *never* seen the
  fresher log — has an adopted design direction (D-0096, `docs/design/
  kel-witness-receipts-and-duplicity-gossip.md`): KERI-style asynchronous
  witness receipts, threshold witnessed-event certificates, and proof-
  carrying duplicity gossip. **Phase 1 shipped (D-0321):**
  `did_mini::witness` — `WitnessPolicy`, `WitnessReceiptStatement`,
  `WitnessReceipt`, `WitnessedEventCertificate`, canonical encoding,
  signature/threshold verification, real tested code (24 tests). **Phase
  2 shipped (D-0326):** `did_mini::witness_state` — `WitnessJournal`, a
  real in-memory state machine that actually issues receipts for
  observed events (first-seen acceptance, direct-successor verification,
  duplicate idempotence, stale rejection), plus `ControllerDuplicityProof`
  (built from two real controller-signed `Event`s) and
  `WitnessEquivocationProof` (a standalone assemble/verify pair for a
  third party holding two disagreeing receipts from one witness); 15
  tests. **Phase 3's first slice shipped (D-0328):** `did_mini::assurance
  ::assess_kel_assurance` composes `Kel::verify`/`FreshnessPins`/a
  caller-supplied witness certificate into a `KelAssurance` classification
  (`Direct`/`Pinned`/`Witnessed`/`WitnessedRecent`/`DuplicityDetected`) —
  an honest, gradable replacement for one boolean "is this fresh"; 8
  tests. **Phase 3's second slice shipped (D-0329):** `did_mini::
  WitnessJournal::observe_verified` runs the real `Kel::verify` chain
  (self-certifying inception, signature/threshold, pre-rotation,
  chain-digest linkage) over the entire presented KEL before delegating
  to `observe` — a witness accepting events from an untrusted network
  peer no longer has to trust the peer's bare claim that an event is
  chain-valid; `observe` itself is unchanged for callers that establish
  chain validity some other way; 5 tests. **Local duplicity registry
  shipped (D-0330):** `did_mini::DuplicityRegistry` records
  `ControllerDuplicityProof`/`WitnessEquivocationProof` and answers
  `has_known_duplicity(identity, policy)` — a real place to accumulate
  proofs instead of hand-computing `known_duplicity` every call;
  `assess_kel_assurance`'s own signature is unchanged; 4 tests.
  **`mini-forge` bridge shipped (D-0332):** `mini_forge::
  author_assurance` composes the oracle's existing provenance re-check
  (`author_verified`) with `assess_kel_assurance` over the author-root's
  KEL — the first consumer of `KelAssurance` outside `did-mini` itself;
  4 tests. Deliberately **not** wired into `propose`/`approve`/`merge`/
  `resolve_project`'s actual quorum gating, which remains purely
  `author_verified`'s boolean — which governance action (if any) should
  require which minimum assurance level is a founder-facing policy
  call, not decided unilaterally here. **Witness policy binding shipped
  (D-0459):** `Establishment` now carries `witness_threshold` beside its
  witness set, `Kel::declared_witness_policy` reads the policy back from
  the most recent establishment event, and `assess_kel_assurance` takes
  it from there — `WitnessEvidence::policy` is gone, closing the hole
  where a caller-supplied policy let an attacker name their own witnesses
  and earn a forged branch the strongest assurance level.
  `Controller::appoint_witnesses`/`retire_witnesses` are the typed
  declaration ops; every identity predating this keeps its exact bytes
  and SCID, checked against a real `origin/main` build. **Receipt
  collection protocol shipped (Phase 4, D-0464):** `did_mini::
  witness_protocol` — `SubmitEventForWitnessingRequest`/`Response` and
  `FetchWitnessReceiptRequest`/`Response`, canonical wire-encoded, plus
  pure handlers over a `WitnessJournal`; no network yet. Extends
  D-0459's fix to the signing side: the new
  `WitnessJournal::observe_declared` reads the policy from a submitted
  KEL's own history, so the request type carries no policy field a
  forgery could use — 12 tests, including one pinning that the request
  struct has exactly one field. **Persistent witness journal shipped
  (Phase 6, D-0465):** new crate `mini-witness-service`'s
  `PersistentWitnessJournal` gives `WitnessJournal` durable,
  crash-recoverable state — every accepted observation is recorded to
  disk (write-then-`rename`, atomic against a killed process, not a
  power-loss guarantee) before being reported to its own caller, and
  `open`/`open_with_capacity` rebuild exact in-memory state by replaying
  each persisted `(kel, observed_epoch)` through `WitnessJournal::
  observe_declared` unchanged, never a second, less-reviewed restore
  path; bounded by an identity-count quota; 7 tests (D-0481 added one: a
  persistence failure now stages the observation against a journal
  clone and only publishes it after a successful write, so a failed
  persist can no longer leave the in-memory journal believing an
  unwritten observation was accepted — the prior order let a retry see
  `AlreadyAccepted` from memory alone and never attempt to persist
  again). **KEL head gossip
  summaries shipped (Phase 5's first slice, D-0466):** `did_mini::
  gossip`'s `KelHeadSummary` — a compact, unsigned `(identity, sequence,
  event_digest, witness_policy_generation)` claim, buildable from a live
  `Kel` or from a witness's own accepted state — and
  `compare_head_summaries`, a pure function classifying a pair as
  `Agrees`/`Disagreement { at_sequence }`/`Ahead { by }`/`Behind { by }`;
  11 tests. No new evidence-retrieval request type: resolving a
  `Disagreement` or `Ahead` reuses D-0464's existing
  `SubmitEventForWitnessingRequest`/`FetchWitnessReceiptRequest` rather
  than duplicating them. **Phase 5 closed (D-0467):** `mini_sync::
  gossip_summary_carrier` wraps a `KelHeadSummary` as an ordinary
  `mini-objects` object — `GOSSIP_SUMMARY_CARRIER` — so it rides the
  existing MINI/SYNC1 reconciliation protocol with zero new wire
  messages, exactly the design doc's own "piggybacked on existing
  sync... traffic"; `compare_gossip_carrier` decodes an ingested carrier
  and compares it against the receiver's own `KelCache`, the same
  locally-cached "what do I believe" state `mini_sync::Ingest` already
  maintains; not self-certifying like a KEL carrier, so it gets no
  special ingest branch — it flows through the same ordinary
  author-provenance path every object already uses; 11 tests.
  **Witness rotation, Phase 7's §17.2+§17.3 shipped (D-0468, D-0471):**
  `did_mini::witness_rotation`'s `WitnessJournal::certify_policy_transition`
  lets a witness that already holds accepted state for an identity
  certify, under its own *old* retained policy generation, that a
  specific chain-valid direct-successor establishment event legitimately
  changes that identity's witness policy — closing research report
  §17.2's gap, where a compromised controller could otherwise drop every
  honest witness in one unwitnessed, self-signed rotation. No new receipt
  or certificate type: a certification is an ordinary
  `WitnessReceiptStatement` naming the retiring generation, so Phase 1's
  `WitnessedEventCertificate::verify` already does the threshold check
  unchanged; `verify_policy_transition` adds only the independent check
  that the presented event really is a policy change (witness set or
  threshold differs, compared as a set, not list order) rather than
  trusting the certificate's mere existence. `WitnessIdentityState`
  gained an `accepted_policy` field (the *whole* old `WitnessPolicy`, not
  just its generation number) so a witness can know which policy, and
  which witnesses, it is certifying a transition away from; 12 tests.
  **Anti-equivocation state added (D-0481):** `certify_policy_transition`
  now remembers, per predecessor event and retiring generation, which
  successor it already certified — a second, *different* successor
  claimed from the same parent (the shape a compromised controller's
  "ask each old witness separately" attack needs) is refused rather than
  silently signed, while retrying the identical successor stays
  idempotent; 5 new tests. Still in-memory only — a process restart
  forgets prior certifications, reopening the window across a restart;
  persisting this table is named follow-up.
  **§17.3's new-witness readiness threshold now also shipped (D-0471):**
  `verify_witness_rotation` AND-composes that same old-policy check with
  a new-policy one — enough *new* witnesses' own ordinary first receipts
  for the same event, checked via the unchanged
  `WitnessedEventCertificate::verify` against the policy the rotation
  event itself declares. Still no new receipt type: a new witness's first
  `observe`/`observe_declared` call already signs under the new
  generation (D-0459's policy-from-KEL discipline), so Phase 1-4's
  existing machinery already produces exactly the statement §17.3 asks
  for — the only new code is the AND-composition, plus treating a full
  witness-policy retirement (no new witness set to prove readiness for)
  as vacuously satisfying the new-policy half; 6 tests.
  **§17.4's unavailable-witness recovery now also shipped (D-0475),
  closing Phase 7 in full:** `verify_dead_witness_recovery` is the
  deliberately opposite case from §17.2/§17.3 — it works *without* old-
  witness cooperation, so a witness set going permanently dark can never
  hold an identity hostage. The controller itself self-signs a typed
  `WitnessUnavailabilityAttestation` (not a third-party proof — none is
  available by construction) while its *pre-rotation* keys are still
  current, documenting a minimum-length unreachability window for a
  named old witness; the verifier checks that signature against exactly
  that prior key state via `Kel::verify_message_at`, requires a
  caller-set minimum number of *distinct* attested-unreachable witnesses
  (`DeadWitnessRecoveryPolicy`, never hardcoded), and — if the recovery
  installs a successor policy rather than retiring witnessing outright —
  still requires that successor's own readiness certificate exactly as
  §17.3 already does, reusing that check unchanged; full retirement
  needs none, matching §17.3's own vacuous-retirement precedent; 10
  tests. **Not yet real:** no bounded/incremental re-verify
  (`observe_verified`/`observe_declared` re-verify the whole chain from
  inception on every call, not just the new suffix), no fork-proof
  construction for the harder "conflicting descendant" case, no
  recovery-aware handling (every ordinary rotation is treated
  identically), no persistence for `DuplicityRegistry` (in-memory only),
  no automatic evidence-fetch policy (a `Disagreement`/`Ahead` outcome is
  returned, never auto-resolved — a host policy choice), no bounded
  retention/pruning for gossip-summary objects, no dispute-resolution or
  reputation consequence for a controller found to have attested falsely
  under §17.4 (accountability, not unforgeability — stated plainly in
  D-0475), no real call site yet gates an authority decision on a
  `KelAssurance` level, requires old-policy certification before trusting
  a rotation, or feeds real proofs into `DuplicityRegistry`, no network
  transport for Phase 4's protocol messages. Each remaining phase is its
  own later PR, gated behind external review (D-0047) before any
  high-value authority decision may depend on this layer.
- **partial** — post-quantum migration path ([#15](../../issues/15),
  D-0095/D-0322): `mini-crypto::SignatureSuite::MlDsa65` (FIPS 204, wire
  tag `0x02`) is real — `VerifyingKey`/`Signature` parse and verify
  actual ML-DSA-65 material (Phase 1), and `SigningKey::
  generate_ml_dsa_65()`/`sign_ml_dsa_65()` generate and sign with real
  ML-DSA-65 keys in production code (Phase 2), composing the external
  `fips204` crate rather than implementing the lattice math in-house.
  `DEFAULT` stays `Ed25519`, and `did-mini`'s KEL rotation logic is
  untouched — no identity can actually migrate yet; a generated `MlDsa65`
  key is not wired to any identity/authority use anywhere in the
  workspace. See `docs/design/post-quantum-identity-migration.md` for the
  phased plan, and the honest limit found along the way: an all-zero
  ML-DSA-65 "public key" of the correct length parses successfully (FIPS
  204's encoding has no structural validity check the way Ed25519's
  does) but never verifies a real signature. **shipped (D-0353, roadmap
  #231):** `mini-pq-anchor`, a leaf crate (no core crate depends on it)
  that generates a dormant ML-DSA-65 keypair (`provision_anchor`) and
  tracks it in a per-owner `PqAnchorInventory` with a wallet-facing
  `InventorySummary` — pre-provisioning only, never committed to any KEL,
  never attested, never granted authority. Does not persist the secret
  key across a process restart (`mini-crypto`'s Phase 2 has no ML-DSA-65
  storage export/import path yet) and does not make an unanchored
  identity recoverable — PQ recovery Class C (an identity with no
  pre-break anchor cannot be distinguished from an attacker) remains
  exactly as unsolved as before.
- **not started** — device hierarchy beyond current single-tier
  delegation ([#14](../../issues/14)), on-chain pre-rotation anchoring
  (needs the chain).
- **shipped (D-0485)** — 9 signature-bearing wire codecs across
  `mini-chain`, `mini-consensus`, `mini-objects`, `mini-bridge`,
  `mini-private-index`, and `mini-relay` had drifted below `did-mini`'s
  own canonical `MAX_SIGNATURES`(64)/`MAX_SIGNATURE_BYTES`(4096, sized
  for ML-DSA-65's real ~3.3 KiB signatures) bounds: 3 signature-count
  caps were still hardcoded `16`, and 6 signature-byte caps were still
  hardcoded `256` — a prior fix pass (#299/#301) caught most callers by
  constant name but missed differently-named counterparts and never
  caught a byte cap at all. A legitimate 17+-key threshold identity, or
  an identity that migrates to ML-DSA-65 once `did-mini` wires that in,
  would sign a message in memory and then fail to decode its own wire
  encoding. All 9 now reference `did_mini::MAX_SIGNATURES`/
  `MAX_SIGNATURE_BYTES` directly instead of restating a number. 9 new
  regression tests prove the exact fix: 3 build genuine 17-current-key
  `Controller`s and round-trip a real 17-signature vote/attestation/
  proposal past the old count cap; 6 sign with a real ML-DSA-65 key
  (`SigningKey::generate_ml_dsa_65`/`sign_ml_dsa_65`, already-shipped
  Phase 2 above) and round-trip past the old byte cap. See
  `docs/DECISION_LOG.md` D-0485.

## 4. Money & finality

- **shipped (D-0460)** — `mini-chain` gains **validator accountability**,
  closing one of roadmap R8's four named gaps. `verify_finality` answered
  "is this block final?" and nothing else, so a validator signing two
  conflicting precommits at one slot — the exact thing BFT safety assumes
  nobody does — could equivocate on every height forever at no cost and
  leave no record. `EquivocationProof` carries the two conflicting votes;
  anyone checks it (same root, same phase/height/round, different blocks,
  both signatures valid) with no trusted reporter and no adjudication, and
  a third party who was offline throughout can verify the fault years
  later. `EquivocationRegistry` accumulates proofs locally and
  `ValidatorSet::excluding` computes the set without the offender.
  **The sanction is exclusion, never an economic penalty.** Most chains
  slash a stake; Mininet has none, by construction — validator power is
  equal per identity root, never balance-weighted (P1/P2). Inventing a
  deposit would make validator behaviour a function of wealth in exactly
  the direction Directive 16 forbids: rich validators could afford to
  equivocate, poor ones could not afford to validate. There is no amount,
  balance or economic type anywhere in the module, and a test asserts that
  structurally rather than leaving it to review.
  **What it does not do:** nothing *detects* equivocation without vote
  gossip (R8's remaining work — there is no network here); nothing ejects
  automatically, because a protocol that dropped validators the moment
  somebody presented bytes would be one where fabricating a removal is the
  attack, so adopting an exclusion stays a governance action; only
  double-voting is covered, since silence, censorship and invalid proposals
  are not self-proving in the same way; the registry is local, so consensus
  on who has been proven faulty is a governance question; and re-admission
  is undecided. 13 tests, most of them about accusations that must fail.

- **shipped (D-0463)** — `mini-consensus` gains a **validator-authenticated
  bearer handshake**, closing R8's last remaining named gap.
  `validator_channel::ValidatorHandshakeAttestation` lets a validator device
  sign `mini_bearer::Channel::channel_binding` with an already-delegated,
  `VOTE`-capable key, so a caller can learn which validator is on the other
  end of an already-established channel; `verify_validator_handshake`
  rejects a mismatched binding (so an attestation captured on one channel
  can never be replayed on another), a mismatched claimed root/device, or a
  device that isn't currently a `VOTE`-capable delegate. The same
  construction `mini-presence` already uses for device co-presence — no new
  cryptography, no new capability bit. **What it does not do:** it is
  opt-in and not wired into `net::TcpMesh`, whose links stay anonymous by
  their own existing design (consensus messages already self-identify at
  the payload level); it proves which identity is on a link, not that the
  identity behaves once authenticated; and it carries no revocation check
  beyond the KEL a caller already holds, the same limit `verify_vote`
  already has. 10 tests, including a real-socket end-to-end pass and a
  raw-ciphertext regression proving an attestation never crosses the wire
  unencrypted.
  **Membership check added (D-0489):** `verify_validator_handshake`/
  `recv_validator_handshake` checked delegation and `VOTE` capability but
  never that the root was actually a member of any particular validator
  set (F-14) — a real, validly-signed attestation from a never-admitted
  or since-removed root passed every prior check. Both functions now
  require a caller-supplied `mini_chain::ValidatorSet` and check
  membership as a distinct step (new `ConsensusError::
  ValidatorHandshakeNotAMember`). `discovery.rs`'s separate PEX adapter
  needed no change — its own docs already correctly disclaim being
  anything more than an unauthenticated hint. See
  `docs/DECISION_LOG.md` D-0489.
- **shipped (D-0462)** — `mini-consensus` gains **peer discovery over a real
  socket**, closing a second of roadmap R8's named gaps. `mini-net::pex`
  already had the request/response peer-exchange logic (`PexMessage`,
  `RoutingTable`, `AddressBook`) fully tested without ever touching a
  socket; `discovery::pex_over_tcp`/`serve_pex_over_tcp` carry it over the
  same anonymous, forward-secret `mini_bearer::Channel` handshake
  `catch_up_over_tcp`/`state_sync_over_tcp` already use, so a node can ask
  one already-known peer for others it knows and grow a real address book
  with no directory server. **What it does not do:** it is not wired into
  `TcpMesh::establish` — that constructor's deadlock-free dial/accept
  convention still needs one consistent, fully-resolved address list every
  node agrees on up front, so turning a discovered book into a mesh
  topology stays a host decision; a `PexMessage::Response` remains an
  unauthenticated hint exactly as `mini-net::pex` already documented, this
  only adds a real encrypted transport underneath it; and the address
  recorded for a requester is the connection's observed source address, so
  a peer dialing from an ephemeral port rather than its own listener is not
  correctly discovered — `mini-net::pex`'s own already-named limitation,
  not a new one. 5 tests, including a raw-socket regression proving a
  request never crosses the wire unencrypted.

- **prototype, opt-in scan hint** — `mini-value` exposes domain-separated
  BLAKE3 stealth view tags and tagged recognition. DH computation remains
  necessary; tag mismatches skip the subsequent address multiplication.
  Existing wire formats and wallets are unchanged. Matching hints still
  require full address verification; authenticated hint transport and
  unfiltered recovery scanning remain integration work. See
  `docs/design/roadmap-review-implementation.md` and `mini-value/tests/view_tags.rs`.
- **prototype** — `mini-value`: stealth addresses, linkable ring
  signatures, Bulletproofs confidential amounts (D-0036/D-0040). Real,
  tested, founder-reviewed, **pending external audit** — see `docs/
  audits/issue-8-constitutional-audit.md`'s A1 row. D-0447 added three
  things it lacked: `RangeProof::to_bytes`/`from_bytes` (a range proof
  previously had no serialization at all, so a confidential amount could
  never cross a wire and the whole `ConfidentialAmountScheme` was
  single-process), `derive_output_with_secret`/`recover_shared_secret`
  returning the stealth shared point the derivation already computes and
  discarded, and a fail-closed `MininetRingSignature::verifier()` so
  verifying no longer requires inventing a secret key.
  **Canonical wire decoding (D-0509, Gate #72 F72-01/F72-04):** an
  anonymous external report found that every signature/proof verification
  boundary (`mlsag.rs`, `ring_impl.rs`, `stealth_impl.rs`,
  `confidential_impl.rs`, `bp_range.rs`, `bp_ipa.rs`) decoded wire-supplied
  scalars via `Scalar::from_bytes_mod_order`, which silently accepts any
  of the ~1-in-16 non-canonical byte encodings of a given field element
  instead of rejecting them — real malleability, independently confirmed
  against the code. New shared module `mini_value::canonical` fixes it
  (`Scalar::from_canonical_bytes` at every such site) and additionally
  rejects the identity point at every semantic point role the audit names
  (one-time output keys, key images, commitments). Fixing the decoder
  exposed that `mini-private-payment`'s blinding-factor generation used
  raw `mini_crypto::random_32()` bytes directly as scalar encodings
  (correct only under the old, lenient decoder) — new
  `mini_value::random_scalar_bytes()` does the missing reduction at
  generation time instead. 108 `mini-value` unit tests (2 new, proving
  the fix concretely: a hand-constructed non-canonical re-encoding that
  the old decoder accepted and the new one rejects, plus an identity key
  image rejection), all downstream crate tests, `cargo fmt`/`clippy`
  clean.
- **prototype, not integrated (D-0447)** — `mini-private-payment`: the
  shielded settlement path, and the composition that was missing.
  `mini-value` had all three privacy primitives; **nothing composed them
  into a payment**, so every payment this tree can make went through
  `mini_settlement::PaymentClaim` with a stable payer key, a stable payee
  address, a cleartext amount, and a per-payer `sequence` counter — a
  complete public transaction graph, with `sequence` alone handing over
  each payer's ordered history. `PrivatePaymentClaim` replaces the payee
  with a fresh stealth output, the amount with a Pedersen commitment plus
  range proof, the payer with a ring signature over a canonical anonymity
  set, and drops `sequence` entirely; the ring signature's key image
  becomes the double-spend conflict key. A `SealedMemo` carries the
  payment's purpose AEAD-sealed to the recipient, so paying for a specific
  post does not publish the engagement graph `Store::note_view` already
  refuses to record (PR2). Reconciliation returns `mini-settlement`'s own
  `SettlementState`, so M1/M2/M3 hold unchanged: no function combines two
  claims, `is_final()` is true only for `Finalized`, and conflicts resolve
  by canonical ordering rather than arrival order or amount.
  **What it does not do:** the key image is linkable by design (two spends
  of one output are linkable to each other — the standard CryptoNote
  trade-off, and why the crate never says "unlinkable" unqualified);
  network-level privacy belongs to `mini-relay`; and no
  chain-backed `PrivateLedgerView` exists, so nothing reaches `Finalized`
  in production. `MIN_RING_SIZE = 8` is a legible floor, not a figure from
  any traffic analysis. (D-0449 raised it to 16; D-0455 added fees, change
  and value conservation — see the entries below.) Three prototype constructions compose into one
  object and the composition needs external review as much as the pieces —
  D-0047/#72 gates all of it. 51 tests (38 adversarial, 7 end-to-end
  vertical, 6 golden wire vectors), every payment running through the real
  primitives. `tests/unity.rs` runs publish → view → pay → reconcile with a
  real `mini-social` post in a real `mini-store`. Deliberately **not**
  wired into `mini-contribution` or `mini-engagement` yet: doing so before
  the fee and change model exist would ship a half-private path that looks
  finished. See `docs/design/private-payment-path.md`.
- **shipped (D-0455)** — the shielded path proves **value conservation**,
  and closes roadmap R4. D-0447 hid amounts and never checked them: a
  range proof says only "this is a number in `[0, 2^64)`", and with one
  input, one output and no equation relating them, a payer could commit to
  any amount at all, prove it in range, and no verifier had anything to
  fail. Hiding a number nobody checks is not privacy — it is minting, with
  the privacy as the thing that stops anyone noticing, and every value
  invariant here, M1 above all, was resting on it. A claim now spends up to
  `MAX_INPUTS = 16` outputs and creates up to `MAX_OUTPUTS = 16`, and
  proves `Σ inputs = Σ outputs + fee` without opening a single amount, via
  the standard RingCT construction (Noether/Mackenzie — published,
  peer-reviewed, deployed for years; implemented in-house per D-0063, not
  invented). New `mini_value::mlsag` is a **two-column** MLSAG: column 0
  proves the signer holds a ring member's one-time key and carries the key
  image; column 1 proves a re-blinded **pseudo-output commitment** hides
  that same member's value. Pseudo-outputs exist because putting a spent
  output's own commitment in the balance sum would publish which ring
  member was real — the check meant to make amounts safe would have
  destroyed the anonymity. Column 1 deliberately carries **no** key image:
  one would be deterministic in the blinding difference, linking two spends
  that happened to share one, for nothing. Range proofs are checked before
  the sum, since a "negative" output would otherwise balance the equation
  while minting value. **Change is not a field** — it is an output paying
  yourself, built by the same code path, so nothing on the wire says which
  output was the payment. The commitment opening (amount + blinding factor)
  travels in the sealed memo, so receiving a payment and being able to
  spend it are the same event. Claim format is **v2**; v1 claims do not
  decode, because a v1 claim proved no balance.
  **What it does not do:** the fee is **public** (a verifier must be able
  to check the fee charged is the fee declared), and so are a claim's input
  and output counts — each is a fingerprint, and an unusual shape narrows
  which claims could be yours. Spending several outputs in one claim says
  they share an owner, without saying who. What a fee *should be*, and who
  collects it, is an economics decision this makes possible and does not
  make; no output-selection or consolidation policy exists either.
  `MAX_MEMO_BYTES` drops from 252 to 212 because the note now carries the
  opening (the padded memo size is unchanged, so no anonymity set splits).
  The construction is standard; **this implementation of it is unaudited**
  and stays gated behind D-0047/#72 — a conservation bug does not fail
  loudly, it produces payments that balance to a verifier and mint value in
  fact. 112 tests in the crate, including `tests/conservation.rs` (13) with
  `a_recipient_can_spend_what_they_received`, which receives a payment,
  opens its note, and spends it onward with no side channel.
- **shipped (D-0457)** — the shielded path **settles against a real
  chain**, closing roadmap R5. Before this, `PrivateLedgerView` had exactly
  one implementation — a test double that finalized whatever it was told to
  — so no private payment could reach `Finalized` on anything but its
  say-so, the gap D-0061 closed for the transparent path and left open here.
  `mini-execution` now finalizes shielded spends as **opaque**
  `NullifierRecord { key_image, claim_digest }` facts, under the transparent
  path's own first-wins/M3 discipline, and `mini-private-payment`'s
  `ChainBackedPrivateLedger` adapts any key-image lookup into a
  `PrivateLedgerView`. **The two crates deliberately do not depend on each
  other.** `mini-private-payment` reaches `mini-value` and `mini-execution`
  reaches `mini-chain`; that edge would have been the first path in this tree
  from a value crate to the crate that counts votes (P1, Directive 16), so
  the halves meet through `(Vec<u8>, [u8; 32])` and nothing else. The wall
  forced the better design: validators never verify a Bulletproof or an MLSAG
  to make progress, and a chain that cannot read a payment's contents cannot
  be made to treat some payments differently. Records are grouped by claim
  and applied **all-or-nothing** — a claim spending `{X, Y}` where `Y` is
  taken gets neither, because recording `X` alone would finalize half a
  double-spend and burn `X` under a claim no verifier accepts. Snapshot
  format v2, state commitment v4, body hash v3; a v1 snapshot deliberately
  does not decode, since a state restored without its nullifiers would
  replay every private payment the chain had ever seen.
  **What it does not do by default:** the chain finalizes a key image **on a
  proposer's say-so** unless a validator configures otherwise (see D-0474
  immediately below) — the *ordering* was real from this decision on; the
  *contents* half needed a validity rule the chain can check, which was
  roadmap R8's last open item. Nothing builds a block body's nullifier list
  from live traffic either, because nothing has live traffic. 21 tests
  across both sides, including a pair that assert the same finalized map
  from opposite sides of the wall — no compiler can check that agreement,
  so two tests do.
- **shipped (D-0474)** — **the shielded-spend validity rule**, closing
  roadmap R8's last remaining item and the audit pack's (PR #321) most-cited
  gap. `mini_execution::ClaimVerifier` is a new, caller-injected trait —
  still opaque to this crate, operating only on `NullifierRecord` and raw
  bytes it already exposes — that lets a validator's own process refuse to
  prevote, build, or commit a block whose shielded spends it cannot
  independently verify. New sibling functions
  `apply_block_with_verifier`/`apply_finalized_block_with_verifier` take an
  `Option<&dyn ClaimVerifier>` (`None` reproducing the pre-D-0474 behavior
  exactly, so `apply_block`/`apply_finalized_block` and every existing
  caller are unaffected); `mini_consensus::ConsensusNode` gained an optional
  `claim_verifier` field via a new `with_claim_verifier` builder, threaded
  into `validate_proposal`/`build_proposal`/`commit` — deliberately **not**
  into state-sync/catch-up, which already trusts an already-formed quorum
  certificate for historical blocks rather than re-deriving local agreement
  on claims predating this node's own participation.
  New crate `mini-shielded-verify` composes `ClaimVerifier` with
  `mini_private_payment::verify`: `ClaimEvidencePool` (a local,
  non-canonical claim-bytes store keyed by each claim's own transcript
  digest — never part of the canonical block body or wire protocol) plus
  `ShieldedClaimVerifier` (decodes, verifies, and confirms the result's key
  images/digest exactly match what it's being asked to vouch for). Kept in
  its own crate specifically so `mini-execution`/`mini-consensus`/
  `mini-chain` never gain a dependency on `mini-private-payment`/
  `mini-value` — the wall holds exactly as before.
  Proven at every layer: state-level gating, a chain-level test where an
  unverifiable claim produces a `StateRootMismatch` a validator with a
  configured verifier correctly refuses, a consensus-level test where the
  same scenario produces a real `nil` prevote (never silently dropped, the
  same treatment an invalid timestamp already gets), and — in
  `mini-shielded-verify`'s own tests — a genuine claim built with real
  stealth derivation, a real MLSAG spend proof, and a real Bulletproof
  range proof, verified end to end, plus a tampered claim correctly
  rejected under its own resulting digest.
  **What this does not close, stated plainly:** no claim-evidence gossip
  protocol — how full claim bytes actually reach a validator (a dedicated
  topic, a request/response protocol, an existing mempool) is not this
  crate's job, only the shape a validator's own evidence-gathering
  component must fill. No pruning/eviction policy for the evidence pool. No
  accountability/measurement layer — roadmap R8 asks for a validator set
  that "verifies claims and is measured for it"; this ships the
  verification, not a trail recording *which* validators ran it (an
  evidence structure analogous to `mini-consensus::evidence`'s
  equivocation proofs remains unbuilt). The succinct-proof alternative
  direction R8 also named remains entirely unbuilt — this commits to one of
  R8's two named options, not both. Still gated behind D-0047/#72 before
  any of this carries real value.
- **shipped (D-0458)** — **amount disclosure**, closing roadmap R6. D-0451
  made an account's income enumerable and left it un-addable: a view key
  recognizes a stealth output, it does not open a Pedersen commitment, so an
  auditor could list treasury disbursements and not total them. An account
  can now publish `AmountDisclosure` openings — `(amount, blinding)` for
  chosen outputs — and anyone recomputes the commitment to check them.
  Commitments are binding, so an opening that verifies **is** the amount; no
  new cryptography. `audit_amounts` returns `AuditedIncome`, **not a
  number**: the opened total sits beside the count of recognized payments
  left unopened, and `is_complete()` is the only thing that licenses reading
  the first as a total. That is the whole point — a discloser chooses what to
  open and no cryptography can force the choice, so a bare sum would quietly
  mean "the part they decided to show". Recognition comes from the view key,
  so the auditor learns the payment count from cryptography rather than the
  discloser's cooperation, which is what makes a withheld opening a hole with
  a number on it. A published-but-invalid opening counts as unopened, because
  "withheld" and "does not verify" are the same fact to an auditor.
  **What it does not do:** prove completeness in the direction that matters —
  a disclosure covers one account and nothing shows it is the only one its
  holder controls. It exposes what a specific **sender** paid, and they were
  never asked; the typed `AcknowledgedAmountDisclosure` names that rather
  than burying it, but a phrase is friction, not consent. And it is still
  income only: a view key shows nothing an account spent, so no disclosure
  here produces a balance.
- **shipped (D-0449)** — decoy selection is a protocol rule, not a wallet
  setting. `PaymentRequest` no longer carries a `ring`: it carries a
  `ring_size`, an index into the caller's **local** `OutputSet`, and fresh
  per-payment entropy, and `build` picks the members itself via
  `select_ring`. Two failures made this non-optional. The obvious one is
  that bad decoys silently break the payment using them — fifteen visibly
  long-spent members hide nobody and every signature check still passes.
  The worse one is that *different* decoys break payments that are fine:
  wallets sampling differently let an observer identify **which wallet**
  made a payment from its ring's shape, which harms users of the better
  wallet too, since the smaller population is the more identifiable.
  Sampling is recency-weighted over a frozen `AGE_WEIGHTS` table (uniform
  selection is known-broken — real spends skew recent, so the newest ring
  member is the real one with high probability) and is **integer-only**,
  because a rule computed in `f64` is a rule two platforms can disagree
  about, which is the same fingerprinting harm through a numerical back
  door. `MIN_RING_SIZE` is now **16**, explicitly Tier T, over a frozen
  `ABSOLUTE_MIN_RING_SIZE = 8` enforced at compile time — a future
  performance argument for smaller rings should be a constitutional
  conversation, not a patch.
  **No mixer, and no asking anyone.** A mixer is a service, so a
  coordinator, a pool, and something seizable (Directive 2) — and
  unnecessary, because the ring signature already *is* the mixing, done
  locally with nothing to shut down. Decoys cannot be fetched either: a
  peer that serves them learns your ring, and your ring contains your real
  output.
  **What it does not do:** this *reduces* the statistical attacks on ring
  anonymity, it does not eliminate them. `AGE_WEIGHTS` is a legible shape,
  not a distribution fitted to measured traffic, because none exists yet.
  A wallet can still deliberately build a poor ring — that harms only its
  own user, but it means "enforced" describes the default path rather than
  an unforgeable constraint. Holding a local output set is a real burden on
  weak devices. The golden vectors were decoupled from `MIN_RING_SIZE` in
  the same change: they had been built from the constant, so raising it
  moved the digests and cried "wire format changed" when nothing had.
- **shipped (D-0451)** — auditability is a disclosure a party makes about
  itself, never a property of the payment format. The tempting alternative
  was to keep the transparent `mini_settlement::PaymentClaim` alongside the
  private path for payments that must be checkable — treasury disbursements
  above all. That is a trap: **if both formats exist, choosing the private
  one is itself a signal**, so every private payment carries an implicit
  "why did this person need privacy?" and privacy that must be opted into is
  privacy for nobody. It is D-0449's argument with the volume up — there a
  per-wallet decoy policy had to be *inferred* from ring shape; a format
  choice is on the wire for everyone. So nothing is public by default and an
  account that wants to be auditable publishes its view key
  (`ViewKeyDisclosure`); anyone can then `audit` its income, and the
  treasury is answerable without a single counterparty being exposed who did
  not choose it. `audit` is literally `scan` returning literally
  `ScanOutcome`, because disclosure grants the public the holder's *reading*
  ability and not one capability more; a richer audit-only result type would
  have been the first step toward "audited" meaning "more exposed than the
  owner". Creating a disclosure takes a typed
  `AcknowledgedIrreversibleDisclosure` — a phrase written out verbatim, the
  `OwnerApproval` discipline applied to an authority that destroys privacy
  rather than moves money — because publishing a view key is retroactive
  (it decrypts payments received *before* it), irrevocable, and exposes
  memos written by senders who were never asked.
  **What it does not do:** an audit sees **income only** — a view key
  cannot show what an account spent. **Amounts stay hidden**: a Pedersen
  commitment is not opened by a view key, so an audit sees which payments
  arrived and what they were for, never how much they were worth, which is
  a real gap between this and what most people hear in "audit". It proves
  **nothing about completeness** — no cryptography can show a disclosed
  account is the only one its holder controls. Anyone can pay a published
  address, so a non-empty `ScanOutcome::unreadable` is not evidence the
  discloser hid anything. And the transparent path in `mini-contribution`,
  `mini-engagement`, `mini-bounty`, `mini-execution` and `mini-chain` is
  **not removed** — only the prerequisite for removing it now exists.
  Along the way this fixed a live availability defect in D-0447's merged
  `scan`, which returned `Result` and propagated one claim's memo failure:
  since an account's public keys are published, **any** stranger could pay
  it with a memo sealed under a key it cannot derive — a claim that
  verifies, is recognized, and does not open — and one of those blanked
  every payment the wallet had ever received. `scan` is now total.
  14 disclosure tests plus 2 scan-resilience tests.
- **prototype** — `mini-treasury`: FROST threshold signing (D-0041), live
  multi-process demo, real distributed key generation and committee
  resharing (D-0060, closes D-0048's DKG gap — Pedersen DKG with a
  complaint/rebuttal exclusion mechanism, plus `ReshareFromPreviousEpoch`).
  `trusted_dealer_keygen` remains, gated behind `AcknowledgedPrototypeOnly`,
  for tests/demos only. Both DKG and resharing require
  `AcknowledgedUnauditedDkg`; neither is externally audited yet — see
  `docs/gates/dkg-audit-scope.md` before treating this as production-viable
  at any value level.
  **FROST signing hardened (D-0480):** `round2_sign` now consumes
  `SigningNonces` by value (a second use is a compile error, not a
  documented honest limit) and verifies the nonces derive the published
  round-1 commitment; `verify_signature_share`/`aggregate` return typed
  errors instead of panicking on a real group member absent from the
  current signing round or an equal-sized substituted participant set;
  `Signature::from_bytes` canonically decodes its response scalar instead
  of reducing mod the group order, closing a decoder-aliasing hole where
  two different byte strings could decode to the same signature. Fixes
  API-level hazards only — the crate's overall D-0047/#72 gate and the
  trusted-dealer-only prototype status are unchanged.
  **Index-0 DKG vulnerability fixed (D-0506):** an anonymous external
  Gate #93 report identified that `dkg_generate_round2_shares` and
  `dkg_resolve`'s complaint resolution both evaluated a Feldman/Shamir
  polynomial at a caller-supplied index/`accuser` with no check that it
  was nonzero — index `0` is the polynomial's constant term, the actual
  secret. Independently verified against the real code (accurate), then
  fixed with a boundary check at each call site plus two regression
  tests; all 71 `mini-treasury` tests and clippy stay clean.
  **New crate `mini-custody` (D-0507, unaudited):** rather than keep
  hardening `frost_dkg.rs`'s hand-rolled complaint/rebuttal mechanism
  finding by finding, `mini-custody` wraps `frost_ristretto255::keys::dkg`
  (NCC-Group-audited; pinned `=3.0.0`) with the ceremony scaffolding no
  DKG library provides on its own: a signed immutable session manifest,
  an 11-of-11 manifest-acceptance barrier, a Round-1 consistent-broadcast
  root every participant must acknowledge identically before Round 2
  starts, `mini_bearer::Channel`-bound encrypted Round-2 transport with
  signed channel-binding assertions, abort-and-restart-only failure
  handling (deliberately no complaint/rebuttal path), Argon2id-wrapped
  share storage, and a fresh-key-per-rotation rule (same-key resharing is
  rejected — old shares stay mathematically valid under it). 30 unit
  tests plus an 11-party end-to-end integration test that drives all
  seven DKG phases and then produces and verifies a real 7-of-11 FROST
  signature over the resulting group key.
  **`frost_dkg`/`frost_reshare` gated off `mini_treasury`'s default
  public API (D-0508):** the hand-rolled DKG functions
  (`dkg_round1`/`dkg_generate_round2_shares`/`dkg_resolve`/
  `dkg_finalize`/`AcknowledgedUnauditedDkg`/…, `reshare_round1`/
  `reshare_finalize`/…) now require the `legacy-hand-rolled-dkg` Cargo
  feature (default: off) to be visible from outside the crate; their own
  internal test coverage keeps building/running unconditionally either
  way. No real external caller existed to break (checked directly:
  `mini-airdrop`/`mini-airdrop-treasury` only mention `frost_sign`/
  `frost_dkg` in doc comments, never call them). **Still not wired up:**
  nothing yet constructs `mini_treasury`'s own `KeyPackage`/
  `PublicKeyPackage` from a completed `mini-custody` ceremony — those
  types are `mini_treasury`'s own hand-rolled ones over
  `curve25519-dalek`, not `frost_ristretto255`'s, so real interop needs
  the Gate #72 signing-math migration (F72-14/17, unstarted) first; and
  **not externally audited** — an anonymous, unattributed report does
  not establish that, and does not close Gate #93 either way (D-0047).
  See D-0506/D-0507/D-0508 for the full, explicit list of what remains
  undone, and the companion "Gate #72" report's
  `mini-value`/`mini-bounty`/`mini-settlement` recommendations
  (canonical scalar/point decoding, `frost_ristretto255` signing,
  vendored `bulletproofs`, `PrivatePaymentV3` wire format, calibrated
  decoy distribution), which remain entirely unimplemented.
- **policy kernel implemented; integration and external review open
  (proposed D-0413); contribution/bridge-issuance mechanism deferred at
  genesis (D-0542, Gate #96 legal review, pending counsel signature)** —
  the treasury economic model (D-0073,
  `docs/design/treasury-economic-model.md`: XRPL/XMR bridge split,
  contribution epochs, oracle/vesting/issuance-ceiling mechanism) and the
  long-term issuance/anti-whale model (D-0074, `docs/design/
  inflation-and-whale-resistance.md`: 3%/2%/0.75%/0.25% envelope, formal
  anti-whale governance-input wall) now have a checked integer-only
  implementation in `mini-economy`: epoch caps, equal per-human grants,
  vesting metadata, expiring unused capacity, and deterministic
  non-privileged genesis manifests. `mini-econ-sim` corrects the old Python
  harness's holdings-proportional Human Share error with a cohort model and a
  reproducible 200-year run. Existing `u64` micro-MINI payment claims remain
  wire-unchanged; `u128` is accounting headroom only. Neither crate mints,
  chooses humans, validates service evidence, verifies bridge receipts,
  enforces vesting on chain, or authorizes production genesis. The wider
  shock matrix and independent mechanism-design review remain launch gates.
  §9's cellular custody design states explicitly
  (D-0089, founder review's `custody-separation` finding) that a
  bridge-specific vault's signer committee and the general treasury's
  signer committee are always disjoint sets — no individual holds a seat
  on both; this was already implied by the cellular design, not a new
  rule.
- **proposed chain accounting (D-0414, roadmap #48)** —
  `mini-economy::MonetaryLedger` and `mini-execution` now compose one
  aggregate Human Share snapshot transition into finalized state. Epochs are
  sequential, bound to computed opening circulating supply, limited to one
  per block, fully reconstructed under D-0074, and vested against cumulative
  finalized policy-epoch duration rather than untrusted wall/proposer time.
  Human identities are not enumerated in the block. This is supply and
  vesting accounting only: private membership/nullifier claims, balances,
  debit/credit and insufficient-funds enforcement, service/treasury evidence
  authorization, and production epoch timing remain unbuilt. P4 therefore
  remains partial.
- **proposed transparent balance execution (D-0415, stacked on #272;
  payment portion of roadmap #61)** — `mini-execution` can start from an
  exact explicit genesis allocation and makes a finalized, affordable
  `PaymentClaim` debit payer and credit payee. Insufficient funds do not
  finalize or consume sequence; canonical block order resolves aggregate
  overspend; state commitments include sorted balances; every accepted state
  enforces `balances + unallocated circulating = monetary circulating`.
  Claims now sign an exact settlement-network ID, consensus wire v2 carries
  it, and execution rejects cross-deployment replay. Canonical rejection
  outcomes let reconciliation report wrong-network, unsupported-payee,
  stale-sequence, and insufficient-funds failures immediately.
  This is deliberately transparent Tier 0: no confidential transaction,
  private Human Share claim, production genesis, fees/mempool, bounded
  rejection-proof pruning, or marketplace object is claimed.
- **proposed bounded payment admission (D-0416, follows merged #273;
  payment portion of roadmap #61)** — `PaymentClaim` has a standalone,
  bounded canonical wire frame and `mini-execution::PaymentAdmissionPool`
  provides local signature/network/payee/expiry preflight, duplicate and
  conflict refusal, aggregate balance reservation, count/byte/per-payer
  limits, deterministic proposal candidates, and post-finality revalidation.
  This is not a network mempool, fee mechanism, inclusion guarantee,
  persistent queue, or canonical reservation.
- **prototype** — `mini-settlement` (D-0055, closes roadmap #41): the M1/M2/M3
  offline settlement protocol is real, tested code — signed
  `PaymentClaim`s, the `SettlementState` wallet vocabulary
  (pending/accepted/finalized as distinct types), local conflict detection
  (`ClaimWatcher`), and canonical reconciliation (`reconcile`) proving
  exactly one of two conflicting claims ever finalizes. `mini-reward`'s
  accrual bookkeeping remains ordinary, non-spendable value, unaffected by
  and separate from this crate.
- **prototype** — `mini-execution` (D-0061, closes roadmap #40): a real,
  chain-backed `CanonicalLedgerView` — `LedgerChain` only ever advances
  settlement state behind a verified `mini_chain::QuorumCertificate`, never
  speculatively. Closes `mini-settlement`'s own named gap: two independent
  `LedgerChain`s fed the same finalized blocks are proven (not just
  argued) to converge to bit-identical state (Directive 4), and a
  double-spend across two competing block proposals is proven to resolve
  to exactly one finalized winner end to end. Deliberately still not a
  networked chain — no proposer rotation, no vote gossip — that remains
  roadmap #36-#45's job; this crate answers "given a finalized block, what
  changed" precisely, not "how do nodes agree on the next block."
- **shipped** — consensus edge-case attack review (D-0085/D-0087, closes
  roadmap #44): `LedgerChain::apply_finalized_block` and `mini-consensus`'s
  `validate_proposal` now require `timestamp_ms` to equal the block's own
  height exactly — deterministic logical time, tightened from an initial
  monotonicity-only bound after noting a merely-increasing value could
  still evade it; `mini_chain::Vote`'s signed transcript gained a
  domain-separation tag it was the one signed-transcript type in this
  workspace missing; `mini_value::fee::PriceHistory` and
  `fee_in_micro_mini` both reject a governed price of zero, and
  `fee_in_micro_mini` now rejects (rather than silently truncates) a fee
  quote too large for `u64`. All hardening within already-decided
  constructions — see `docs/THREAT_MODEL.md` §2 for the honest
  status/limits of each (a real wall-clock consensus protocol and a price
  rate-limit bound remain explicit, undecided follow-up, not silently
  claimed as done).

## 5. Updates & forks

- **shipped** — `mini-update::AdoptionState` (local adoption state
  machine, no forced update, no kill path) over `mini-forge`'s release
  registry: timelocked, independently-attested `RELEASE` objects
  (`mini_forge::release`/`verify_governed_release`), plus, as of D-0070
  (self-hosted forge spine Batch 3), four additional layered gates —
  rollback protection (`Version`, `check_no_rollback`), a release
  transparency log (`list_releases`, `detect_equivocation` for
  same-version/different-digest equivocation), a device-local freshness/
  staleness bound (`FreshnessPolicy`, refuses adoption on too-stale a
  synced view before any governance check runs), and an optional
  independent build-provenance quorum (`ProvenancePolicy` +
  `AdoptionState::evaluate_with_provenance`, wiring
  `mini-provenance::independent_agreement` as a second, independently-
  computed distinct-identity-root count alongside the existing
  attestation quorum). 25 tests across `mini-forge`/`mini-update` combined
  cover every new gate's rejection and passing paths.
- **shipped** — `mini-installer` (D-0071, self-hosted forge spine Batch 4):
  real local staging (`mini_media::assemble` against the actual store,
  independent digest re-verification), preflight (re-verifies staged bytes
  on disk immediately before activation), owner-approved atomic activation
  (`OwnerApproval` is a typed request naming the exact release id, never a
  generic "approve"; activation is a real `symlink`/`rename` swap), a
  caller-supplied health check, and automatic rollback on a failed check
  (clearing `current` entirely rather than leaving it on known-unhealthy
  software if there was nothing to fall back to), and, since D-0076, a
  persisted, hash-chained, independently-verifiable event log alongside
  the in-process type-state pipeline (`verify_install_event_log`; the log
  is evidence of what happened, never permission for anything to happen).
  Unix-only; no process supervision; no real package-manager/OS
  integration -- honest limits stated in the crate's own docs. 17
  adversarial/integration tests against real files on real disk. Since
  D-0318, the crate compiles on every platform (the one Unix-specific
  symlink call is `#[cfg(unix)]`-gated with a runtime `Unsupported`
  error elsewhere) even though activation itself is still Unix-only --
  non-Unix hosts can now build and test the rest of the workspace.
- **partial** — `mini-bootstrap` (genesis/capsule protocol logic) is
  shipped, and now proven live over real TCP (D-0062, closes #23, see §8);
  real BLE/Wi-Fi radio adapters remain not started (need phone hardware).
- **not started** — the emergency-update-path question
  ([#53](../../issues/53)) and fork-legitimacy criteria (F1,
  `docs/INVARIANTS.md` §5) beyond the frozen statement of the requirement
  itself; wiring `mini-installer` into an actual running system (service
  restart, binary-on-`PATH` swap, etc. -- that integration is deliberately
  the caller's job, layered on top of this crate's atomic pointer flip).

## 6. Privacy

- **shipped** — `mini-bearer::Channel` (anonymous, forward-secret,
  handshake carries no identity); `mini-store`'s seed-on-view policy
  gating.
- **shipped** — `mini-privacy-policy` (D-0094): the founder research's
  "cost doctrine" turned into typed vocabulary —
  `ProtectionProperty`/`Mechanism`/`ResidualFloor` (the five floors F1-F5
  no spend removes) — plus a Tier 0-3 (Direct/Relayed/Mixed/Burst)
  `PrivacyRequest`/`AchievedPrivacy` policy object with a hand-rolled wire
  codec. Pure policy data only — **no relay, mix, or erasure-replication
  mechanism exists yet for any tier above Direct**; `expected_cost`
  reproduces the research document's own estimates, not a benchmark.
  Founder research: `docs/research/MININET_RESEARCH_V2_20260713.md`;
  phase sequencing: `docs/research/PARALLEL_CONTRIBUTOR_PROGRAM_20260713.md`.
- **not started** — mix network live implementation (`MN-205`, blocked on
  the D-0047-class external-review gate); the storage fabric's P6
  guarantees (no forced replication, no compelled decryption) also have
  no owning subsystem yet.
- **shipped** — lane L1, `ObjectEnvelope` v2 + capability/pseudonym
  primitives (D-0304, `crates/mini-objects`): `ObjectEnvelopeV2` moves
  everything a v1 `Object` exposes in cleartext (type, author root,
  author device, timestamp, sequence, links, signatures) inside
  AEAD-authenticated ciphertext (`PrivateObject`) behind a deliberately
  opaque outer envelope (version tag, AEAD suite, random opaque route,
  coarse retention class, nonce, ciphertext — all bound as AEAD
  associated data). `CapabilityGrant` provides five independent, closed,
  non-delegable rights (`Read`/`Append`/`Reply`/`Moderate`/`Administer`)
  bound to a holder-controlled scoped pseudonym and an unguessable token.
  `derive_scoped_pseudonym` reuses `did-mini`'s existing SPEC-01 §10
  `Controller::incept_pairwise_pseudonym` with purpose+scope domain
  separation — no new HKDF call site. v1's `Object`/`Payload` wire format
  is byte-for-byte unchanged; 39 new tests, all pre-existing v1 tests
  still pass. **Not solved here**: key distribution (accepts an
  already-established key), traffic-analysis resistance, deterministic
  route-tag lookup, capability revocation — see D-0304's Required
  follow-up.
  **Owner binding added (D-0488):** `CapabilityGrant::validate` checked
  a grant's signature/scope/right/token/holder-proof but never that its
  issuer actually owned the named resource -- any signer could produce a
  perfectly valid grant naming someone else's object (F-13). `validate`
  now requires a caller-supplied `resource_owner: &Did`, established
  through the caller's own trusted channel, and refuses any grant whose
  issuer does not match it (new `ObjectError::
  CapabilityIssuerNotResourceOwner`). Confirmed zero real callers exist
  in this workspace today (`mini-provider::EngagementGrant` is a
  separate, still-unwired typed domain), so the signature change had no
  coordinated-review cost. See `docs/DECISION_LOG.md` D-0488.
- **design-only** — `docs/design/mixnet-sphinx-protocol.md` (D-0305,
  lane L3, `MN-204`): a Sphinx (Danezis & Goldberg 2009) + Loopix-style
  candidate specification for `mini_privacy_policy::Mechanism::
  MixNetwork`/`mini_transport_policy::PrivacyTier::Mixed`'s already-named
  but unimplemented mixing mechanism — historical survey, a
  Tor/Loopix/Nym/Sphinx/Outfox comparison matrix, thirteen named-but-
  unrun simulations, a fourteen-entry attack catalog, a "why not Tor"
  section, and a ten-part candidate protocol spec. Zero Rust code.
  **Does not lift the Phase D external-review gate** — `MN-205` (the
  actual mix-node implementation) still needs the same review posture as
  `mini-value`/`mini-treasury` (D-0047) before any operational anonymity
  claim.
- **planning artifact** — `docs/design/
  privacy-cost-doctrine-parallel-execution-plan.md` (D-0300): five
  disjoint-footprint lanes (L1-L5) for the immediately-unblocked next
  slice of this work, sized so several contributors can develop them
  concurrently and each still batches into one PR. Opens the `D-03xx`
  decision-number band for this track.
- **shipped** — lane L2, `mini-transport-policy` (D-0301): a
  `TransportRequest` policy router over `mini-privacy-policy`'s types —
  `route()` maps a privacy request to the mechanisms its tier requires
  and fails closed (never silently downgrades) when a requested property
  needs a higher tier than requested. Routing *decisions* only — not
  wired to `mini-relay`'s Tier 1 protocol logic yet.
- **shipped** — lane L4, `mini-resource-pricing` (D-0302): a
  `PriceVector`/`quote()` engine over `mini-privacy-policy`'s
  `expected_cost`, in the plain `u64` micro-MINI convention already used
  elsewhere in this workspace. Quoting logic only — no payment execution,
  no dependency on `mini-value`/`mini-treasury`/`mini-forge`/`mini-chain`.
- **research-only** — anonymous resource payment and redemption
  preparation (D-0099, `MN-602`/`MN-603`): doctrine freezing an
  online-spend, issuer-backed, fixed-denomination blind-signature
  resource-token architecture as the recommended follow-on to MN-601's
  quoting engine — five separable roles (funding source, token issuer,
  client wallet, service provider, redemption service), subsidised and
  paid tokens required to be indistinguishable at spend time, and the
  voice/value wall extended explicitly to this future track. **No code,
  no `mini-resource-token`/`mini-resource-redemption`/`mini-resource-
  wallet` crate, no blind-signature dependency** — `mini-resource-pricing`
  (D-0302) is completely unmodified. See `docs/design/
  mn602-mn603-anonymous-resource-payment-preparation.md`.
- **shipped** — lane L6, `mini-relay` (D-0306, `MN-202`): Tier 1 relay +
  rendezvous protocol per research §5.2 — `RelayRole` (Entry/Rendezvous/
  Delivery), `ConnectionId` (fresh random, never a `did:mini` root),
  `derive_relay_identity` (per-role, per-connection pairwise pseudonym,
  own domain tag independent of `mini_objects::pseudonym`'s), `MailboxGrant`
  (holder-bound, token-committed capability over an opaque `MailboxId` —
  an independent typed domain from `mini_objects::CapabilityGrant`, not a
  retrofit of its `Object`-scoped design; rotation is issuing a fresh
  grant, no dedicated API), `RelayEnvelope` (per-hop AEAD-sealed over
  `mini_bearer::Channel`, role/connection-id/size-class bound as
  associated data), and `enforce_role_separation` (rejects one relay
  identity holding two roles for one delivery, and structurally-missing
  Entry/Rendezvous roles). Zero changes to any existing crate — composes
  `mini-bearer`/`did-mini`/`mini-transport-policy` read-only; 43 new
  tests. `MN-208` (DHT-lookup restriction) explicitly out of scope —
  `mini-net` has no value-storage DHT layer yet to restrict at all,
  confirmed via full-crate survey before scoping this lane (see #144).
- **shipped** — `mini_relay::roles_for_route_decision` (D-0307): bridges
  `mini_transport_policy::route()`'s output to `mini-relay`'s role
  planning — the "two disconnected layers" gap D-0306's own Required
  follow-up named. Accepts only a `Relayed`-tier decision naming
  `Mechanism::OnionRelay`, returning `[Entry, Rendezvous]`; `Direct` and
  `Mixed`/`Burst` each return a distinct named error rather than an empty
  plan. 6 new tests, including one proving the planned roles satisfy
  `enforce_role_separation` unmodified. **Not solved here**: relay-
  operator selection/discovery — planning *which roles* a delivery needs
  is not the same as running one.
- **shipped** — live two-hop relay demo over real TCP sockets (D-0308,
  `crates/mini-relay/tests/live_relay_over_tcp.rs`): an automated
  `cargo test` — not a manual multi-terminal example — proving a message
  crosses two independently-established real TCP+`Channel` hops
  (client→entry, entry→rendezvous) byte-for-byte, closing the "no live
  demo" limit both D-0306 and D-0307 named. **Hop-by-hop store-and-
  forward, not onion routing** — the entry relay necessarily sees the
  plaintext it forwards, matching Tier 1's actual research-doc scope
  (§5.2) rather than Tier 2's stronger layered-mix property (`MN-205`,
  still gated). Mailbox pickup is deliberately not re-proven over a third
  socket — it's pure local logic already covered by `mailbox.rs`'s own 21
  unit tests. Threads on loopback within one process, not genuinely
  separate OS processes (unlike `mini-net`'s `gossip_live_demo`).
- **shipped** — `mini-bridge` (D-0309, `MN-207`): pluggable entry-
  transport interface — `TransportId` (nine `#[non_exhaustive]` wire-
  stable tags), `TransportCapabilities`/`capabilities_for` (declared, not
  measured, policy facts for every named transport), `BridgeDescriptor`
  (self-signed one-party reachability claim, mandatory non-`Option`
  expiry), synchronous `PluggableTransport` trait, and one real
  implementation `DirectBridgeTransport` (real TCP dial + genuine
  `mini_bearer::Channel` handshake, descriptor verified strictly before
  the socket is touched). 24 new tests. **Deferred**: obfs4/WebTunnel/
  Snowflake/Tor-PT adapters (need audited external implementations),
  local BLE/Wi-Fi transports (hardware this environment cannot
  exercise), bridge distribution, measurement/probing detection.
  `TransportId::DirectTlsV1`'s name is a wire-tag label, not a claim of
  real TLS — see `docs/design/bridge-pluggable-transport.md`.
- **shipped** — `mini-private-index` (D-0310, `MN-208`): the privacy
  boundary between public DHT routing and private capability resolution
  — `LookupPrivacyClass` (frozen, ordered, five-tier taxonomy, only
  `CapabilityScoped`'s primitive implemented), `derive_lookup_label` via
  HKDF-SHA256 across nine disjoint purpose domains, `PrivateIndexRecord`/
  `RecordSizeClass` (signed, fixed-size-class, opaque payload), and
  `LocalIndex` (local-only store enforcing signature/writer/rollback
  discipline; `lookup()` returns `None` indistinguishably for missing vs.
  expired). 27 new tests. **"No network yet"** — no wire protocol, no
  replicated index service, no relay-based role separation, no query
  batching/decoys, and `LookupPrivacyClass::PrivatePIR` stays
  unimplemented and gated behind external cryptographic review (D-0047)
  until that review happens. See `docs/design/
  private-lookup-and-dht-boundary.md`.
- **shipped** — `mini-bridge::pt_process` (D-0097, post-MN-207): a
  generic Tor Pluggable Transport v1 managed-subprocess process
  manager — `VerifiedExecutable` (pinned absolute path + mandatory
  BLAKE3 digest check before every launch), `PtProcessManager::launch`
  (no shell ever, `Command::new` only; minimal `env_clear()`'d
  environment; a background-thread + `mpsc::channel` reader so a
  bounded wall-clock deadline can preempt a hung child rather than
  blocking forever on `BufRead::lines()`), and `PtProcessHandle`
  (`methods()`, `pid()`, `terminate()` — kill then `wait()`, so success
  is OS-confirmed exit, not merely a signal sent). Proven end to end
  against a real compiled fake-PT fixture binary, not a mock. **No real
  PT dependency yet** — this is the safety-boundary PR only; no
  `PluggableTransport` impl exists for Lyrebird/WebTunnel/Snowflake/Tor,
  no sandboxing beyond the OS's own process isolation, no
  `ExternalAdapterManifest`/binary-provenance tooling. See `docs/design/
  external-bridge-adapter-integration.md`.
- **research-only** — PIR research and external-review preparation
  (D-0098, `MN-208` Phase 9): freezes the first workload any future PIR
  benchmark must target (fixed-size encrypted descriptor retrieval from
  one immutable, equal-record epoch database) and names a four-candidate
  research portfolio (whole-index download, two-server information-
  theoretic PIR, one mature single-server lattice scheme, ZipPIR on the
  watchlist only). **No code, no PIR crate, no new dependency** —
  `LookupPrivacyClass::PrivatePIR` remains exactly as unimplemented and
  D-0047-gated as before this decision. See `docs/design/
  mn208-pir-research-and-review-preparation.md`.
- **doctrine synthesis only** — cryptographic architecture: composition
  over invention, and the flagship research protocol (D-0421). No code,
  no new crate. States as canonical framing the "compose established
  primitives, treat new primitives as research" discipline this
  repository already committed to five separate times (`mn602-mn603`,
  `mn208`, `frontier-personhood`'s `mini-attest` tiers,
  `post-quantum-identity-migration`, and the shipped `mini-provenance`/
  `mini-forge::release` pair) without ever stating it once in one place;
  maps six tracks (private proof of useful contribution, anti-collusion
  reward settlement, unlinkable personhood membership, private federated
  search, recoverable post-quantum identities, proof-carrying Forge
  contributions) to what already exists for each; and names one real,
  previously undoctrined gap — anti-collusion reward settlement for
  `mini-contribution` (D-0417)'s open content/engagement claims, where a
  single operator controlling both requester and provider identities can
  currently fabricate unlimited self-traffic and extract settlement from
  an ordinary signed receipt alone — without proposing an implementation
  for it. Names "Unlinkable Proof of Useful Contribution" as a flagship
  label for where the personhood, resource-payment, and anti-collusion-
  settlement tracks eventually converge, staged the same nine-phase way
  `mn602-mn603` already committed to. See `docs/design/
  cryptographic-architecture-and-flagship-research-protocol.md`.
- **doctrine and research preparation only** — anti-collusion content/
  engagement settlement preparation, Track F5 (D-0427). The dedicated
  Phase-0 document D-0421 §7 named as required follow-up. Restates §7's
  problem/requirements unweakened; separates five roles (requester,
  provider, settlement coordinator, collusion-limit issuer, auditor);
  names three not-yet-built crates (`mini-settlement-integrity`,
  `mini-delivery-challenge`, `mini-settlement-audit`); recognizes
  `mini-contribution` (D-0417) + `mini-attest` Tier 0 (D-0404) as
  already constituting Phase 1 with no new code; lays out Phases 2-9
  mirroring `mn602-mn603`'s nine-phase shape. **No code, no new crate,
  no dependency added** — `mini-contribution`, `mini-attest`,
  `mini-engagement`, `mini-execution`, and `mini-settlement` are all
  unmodified. Does not solve the #18 Sybil-resistance dependency Phase 9
  requires. See `docs/design/
  anti-collusion-content-settlement-preparation.md`.
- **doctrine-only** — free public commons and paid protected publishing
  (D-0311): ordinary public viewing, posting, replying, commenting,
  reacting, and searching are protocol entitlements independent of
  wallet balance; payment purchases only additional resource-consuming
  protection (relay/mix/cover/replication/private-retrieval) supplied by
  other participants, never speech, governance weight, or organic
  ranking. **No code** — `PublicCommonsPolicy`, `PublicationProfile`
  (visibility/attribution/transport/persistence as four independent
  axes), bounded opt-in contribution budgets, and the source-hiding
  protected-publication path are all future work (Tracks C/D). See
  `docs/research/
  MININET_NATIVE_INTAKE_PUBLIC_COMMONS_AND_OPEN_WEB_SEARCH_20260718.md`.

## 7. Storage

- **prototype** — `mini-spacetime::storage_proof` (D-0039): Merkle/PDP
  challenge-response. Real, tested. **Proves possession, not replication
  uniqueness — see `docs/INVARIANTS.md`'s hard-limitation section.**
- **shipped (D-0448)** — capacity can no longer be declared. D-0445 derived
  capacity from an audited seal but left the derived path optional, and for
  an authority-bearing function optional is the same as absent:
  `proposer_weight` still took a bare `u64` while documenting that it
  "trusts its input completely", so a provider could commit a single
  32-byte node, prove it honestly, and declare a million units into the
  function that weights block production. It now takes a typed
  `ProvenCapacity` with **no numeric constructor** — obtainable only from
  `ProvenCapacity::from_commitment` or `::none`. `MerkleStorageProof::new`
  and `PorepStorageProof::new` take a `StorageUnitPolicy` conversion
  instead of a capacity figure, and `ProofOfSpaceTimeSource` returns the
  typed value. `StorageCommitment` gained `block_size_bytes`, and
  `verify_storage_challenge` **enforces it on every answered block** —
  without that, `block_count` alone says nothing about volume (eight
  one-byte blocks and eight one-mebibyte blocks are the same count), so
  deriving bytes would have swapped a caller's asserted number for a
  prover's. Claim large blocks and you must serve large blocks, forever.
  `mini-storage-fraud`'s duplicate `ProvenCapacity`/`StorageUnitPolicy`
  were deleted and re-exported from `mini-spacetime`, since two types with
  one name is how a caller ends up passing one kind of "proven" where the
  other is meant.
  **What it does not do:** it makes the number honest, not the replication
  unique — that remains `mini-porep`'s problem and the INVARIANTS hard
  limitation. It forces uniform block sizes, a real constraint on any
  future variable-size storage format. And nothing consumes it in a live
  weighting path yet, because networked consensus does not exist
  ([#36](../../issues/36)–[#45](../../issues/45)). A breaking API change
  taken deliberately prelaunch, when it is cheap.
- **prototype** — `mini-porep` (D-0064, closes [#31](../../issues/31)):
  real Filecoin-style Stacked Depth-Robust Graph (SDR) proof-of-
  replication, coded in-house from the published construction (D-0063).
  Sequential stacked layered labeling + a registration-time probabilistic
  audit (the honest substitute for a zk-SNARK sealing circuit) close the
  replication-uniqueness gap the line above names: producing `k` sealed
  replicas now costs approximately `k` times the real sequential sealing
  work, so a warehouse cannot cheaply fake holding many independent
  copies. Ongoing possession is proven by composing (not duplicating)
  `mini-spacetime`'s own PDP challenge-response against the sealed
  replica's root; implements `ProofOfSpaceTimeSource` so
  `mini_spacetime::proposer_weight` needs no changes. Real, tested (30
  unit tests incl. adversarial cases), founder-reviewed,
  **unaudited** — same D-0047 gate as every other prototype here. DRG is a
  simplified construction, not parameter-identical with Filecoin's
  production `BucketGraph`; the audit is probabilistic, not a succinct
  proof — see the crate's own README for the honest limits in full.
- **prototype** — `mini-erasure` (D-0065, closes [#30](../../issues/30)
  and [#32](../../issues/32)): systematic Reed-Solomon erasure coding over
  `GF(2^8)` (normalized Vandermonde generator matrix, Gauss-Jordan decode
  from any `k` of `n` shards) plus a self-healing repair layer —
  `plan_repair`/`repair` detect missing *or corrupted* (BLAKE3-verified)
  shards and regenerate exactly the missing ones. An external review
  found the originally-shipped generator matrix (raw parity rows appended
  below an identity block) did not actually have the MDS property for
  all accepted parameters — a concrete counterexample failed to
  reconstruct from a within-tolerance shard loss; fixed in D-0072 by
  normalizing a full Vandermonde matrix against its own top block
  instead. Real, tested (29 tests incl. an end-to-end two-outage healing
  cycle, the fixed counterexample as a permanent regression, and a
  randomized larger-configuration sample), founder-reviewed. Proves the
  coding/repair logic only — actually distributing regenerated shards to
  network holders is `mini-net`/`mini-store`'s unstarted job.
- **shipped (D-0419, roadmap #35)** — `mini_media::superblock`: nested
  manifests closing the exact gap `mini-media`'s own module doc named as
  deferred ("one manifest addresses up to 256 chunks; long-form media
  nests manifests in a later batch"). `publish_large_media` splits a
  payload into caller-sized parts, publishes each as an ordinary manifest,
  and wraps them in one signed `Superblock` recording the whole payload's
  length and digest; `assemble_superblock` independently re-verifies both
  each part's own digest and the whole concatenation, so a mix of
  validly-signed but unrelated parts is still caught;
  `missing_superblock_chunks` distinguishes "part manifest not yet held"
  from "chunks still missing within an already-held part." One level of
  nesting, addressing up to 64 GiB. **Wired into real `mini-sync`
  replication, and bounded-memory, now (D-0470):** `mini_media::sync`'s
  `pull_manifest`/`pull_superblock`/`serve_missing` compose these want-lists
  with `mini_sync::request_retrieval`/`serve_retrieval`'s already-tested
  exact-object-retrieval exchange over an already-established
  `Bearer`/`Channel` — the same composition `mini-search-federation-net`
  (D-0432) already proved for an unrelated object type — driving as many
  retrieval rounds as newly-arrived part manifests reveal. Separately,
  `assemble_to_writer`/`assemble_superblock_to_writer` stream an
  already-complete payload straight to a `Write` sink one chunk at a time
  (via a new `mini_crypto::HashAlgorithm::incremental` hasher), instead of
  `assemble`/`assemble_superblock`'s single up-front allocation — up to
  256 MiB or 64 GiB respectively, exactly what Directive 11's weakest
  device cannot spare. Still not wired to any production caller (a real
  `mini-forge` release artifact, a media player), no multi-peer sourcing/
  retry, and no progressive-playback support — every chunk must still be
  present before `assemble_to_writer` writes anything, so this closes
  "cannot hold the whole file in RAM," not "can start playing before the
  last chunk arrives." Distributing shards/chunks at real network scale
  otherwise remains `mini-net`/`mini-store`'s separately-scoped job.
- **shipped (D-0434, roadmap #34)** — cold/owner-only storage tiers.
  `mini_store::owner_seal` gives `mini_objects::Payload::Encrypted` (a wire
  variant every reader had rejected since the object model's inception) a
  real construction: a NaCl/libsodium sealed-box built entirely from
  already-reviewed `mini-crypto` primitives (`AgreementSecretKey`/X25519,
  HKDF-SHA256, ChaCha20-Poly1305), with a deliberately independent sealing
  keypair rather than one derived from a device's Ed25519 KEL key. A sixth
  `CacheTier::ColdArchive` variant sits alongside the existing five:
  `advertises() == false` (same ceiling as `PrivateOnly`), set only
  explicitly via `Store::set_cache_tier`, never touched by
  `Store::note_view`. Confidentiality only, not integrity — a caller
  wraps sealed bytes in an ordinarily-signed `Object` for source
  authenticity. Not KEL-bound (losing the sealing key loses everything
  sealed to it, with no recovery path yet), not a network protocol
  (`mini-sync`'s ingest still rejects `Payload::Encrypted` outright,
  unchanged), and no pruning/retention policy yet reads the `ColdArchive`
  signal — it exists as a marker with no consumer. See
  `docs/design/cold-storage-and-owner-only-encryption.md`.
- **experimental, not integrated (D-0439, superseding D-0437; roadmap #42 — partial)** —
  `mini-storage-fraud`: identity-bound replica registration and
  replica-conflict evidence. `derive_replica_id(root, device, context)`
  fixes the replica id a provider must seal under, over a typed
  `ReplicaContextV1` (network, assignment, shard, ordinal, policy
  version) rather than opaque caller bytes. `audit_and_attest` runs
  `mini_porep`'s real registration audit under an auditor-chosen seed and
  signs only if every sampled challenge verifies;
  `RegistrationReceipt`/`RegistrationPolicy` count distinct auditor
  *roots*, forbid self-attestation, and require pairwise-distinct seeds.
  `RegisteredReplicaClaim` carries the full `SealCommitment` plus that
  quorum, verifies delegation under the new `Capabilities::STORE`,
  verifies signatures against the KEL state at a pinned sequence and
  event digest (so claims survive ordinary key rotation), and *derives*
  the `mini_spacetime::StorageCommitment` from the audited seal instead
  of accepting one alongside it. `ReplicaRegistry` refuses a duplicate
  replica root — the primary enforcement point; `verify_conflict` is the
  cross-registry backstop and returns an explicitly **unattributed**
  conflict.
  **What it does not do:** attribute fault to either party, detect
  timing/latency fraud, assign any penalty, or resist Sybil (a quorum of
  `n` roots may be one operator, #18). Every timestamp in these objects
  is self-reported. The residual attack is a corrupt auditor quorum, and
  `AuditAttestation::issue` is exposed so that attack is testable rather
  than assumed away. No live registration surface exists —
  `mini-net`/`mini-store` shard distribution is still unstarted.
  Unaudited prototype cryptography under the D-0047/#72 gate; the
  decision stays *Proposed* pending founder review of four open protocol
  questions. 30 adversarial tests and 5 golden-vector tests. This
  supersedes PR #297's `StorageCommitmentClaim`/`CollisionEvidence`,
  which external review found unsound (it authenticated duplicate bytes
  without binding them to any seal, and admitted a trivial
  frame-an-honest-provider attack). See
  `docs/design/storage-fraud-detection.md`.
- **experimental, not integrated (D-0445; roadmap #42/#33 — partial)** —
  `mini-storage-fraud::lifecycle`: what happens to a replica *after* it
  registers. `ReplicaLifecycle` runs proof windows whose challenges derive
  from the seal digest, the window index, and a **verifier-supplied
  beacon**, so the provider cannot pre-compute which nodes it will be
  asked for. A registered replica starts `Degraded { missed_windows: 0 }`
  (registration is not possession), goes `Active` on an answered window,
  stops counting capacity the moment one is missed, and `Suspended` past
  grace with no self-recovery; `Retired` is the voluntary exit.
  `capacity_units_of` derives capacity from the audited seal's byte count
  and `ProvenCapacity` has **no constructor taking a number**, closing a
  hole where a provider could seal one 32-byte node and declare a million
  units into `mini_spacetime::proposer_weight`, which documents that it
  "trusts its input completely" (D-0448 narrowed `proposer_weight`'s own
  signature to accept nothing else). **D-0477 closes the layer above
  that:** `ProvenCapacity::from_commitment` is still unconditional
  arithmetic over whatever `StorageCommitment` it is handed, so a caller
  could always construct one locally and call `proposer_weight` directly,
  bypassing this crate entirely — `ProviderStanding::
  block_production_weight` is the integration point that closes that gap
  for real: its only capacity-bearing input is `&self`, and
  `ProviderStanding` can only ever hold `ReplicaLifecycle` values built
  from a claim that passed a real auditor quorum.
  **What it does not do:** it is not a clock (windows come from
  caller-supplied milliseconds), not a liveness signal (a missed window
  and a partition are the same observation, which is why lapse is
  gradual and reversible), and not a reward — `block_production_weight`
  is a real consumer of `ProvenCapacity` now, but weight is
  block-production *selection*, not a payment, and nothing in this
  workspace calls it yet: there is no networked consensus caller that
  selects block producers by storage weight to wire it into, so this
  remains an opt-in primitive a future caller reaches for, the same
  honest limit already stated for `mini_execution::ClaimVerifier`
  (D-0474). Window length, challenge count, grace allowance, and the
  beacon source are all open protocol questions, not derived figures.
  20 integration tests (17 plus D-0477's 3), every possession proof
  running through the real `mini_porep::respond` /
  `mini_spacetime::verify_storage_challenge` primitives rather than
  simulated. Unaudited prototype cryptography under the D-0047/#72 gate.
  Independent operator control behind a registration quorum remains
  unsolved (roadmap #18) — see D-0478, which investigated and explicitly
  declined a self-reported "diversity" mitigation as unable to close
  that gap honestly.
- **fixed (D-0445)** — `mini_spacetime::verify_storage_challenge` did not
  take the challenge it was verifying: it checked that a response's
  Merkle proof was internally consistent and correctly rooted, but never
  that the leaf proved was the leaf asked for. A prover challenged on
  leaf 7 could answer leaf 3 every time and be credited, so satisfying
  unbounded challenges across unbounded windows required keeping one leaf
  and its Merkle path — a few hundred bytes standing in for the whole
  replica, collapsing proof-of-spacetime to "can produce one
  authenticated path". It now takes the challenge and requires
  `challenge.leaf_index == response.leaf_index == response.proof.leaf_index`;
  `MerkleStorageProof::submit_response` and
  `PorepStorageProof::submit_response` thread it through, and the function
  is re-exported from `mini_spacetime`'s root (it was `pub` in its module
  but reachable by no external caller, which is part of why nothing
  outside the crate had exercised it). Regression tests in both crates.
- **shipped (D-0440)** — shared correctness floor. `did-mini` now owns
  the shared wire limits (`MAX_SIGNATURES`, `MAX_KEYS`,
  `MAX_SIGNATURE_BYTES`, `MAX_DID_BYTES`) and the canonical
  signature-order rule (`signatures_are_canonical`,
  `canonicalize_signatures`), plus historical key-state verification
  (`Kel::key_state_at`, `verify_message_at`, `event_digest_at`,
  `head_digest`) so durable signed evidence survives its signer's key
  rotation. Seven already-merged decoders (`mini-attest`, `mini-bridge`,
  `mini-objects` ×3, `mini-private-index`, `mini-relay`) capped
  signatures at 16 while `did-mini` permits 64 — a >16-key identity could
  sign an object it could not then decode — and accepted unsorted or
  repeated lists, giving one content-addressed object more than one
  identity. Both are corrected against the shared rule.
  `mini_porep::sample_challenges` now reserves
  `max(1, count / (num_layers + 1))` challenges for the final layer: it
  previously sampled uniformly, so an audit could draw no final-layer
  challenge and never constrain `SealCommitment::replica_root` at all
  (about one audit in twenty-six for a 2-layer seal with 8 challenges),
  letting a forged replica root pass.

## 8. Networking

- **shipped** — `mini_bearer::TcpBearer` (D-0042): real TCP transport,
  tested, proven live via `mini-net`'s three-process gossip demo.
- **shipped** — `mini-bootstrap`/`mini-sync` proven live over real TCP
  (D-0062, closes [#23](../../issues/23)): a genuinely fresh device (empty
  store, empty `KelCache`) bootstraps a signed genesis capsule from a seed
  peer over a real socket end to end, and `mini_sync::sync_bidirectional`'s
  own "over any bearer" claim is now tested against `TcpBearer`, not just
  `InProcessBearer`. Extended (D-0091, founder review P1 item "resumable
  peer-to-peer bootstrap capsule transfer"):
  `a_connection_killed_mid_transfer_over_real_tcp_is_safely_resumed_by_a_
  fresh_connection` kills a real TCP connection strictly mid-transfer
  (partway through a 300-object pull, not at the pre-handshake stage the
  older `interrupted_sync_resumes_by_idempotence` test used) and proves a
  fresh connection still converges the two stores completely — precisely
  scoped as "safe idempotent retry-from-scratch," not byte-offset resume
  within one transfer, since `pull()` only ingests after its whole
  want-round completes. A later session can now hydrate its bounded `KelCache`
  from already accepted persistent `mini/kel` carriers, so incremental objects
  from a known author remain verifiable after restart even though unchanged
  carrier ids are correctly omitted from the next transfer.
- **shipped** — local-network peer discovery over UDP multicast (D-0091,
  founder review P1 item "Local-Wi-Fi/mDNS adapter"):
  `mini_bearer::LocalAnnouncer`/`LocalScanner` — a minimal, Mininet-owned
  announce datagram (explicitly not full mDNS/DNS-SD RFC 6762/6763),
  carrying no identity, that discovers a peer's bearer address on the same
  local network with no central server and hands it straight to
  `TcpBearer::connect`. `docs/gates/wifi-bearer-test-protocol.md` still
  gates whether this signal is *trustworthy* co-presence evidence (needs
  real routers/phones/VPN attack testing, W1-W7) — this only builds the
  discovery mechanism the gate goes on to test, and makes no trust claim
  of its own.
- **shipped** — invitation/peer-exchange discovery over real TCP (D-0092,
  founder review P1 item "invitation and peer-exchange discovery with no
  required central server"): `mini_net::pex` —
  `PexMessage::{Request, Response}` (a minimal, hand-rolled wire
  protocol, the first real wire-message design in this crate),
  `AddressBook` (pairs a `PeerId` with a dialable `SocketAddr` —
  `RoutingTable` alone was never dialable), `build_response`/
  `absorb_response`. A node supplied only one peer's address is proven,
  over a real TCP socket
  (`a_node_discovers_a_second_peers_address_purely_through_pex_over_real_tcp`),
  to discover a *second* peer's dialable address purely through one PEX
  round with the first — and the discovered address is proven actually
  dialable, not just present in a data structure. `AddressBook::insert`
  is first-seen-wins so a later, hostile PEX response can never silently
  redirect who a caller dials for an id it already resolved; a response
  is capped at `MAX_PEX_RECORDS` so it can never become an unbounded
  memory/bandwidth sink.
- **shipped (D-0472)** — PEX-discovered peers now drive real gossip
  fanout, closing the "aren't wired together yet" gap the line above used
  to name. `mini_net::dialable_fanout` composes
  `RoutingTable::closest_peers`, `AddressBook::get` and `fanout_peers`
  into the one query a gossiping node actually needs: the nearest peers
  to a target it can both route to *and* dial, skipping anything
  routing-known but still address-less and skipping a caller-named
  `exclude` (the peer a message just arrived from, so gossip never
  bounces straight back to its own sender). Proven over a real socket
  (`a_node_gossips_to_a_peer_it_only_ever_learned_about_through_pex_over_real_tcp`):
  a node that knows only one peer runs a PEX round, discovers a second
  peer purely from that exchange, selects it as a fanout target through
  `dialable_fanout` (never a hardcoded address), dials a connection it
  never had before the test, and gossips a message the receiver accepts
  exactly once.
  **What it does not do:** `dialable_fanout` is a pure selection
  function — pairing it with real sockets end to end at mesh scale (many
  nodes, many hops, a message actually crossing more than one relay
  purely through discovered addresses) remains for a caller to wire, the
  same way `mini_consensus::discovery::pex_over_tcp` wires this crate's
  PEX logic for the consensus mesh specifically. Bucket refresh by
  liveness ping remains the one honest limit still open from
  `routing.rs`'s own module docs.
- **shipped (D-0473)** — randomized, eclipse-hardened fanout selection,
  closing `gossip.rs`'s other named honest limit: `dialable_fanout`'s
  closest-first order lets an attacker who occupies a victim's nearest
  routing positions guarantee it always gets selected, forever.
  `mini_net::randomized_fanout_peers` sorts candidates by a
  domain-separated `BLAKE3(seed || id)` key instead of caller order — the
  same seeded-derivation shape `mini_porep::sample_challenges` already
  uses for auditor challenge sampling (D-0064) — so selection depends on
  `seed`, not routing distance; `randomized_dialable_fanout` is the
  address-aware counterpart over the same candidate pool
  `dialable_fanout` already gathers (factored into a shared private
  `dialable_candidates` helper so neither reimplements the composition).
  Directly answers `docs/THREAT_MODEL.md`'s "Routing attacks"/"Eclipse
  attacks" rows, which named exactly this gap.
  **What it does not do:** an attacker who already controls 100% of a
  victim's candidate pool is not defended — randomizing selection among
  only-attacker candidates changes nothing; this raises the cost of a
  *partial* eclipse, it does not close full eclipse. `seed` freshness is
  the caller's responsibility and not enforced by the function itself: a
  caller that reuses one fixed seed forever gets a different static
  selection, not an unpredictable one. Bucket refresh by liveness ping
  remains open, as does wiring either fanout variant into a real running
  mesh.
- **partial (D-0503/D-0504/D-0505)** — local multi-hop mesh relay
  (`docs/design/ble-mesh-relay.md`), the founder's 2026-09-11 direction
  that nearby devices form a real network over BLE, not just pair
  one-to-one. `mini_bearer::EncryptedLink` (any `Bearer` plus an
  already-established `Channel` handshake) and new crate `mini-mesh`
  (`MeshNode`: a dynamic set of `EncryptedLink`s plus `mini_net::GossipRouter`
  for dedup) generalize `mini_consensus::net::TcpMesh`/`run_to_height`'s
  already-proven relay shape — dedup-flood re-gossip live over any
  **connected** graph, not just a full mesh — off raw `TcpStream` and onto
  any `Bearer`. Proven multi-hop over a real four-node line topology
  (A—B—C—D, no direct A↔C/A↔D/B↔D edge) two ways: in-process
  (`InProcessBearer`) and over **real loopback TCP sockets and threads**
  (`crates/mini-mesh/tests/tcp_relay.rs`), so the relay algorithm itself is
  proven over genuine OS I/O without needing any BLE hardware.
  `mini-ffi::mesh::MeshHandle` exposes it to Kotlin (D-0504). On Android
  (D-0505), `BlePeripheralServer` (replacing D-0502's single-connection
  `BlePeripheralRadio`) now tracks many simultaneous connected centrals;
  `BleCentralRadio` splits scan-from-connect so a caller with its own
  scanner never starts a redundant second one; `BleMeshService`
  orchestrates both roles at once (advertise-and-serve *and*
  scan-and-connect) into one shared mesh. **What remains "not started" or
  unverified:** the real BLE radio adapter chain (D-0374/D-0375/D-0502/
  D-0505) has never run on real phone hardware in this environment (needs
  real phone hardware, [#22](../../issues/22)); `BleMeshService` is not
  yet wired into any UI; NAT traversal for a non-local mesh is untouched;
  there is no routing (only flooding — fine at small mesh scale, not
  evaluated at internet scale) and no peer-discovery change beyond BLE's
  own advertise/scan.

## 9. AI & audit gates

- **shipped (as policy)** — D-0037's AI-authorship-with-human-review
  policy; `mini-forge::governance::PROTOCOL_MIN_APPROVALS`'s 2-approval
  floor.
- **tightened this pass** — D-0047 makes external audit a hard
  *production* gate (not "desirable") for value privacy, treasury
  custody, consensus, and personhood proofs specifically. No code
  path in this tree currently claims production-readiness for any of
  these, so this is a frozen constraint on the future, not a retrofit.
- **shipped** — a dedicated "this PR was AI-assisted" flag on PRs
  ([#78](../../issues/78)): `mini_forge::declare_ai_assistance`/
  `ai_assistance` (D-0067) — a signed, PR-author-only, purely
  informational declaration naming an accountable human owner, never
  counted toward merge quorum. `mini_forge::record_findings`/
  `list_findings` (D-0067) similarly makes free-text review findings a
  real, queryable object instead of PR-description prose.
- **not started** — an actual external audit engagement (not tracked in
  code at all — business/process work; founder review's `audit-program`
  P0 item, confirmed by the founder this session as staying entirely
  outside repository scope).
- **shipped** — `docs/CONSTITUTION_REGISTRY.json` (D-0090, extended
  D-0352, founder review's `constitution-registry` P0 item): the
  `docs/FOUNDER_DIRECTIVES.md` directives (eighteen as of D-0352's
  Edge Provider Doctrine addition), generated (not hand-maintained)
  into stable IDs (`FD-01`–`FD-18`) with an exact digest per directive by
  `tools/constitution_registry.py`, so future reviewers and tooling have
  one machine-readable source instead of the review-flagged
  six-vs-eleven-vs-seventeen ambiguity across SPEC-00/v2/this repo.

## 10. Self-hosted forge spine (D-0066, tracking issue #102)

**Resident AI owner assistance:** the desktop now has an explicitly configured
local-model assistant and local inspection/search; CLI tools add diagnostics,
source-granted questions, confirmed patch workflows, hosting plans and budget
arithmetic. Model output remains labeled advisory text and cannot dispatch
actions, acquire human approval weight or authorize funds. This is local
assistance, not a paid peer-inference marketplace or a closed external gate.
See [Resident AI](design/resident-ai.md) for setup, boundaries and evidence.


**Native Forge Unix launch profile:** history migration now preserves merge
parents and executable bits with verified bounded continuation; iterative Git
mirrors support deep ancestry. The persistent service adds pinned, trusted-KEL
mutual endpoint authentication, allowlists, bounded workers and graceful stop;
paged/windowed exchange supports stores beyond a single ID frame. Local seed
initialization/loading is hardened. The repeatable software gate is
`python3 tools/check_native_forge.py --release`. See
[the profile and remaining external boundaries](design/native-forge-launch.md).
This is source-collaboration readiness, not a governance cutover or a claim
that hardware, research, external audit or global launch gates are closed.


**Native migration/workspace/review implementation:** local SHA-1/SHA-256 Git
snapshot import with signed provenance, new Git export mirrors, bounded native
source workspaces, structured exact-head proposal/review/diff commands and saved
peer synchronization now compose the existing Forge primitives. This is
engineering preparation, not a governance cutover or external gate closure.
See [Native Forge migration and collaboration](design/native-forge-migration.md)
for commands, compatibility boundaries and acceptance evidence.


Not one of the nine `docs/INVARIANTS.md` domains — a founder-adopted
external-audit-driven development-sequencing initiative
(`docs/design/self-hosted-forge-spine.md`). Batches 1-4 (developer →
review → governed merge → reproducible build → release finality → safe
install → rollback) are now shipped end to end; per CLAUDE.md, what comes
next — Batch 5 (Mininet as primary forge) vs. resuming Batch 6's
horizontal roadmap breadth — is a founder priority call, not decided here.

- **shipped** — CI hygiene (D-0314): the SPEC-11 reproducibility check
  moved into its own `.github/workflows/reproducibility.yml`, still
  unconditional on every push to `main`; `.gitattributes` gives
  `docs/DECISION_LOG.md`/`docs/STATUS.md` a `merge=union` driver so two
  branches appending different entries near the same point no longer
  forces a manual conflict resolution. No change to what SPEC-11 requires
  or when it's enforced for a build-relevant change. (D-0325: the workflow
  now always triggers on every PR — an earlier `paths-ignore` that skipped
  it entirely for docs-only PRs left this required check permanently
  unset for them, blocking PR #181 indefinitely; the two-clean-build cost
  is now skipped *inside* the job instead, so the check always reaches a
  real conclusion.)

- **shipped** — Batch 1's first exit-condition demonstration: `mini-cli`
  (D-0067), a real command-line tool (`identity`/`kel`/`repo`/`pr`
  subcommands) over already-real `mini-forge::governance` primitives.
  `tests/two_developers.rs` proves three independent `mini` homes,
  sharing only a filesystem `--store` path (no networking, no daemon),
  reach a governed 2-of-3 merge and correctly refuse to merge under
  insufficient quorum first.
- **shipped** — Batch 2a: `mini-provenance` (D-0068). SLSA/in-toto-style
  build provenance as real, signed objects; `independent_agreement()`
  generalizes `mini_forge::release`'s independent-attestation pattern to
  the build stage, before a release is even proposed, with the subject's
  own author correctly excluded. 8 tests. Directly answers the audit's
  named critique that this repo's same-runner clean-rebuild CI check must
  never be called independent reproducibility.
- **shipped** — Batch 2b: `mini-pipeline` + `mini-pipeline-protocol` +
  `mini-build-runner-wasmtime` (D-0069). Wasmtime adopted as the reference
  executor for untrusted `wasm-component` pipeline steps, isolated to a
  dedicated runner process — `mini-cli`/`mini-forge`/`mini-chain`/identity/
  ordinary nodes never link Wasmtime. Deny-by-default capability model
  (filesystem/network structurally absent unless declared; clock/random
  are declared *policy*, not structurally removable in the `wasi:cli/
  command` world — stated honestly in the crate's own docs); fuel as the
  primary CPU limit, epoch interruption as an emergency wall-clock stop,
  a `ResourceLimiter` for memory; content-addressed component/workspace
  inputs re-verified by hash before execution. `tests/adversarial.rs`
  drives the real compiled binary as a subprocess against real,
  freshly-compiled WASI Preview 2 components and demonstrates 10 of
  D-0069's 12 exit criteria directly (signed-component execution,
  structural fs/network denial, path-traversal/symlink-escape refusal,
  fuel/memory/stdout limits actually enforced, provenance-field
  completeness, cross-invocation reproducibility); criterion 9 (runner
  crash doesn't corrupt the forge/provenance store) is demonstrated only
  partially, at this crate's own boundary, not against real `mini-forge`/
  `mini-provenance` storage; criterion 11 (native tools never
  trusted-provenance-eligible) is a `mini-pipeline` structural guarantee.
  `StepKind::NativeTool` (`cargo build`, `npm install`, ...) remains
  explicitly unsandboxed and never trusted-provenance-eligible until a
  separate, digest-pinned, OS-isolated execution mechanism is designed
  and decided the same explicit way D-0069 was.
- **shipped** — Batch 3: TUF-adapted release verification (D-0070). Four
  gates layered in front of `mini_forge::verify_governed_release`, unmodified
  underneath: rollback protection (`mini_forge::release::{Version,
  check_no_rollback}`, strict dotted-numeric parsing, zero-padded
  component comparison); a release transparency log
  (`mini_forge::release::{list_releases, detect_equivocation}`, built on
  the object store's own append-only nature — no separate signed snapshot
  format); a device-local freshness/staleness bound
  (`mini_update::FreshnessPolicy`, refuses adoption on a too-stale synced
  view before any governance check runs, capped by
  `FRESHNESS_MAX_ALLOWED_STALENESS_MS`); and an optional independent
  build-provenance quorum (`mini_update::ProvenancePolicy` +
  `AdoptionState::evaluate_with_provenance`, wiring
  `mini-provenance::independent_agreement` as a second,
  independently-computed distinct-identity-root count alongside the
  existing attestation quorum). See §5 for the full detail; 25 tests.
- **shipped** — Batch 4: real installation, `mini-installer` (D-0071), the
  audit's most safety-critical named gap. Type-state pipeline over the
  exact named state machine (`Discovered → ... → Active`/`RolledBack`):
  real staging from the store (`mini_media::assemble`, independent digest
  re-verification), preflight re-checking staged bytes on disk, owner-
  approved atomic activation (`OwnerApproval` is a typed request naming
  the exact release id — the typed-domain rule, not a generic "approve"),
  a caller-supplied health check with automatic rollback on failure (never
  leaving a known-unhealthy release marked `current`). Batch 6's exit
  condition (a deliberately broken release detected and auto-recovered
  with a verifiable event history) is demonstrated in this crate's own
  test suite, honestly caveated as a real local disk in a test
  environment, not yet a live distributed system — and, since D-0076,
  "verifiable event history" is now a real persisted, hash-chained,
  independently-verifiable log (`verify_install_event_log`), not just
  typed in-process return values. Honest limits: Unix-only
  (`symlink`/`rename` activation), no process supervision, no real
  package-manager/OS integration — see §5 for the full detail; 25 tests
  (17 pipeline/event-log tests plus 8 covering the cross-process
  reconstruction methods D-0077 added).
- **shipped (D-0450)** — Wasmtime pinned 46.0.2 → **46.0.3** for
  RUSTSEC-2026-0269, *"filesystem sandbox escape when paths or symlinks
  contain trailing slashes"*, plus GHSA-x84v-gj2h-g759. Not a routine
  transitive advisory: it defeats the exact boundary
  `mini-build-runner-wasmtime` exists to enforce, so a `wasm-component`
  build step could have reached outside the directories the
  deny-by-default capability model granted it. Bumped in a reviewed
  commit with the Batch 2b.3 adversarial suite re-run, as D-0069's
  exact-pin rule requires. Found by the **scheduled** `ci` run on `main`
  three weeks after the last merge, not by anyone reading the code —
  which is the argument for that schedule existing.
  The same run exposed that `dependency-audit` had been doing the
  opposite of what D-0441 specified: the job is meant to gate on the
  *scanner running* and report advisories as warnings, but GitHub runs
  `run:` blocks under `bash -e`, which the step's `set -uo pipefail` does
  not clear, so any finding aborted it before the tolerance logic ran.
  Invisible for as long as the workspace was advisory-free. Fixed, with
  the reason written at the call site. **D-0441's actual gap is
  unchanged**: advisory findings still do not fail `dependency-audit` —
  `dependency-deny` is the job that blocks a vulnerable dependency, and
  it is the one that caught this.
- **shipped (D-0486)** — `dependency-audit`'s scan step had a second,
  narrower gap D-0450 above did not close: it checked only that
  `cargo-audit`'s captured stdout was non-empty, parseable JSON, then
  defaulted a *missing* `vulnerabilities` object to a zero count — never
  actually using the exit status it captured into `$status`. A
  `cargo-audit` operational failure (network/database down) that still
  prints unrelated, well-formed JSON to stdout (`{"error": "database
  unavailable"}`) passed both checks and read as "No advisories...
  Scanner ran successfully." New `tools/dependency_scan_gate.py`
  (`evaluate(report_text, exit_status)`) makes the exit status
  load-bearing: only `cargo-audit`'s own documented exit codes (`0`
  clean, `1` advisories found) are accepted, the report's
  `vulnerabilities` object must have the right shape, and the two must
  agree, or the job fails as an operational failure rather than a clean
  scan. 17 tests in `tools/test_dependency_scan_gate.py` cover every
  fixture named for this finding, including the exact
  `{"error":...}`-at-a-nonzero-exit case. `.github/workflows/ci.yml`'s
  step now calls this tested script instead of an untestable inline
  heredoc. `dependency-deny` (the job that actually blocks a vulnerable
  dependency) is unchanged. See `docs/DECISION_LOG.md` D-0486.
  The same run also exposed a **time bomb in the validator test suite**:
  four baseline tests copy the live repository and assert zero errors,
  and work-claim leases expire on a calendar, so once an open claim's
  lease passed, those four failed — and `governance-canonical` runs that
  suite *from the base branch against the base branch's own data*, so
  every PR went red for a reason belonging to no PR, and no proposal
  could fix it. `copy_fixture` now pushes active leases out in the copy;
  the signal moves to where it means something (`check_governance.py` on
  the live tree still reports an expired lease, and expiry is still
  tested directly with purpose-built fixtures).
- **shipped** — `mini build`/`release`/`provenance`/`installer` CLI
  subcommands (D-0077), closing PR #109's own named gap ("no CLI
  subcommand yet"). `mini build run` spawns the real
  `mini-build-runner-wasmtime` binary as a genuine subprocess (never
  linked in-process, preserving D-0069's isolation boundary); `mini
  release`/`provenance` thinly wrap the already-real `mini-forge`/
  `mini-provenance` library calls; `mini installer <step>` drives the
  real `Installer` pipeline one step per CLI invocation, using three new
  `Installer` methods (`staged_release`/`preflight_passed`/
  `activation_record`) to reconstruct minimal typed pipeline state from
  the persisted D-0076 event log across the process boundary a
  stateless CLI can't otherwise cross — each refusing to reconstruct
  anything the log doesn't show genuinely happened. Proven through the
  real text-based CLI (not direct library calls) in
  `crates/mini-cli/tests/cli_spine_commands.rs`.
- **shipped** — stable `--json` output for `build`/`release`/
  `provenance`/`installer` (D-0078), closing the gap the D-0077 bullet
  above used to name. A global `--json` flag makes those commands emit
  `{"ok":true,"kind":"<verb.noun>",...fields}` /
  `{"ok":false,"kind":...,"error_code":...,"message":...}` instead of
  human text, with a real typed field per created/inspected object (a
  release id, a digest, an attester count) — a caller now chains
  commands by reading a field, never by scraping a human sentence.
  Hand-rolled emitter (`crate::json`, no `serde`/`serde_json`
  dependency, matching this workspace's established encoding
  convention). `identity`/`kel`/`repo`/`pr`/`sync` still have no
  `--json` support and cleanly reject the flag (a scripting caller must
  never silently get human text back). `crates/mini-cli/tests/
  cli_json_output.rs` proves a real field extracted from one command's
  JSON chains directly into a second command, and drives the actual
  compiled `mini` binary as a subprocess to prove the error-envelope
  path (which lives in `main.rs`, outside `mini_cli::run`'s own
  `Result<String>` contract).
- **shipped** — adversarial `release`/`installer` CLI fixtures (D-0079),
  fulfilling the follow-up D-0077/D-0078 both named. 10 tests drive the
  real CLI against specifically adversarial inputs — a lone real
  attester, an author's self-attestation, a duplicate attestation from
  one identity, an attestation naming the wrong digest, a too-early
  `release verify`, a wrong-branch `release verify`, `installer activate`
  before `preflight`, `installer preflight` on a never-staged release —
  proving D-0077's CLI-level state reconstruction introduces no bypass
  of any safety property the underlying libraries already enforce. A
  tenth sanity-anchor test confirms the identical setup verifies
  successfully once every condition is genuinely met, so the failures
  above are proven to fail for the right reason.
- **shipped** — Batch 5, first piece: `mini sync listen`/`mini sync
  connect` (`mini-cli::sync`), live network peer exchange over a real TCP
  `mini_bearer` + `mini_sync` connection — Batch 1's remaining deferred
  item. `tests/network_sync.rs` proves two `mini` homes with completely
  independent, unshared stores reach the same governed merge purely over
  the network. `listen` accepts one peer by default or exactly `--repeat
  <n>` peers sequentially (no daemon, no concurrency, no signal-based
  shutdown); `connect` always dials exactly one peer.
- **shipped** — Batch 5, second piece: the full spine reaches a peer
  purely over `mini sync`, not just the governed merge (D-0080). No new
  code — `mini_sync::sync_bidirectional` already replicates every signed
  object in the store type-agnostically — but `tests/
  network_sync_release.rs` is the first proof of it: three identities do
  governance/release/attestation entirely in one local store, a fourth
  identity whose store has never touched that filesystem connects once
  over real loopback TCP, and then — using only what arrived over that
  one connection — independently runs `release verify` and the full
  `installer stage → preflight → activate → health-check` sequence to a
  genuinely active, passing install.
- **shipped, bounded** - cross-peer corroboration for release retrieval
  (D-0562, issue #435): `mini release retrieve --peer A --peer B ...` asks each
  peer for the same release, verifies every object before storing it, compares
  the closure each peer served, and fails closed (naming the short peer, no
  output) unless `--accept-union`. One peer is labelled
  `single-peer-unverified`. Not a completeness proof: peers that all withhold
  the same object agree; the owner chooses and must trust-diversify the peers;
  unaudited.
- **shipped, bounded** - native exact release retrieval (D-0408 proposed,
  issue #268): `mini release serve` accepts one owner-invoked request and
  `mini release retrieve` asks for one exact release over the existing
  encrypted `mini-sync` channel. `mini-forge::release_retrieval_ids` selects
  the release's forward object closure plus verifier-relevant reverse
  `release`/`prev`/`pr` evidence; the client echoes the selection, runs the
  ordinary verified-ingest boundary, and invokes governed release
  verification before writing a new output file. A real loopback CLI test
  proves retrieval from a fresh store without a shared filesystem and asserts
  that the target peer receives fewer objects than the serving store. Identity
  KEL trust remains explicit; this is not a daemon, discovery service,
  pagination protocol, automatic update, owner activation, or external-audit
  result. The current closure cap is 4096 objects and the transfer uses the
  existing 512 MiB sync budget.
- **shipped** — the no-GitHub outage demo (D-0081). `tools/
  no_github_outage_demo.sh` is a real, narrated shell script — driving
  the compiled `mini` binary, never a library call — that carries three
  identities through the entire spine in one continuous run: identity,
  the keystone proof point (`mini keystone run` — D-0369, channel,
  range-bound presence, reward), KEL trust, governed merge, release, two
  independent attestations, install, a passing health check — then a
  second, deliberately broken release through the identical path that
  fails its health check, auto-rolls back with no manual intervention,
  and leaves an independently-verifiable clean event log. Exercised by
  `cargo test --workspace` via `tests/no_github_outage_demo.rs`, which
  runs the script itself as a real subprocess so a broken demo fails CI
  like any other regression. Honest limit: this environment has no
  controlled way to actually sever GitHub reachability and verify
  nothing breaks —
  the claim rests on the codebase's dependency graph (no GitHub-API
  client dependency exists anywhere) plus this script's own successful
  run, not a live firewall drill.
- **shipped** — `mini keystone run --peer-home <path>` (D-0369), the CLI
  entry point for `docs/BETA_STATUS.md` item 4's "standalone CLI
  harness": identity, encrypted channel, real challenge-response
  range-bound presence (D-0368), and reward, driven by the actual `mini`
  binary against two real, persisted `mini` homes (previously only
  reachable via `cargo run -p mini-keystone --example keystone`). Both
  homes get their own durable `FileReplayGuard` (D-0366/D-0367) at
  `<home>/replay-guard.log`, so running the command twice against the
  same two homes exercises real cross-invocation persistence, not just
  an in-memory guard. Supports `--json` (D-0078's envelope shape). 3
  tests in `crates/mini-cli/src/keystone.rs`.
- **shipped in this proposal (D-0430)** — Batch 5's chronological local
  object-index slice is now bounded on both shipped backends. The existing
  authoritative `idx/time/<20-digit-timestamp>/<object-id>` rows remain
  unchanged; `FsBackend` adds a local, disposable `ordered/time-v1` side index
  consisting of one sorted fixed-width base plus a strictly bounded 1,024-row
  append delta. An OS-backed cross-process lock, checksummed manifest, and
  one-entry journal recover interrupted writes; missing/truncated/inconsistent
  files rebuild from authoritative metadata. Every query result is rechecked
  against its metadata row, so the side index never becomes authority.
  `Backend::list_meta_prefix_page` and `Store::since_page` add stable forward
  pagination using a `(timestamp_ms, object_id)` cursor; equal timestamps do not
  duplicate or disappear. `Store::recent` and `since_page` reject limits above
  1,024. Memory/Fs ordering parity, out-of-order writes, reopen, concurrent
  threads and independently spawned process writers, rebuild, partial tails,
  missing bases, journal recovery, compaction,
  cursor/limit abuse, and symlink refusal are tested. Honest limits: legacy
  rebuild and compaction are full-history maintenance under a local lock;
  compatibility `Store::since` remains unbounded; only `idx/time` is accelerated;
  timestamps are ordering hints, not freshness; a later/backdated arrival can
  sort before an issued cursor, so pages are not a lossless sync frontier;
  physical weakest-device measurements, non-Unix directory-durability
  semantics, and cross-index transactions remain follow-up.
  Completeness assumes all local time-row writers use this version's `FsBackend`;
  an older concurrent binary, downgrade, or manual filesystem mutation can bypass
  the side index and requires `rebuild_time_index()`. No remote index, daemon,
  dependency, object-wire, sync, ranking, payment, or governance change.
- **shipped** — Git SHA-256 export bridge (`mini_forge::git_export`),
  Batch 1's remaining deferred item. Exports a commit chain (commit → tree
  → blobs, recursively through every ancestor) as real git SHA-256-object-
  format bytes/ids — verified in `tests/git_export.rs` against the actual
  `git` binary (`git hash-object`, `git mktree`, `git commit-tree`), not
  just self-consistency.
- **shipped (D-0418)** — Git SHA-256 import bridge (`mini_forge::
  git_import`), Batch 5's import half. Consumes already-parsed `GitObject`s
  (the same shape export produces), verifying every claimed id against its
  actual SHA-256 digest before trusting it. Blobs/trees are re-signed by
  the importer with content bytes preserved exactly; commits use the
  existing, unmodified `commit()` so an imported commit is shape-identical
  to a native one except for its signed author, which is always the
  importer — a real `did:mini` signature cannot claim authorship the
  importer was never handed the key for. The original git commit's id and
  author/committer are preserved separately in a linked
  `GitImportProvenance` object, never smuggled onto the commit's own
  strict shape. `tests/git_import.rs` proves byte-identical round-trip
  content fidelity, importer re-attribution, tamper rejection, and
  rejection of non-canonical commit headers (`gpgsig` etc.). Not built: a
  real "clone a repo and walk its object graph" driver (this consumes
  already-parsed objects, it does not fetch anything), merge/rename/
  submodule/LFS/signed-tag support, and a governed-adoption ceremony for
  when imported history is allowed onto a real branch.
- **shipped (D-0407, issue #266)** — Forge-native contributor coordination:
  signed working-group charter proposals, task briefs, deterministic local
  task suggestions, expiring work claims, and exact-state technical-review
  handoffs, exposed through `mini team` and `mini task`. Merged to `main`
  (`crates/mini-forge/src/coordination.rs`, `crates/mini-cli/src/
  coordination.rs`); D-0431 corrects the Decision Log's own status field,
  which had drifted out of sync with the merge. This is coordination
  evidence only; no team delegation, automatic recruitment, personnel
  directory, approval, canonicalization, release, owner adoption, or Forge
  cutover is implemented — `mini team propose` still structurally refuses
  any lifecycle beyond `proposed`/`incubating`, and nothing converts a
  charter's `domain_paths`/`reserved_actions` into an actual
  `governance::Policy` modifier (issue #263, still open). The branch proves
  local object verification and a two-home shared-store CLI flow; live
  multi-machine exchange and external review remain follow-up work.
- **not started** — `mini-devd` (local daemon), machine-readable
  `STATUS.md`/roadmap generation (Batch 1's remaining deferred items);
  wiring `mini-installer` into an actual running system (Batch 4's own
  named next step, the caller's job by design); the rest of
  Batch 5 (a genuinely bounded `FsBackend::list_meta_prefix_last`, a
  bounded/paginated forward range scan for `Store::since`, distributed
  build workers, GitHub import/export mirror
  automation). Native exact retrieval is shipped only as the bounded
  one-shot path described above; pagination, persistent serving, discovery,
  and a production update channel remain open.
- **partly active, mostly specified** — the founder-supplied Governance Pack
  v1.0 plus the v1.1 charter delta (`docs/governance/`, `forge-native/`,
  `governance/`; D-0082–D-0084): ~50
  normative process/specification documents, five RFCs, and JSON Schemas
  for a future signed Forge-native governance-object encoding, all
  explicitly subordinate to `docs/FOUNDER_DIRECTIVES.md`/
  `docs/INVARIANTS.md`/`docs/DECISION_LOG.md`. The only things actually
  *active* are the GitHub issue forms, the content-addressed non-authorizing
  Primary AI Engineer Charter and `AGENTS.md` adapter, security/dependency
  settings, a temporary Founder-operated pull-request-only `main` profile,
  a blocking candidate baseline, a canonical base-branch evaluator for later
  PRs, and live CODEOWNERS routing to the Founder with zero required approval.
  The scoped-team `CODEOWNERS.template` remains inert until those humans exist. See
  `docs/GOVERNANCE_PACK_INTEGRATION.md` for the full compatibility
  matrix and what's staged vs. founder-only.

## 11. Discovery / search

Not one of the nine `docs/INVARIANTS.md` domains — a founder-adopted
2026-07-18 direction (`docs/research/
MININET_NATIVE_INTAKE_PUBLIC_COMMONS_AND_OPEN_WEB_SEARCH_20260718.md`)
naming forge/storage/search/social-network/governance/crypto-anonymity as
the top development priority.

- **partial** — MiniSearch, independent open-web search (D-0312):
  founder decision that Mininet builds and operates its own crawler/
  index/search stack — free public search as a commons entitlement
  (D-0311), no pay-to-rank organic results, no mandatory
  personalization (`PersonalizationPolicy::None` default), retrieval
  relevance kept structurally separate from spam/malware/legal/user-
  filter layers so a restriction is always an explicit
  `AvailabilityState` reason rather than a silent ranking penalty, and
  architected for plurality (multiple index segments, multiple
  forkable ranking profiles, federated query merging, local
  re-ranking) so MiniSearch cannot itself become a second search
  monopoly. `mini-web-types` (D-0316) is the first code slice: pure
  shared vocabulary for canonical URLs, crawl observations,
  `AvailabilityState`, `RestrictionReason`, `RankingProfile`,
  `PersonalizationPolicy::None` as the public default, `SearchResult`,
  and `RankingExplanation`. `mini-crawler` (D-0317) is the second code
  slice: deterministic crawler planning and URL admission policy only —
  bounded same-host frontiers, explicit robots exclusions,
  depth/queue/URL-length limits, HTTPS-only by default, and no network
  client, parser, JavaScript execution, storage, indexing, ranking, or
  payment logic. `mini-crawler-fetch` (proposed D-0425) is the separate
  execution layer for one admitted request: a real platform-TLS HTTP(S)
  backend with automatic redirects and decompression disabled, manual
  redirect resolution, fresh DNS resolution and public-address validation
  at every hop, DNS pinning into the HTTP client, strict time/body/port/
  redirect limits, explicit robots authorization that fails closed while
  unknown, supported-media admission, and a canonical transcript-derived
  `CrawlObservationId`. It is **not** a crawler service: no robots parser or
  cache, politeness clock, durable frontier, process sandbox, extraction
  wiring, index pipeline, JavaScript, payment, or proof that claimed work was
  useful. `mini-web-extract` (D-0371, Track E4) is the third code
  slice: a pure, hand-rolled static-HTML extractor (`extract(html: &str)
  -> PageExtract`) over already-fetched text — title, headings, visible
  text, links (unresolved `href`/anchor text), `<html lang>`, meta name/
  content pairs, `rel=canonical`, a BLAKE3 content digest, script/iframe
  counts, absolute-URL script-src hosts, and a hidden-text byte count for
  a later ranker to weigh, not this crate to judge. `<script>`/`<style>`/
  `<noscript>`/`<template>` content is always skipped as opaque bytes,
  never parsed as markup or executed — but this is "sandboxed-in-
  principle," not sandboxed today: no process or Wasm isolation wraps it
  yet, an honest gap the crate doc names explicitly. Still no lexical
  index, ranker, query service, search UI, network exchange, crawler
  runtime that actually fetches pages, or federated/distributed layer.
  Explicitly a distinct system from
  payment logic. `mini-lexical-index` (D-0405, Track E5) is the lexical
  index slice: a deterministic, immutable inverted index over document
  fields (title/body/url) with phrase positions, built from
  `(UrlId, field text)` documents into a content-addressed `IndexSegment`
  (BLAKE3 `IndexSegmentId`), with `term_documents`/`phrase_documents`
  structural queries, canonical `to_bytes`/`from_bytes` that enforce
  canonical form on decode, and an `IndexManifest`. No ranking, scoring,
  crawler, fetcher, extractor, query CLI, network, or storage backend, and
  no payment/provider/ranking-authority field — the index records what text
  exists where, never what it is worth. Its determinism (same documents →
  byte-identical segment and id, regardless of order or host) is what makes
  D-0312's plurality real. `mini-ranker` (D-0406, Track E6) is the
  transparent ranker: `rank(index, corpus, profile, query, now_ms,
  max_results)` scores matches with six deterministic integer signals
  (lexical, phrase, basic link, freshness, originality/duplicate removal,
  domain diversity), combines them under a versioned forkable
  `RankingProfile`, and returns `SearchResult`s each carrying a per-signal
  `RankingExplanation`. Four D-0312 invariants are structural: no
  pay-to-rank (no payment input exists in `rank`), no personalization by
  default (no per-user state), availability filtered out rather than scored
  down, and byte-deterministic ordering (integer-only scoring, explicit
  `now_ms`, UrlId tiebreak). `mini-query` (D-0420, Track E7/E8) closes the
  last two Track E sub-tracks: `parse_query` is a deterministic parser over
  a fixed grammar (`"exact phrase"`, `-excluded_word`, `site:`/`host:`,
  `before:`/`after:` dates with an exclusive `after:` boundary, `lang:`,
  `type:`; malformed filter tokens are dropped silently rather than
  failing the whole query), and `search` composes that output with the
  *unmodified* `mini_ranker::rank` by cloning the caller's `Corpus` and
  relabeling any document a parsed filter excludes to
  `AvailabilityState::Restricted(RestrictionReason::UserFilter)` — reusing
  `rank`'s own existing exclusion path rather than adding a second one, so
  a `site:` filter and a robots exclusion are excluded through the
  identical mechanism. Each result is wrapped in a `ResultProvenance`
  carrying the `CrawlObservationId` it came from (via a new
  `DocumentContextTable` — language/media-type/source-observation facts
  neither the index nor the ranker corpus holds) and the caller-supplied
  `IndexSegmentId`; the ranking profile and per-signal explanation were
  already on `SearchResult` from E6 and are not duplicated. Still no CLI
  binary wiring `parse_query`/`search` to real stdin/argv or search UI.
  Explicitly a distinct system from `mini-private-index` (D-0310), which
  is not to be repurposed as the general web index. See `docs/research/
  MININET_NATIVE_INTAKE_PUBLIC_COMMONS_AND_OPEN_WEB_SEARCH_20260718.md`.
- **shipped, wire format + local merge/rerank/history only** —
  `mini-search-federation` (D-0422/D-0423/D-0424/D-0426, Track
  F1/F2/F3/F4/F7 of distributed search, issue #175): the signed,
  content-addressed exchange format two Track F peers need before any
  federation can be built, plus deterministic merging of per-provider
  query results, plus local re-ranking under a caller's own profile,
  plus a local snapshot-history index. `publish_crawl_
  observation`/`read_crawl_observation` (F1) wrap a `CrawlObservation`
  in a hand-rolled canonical codec (mirroring `mini-lexical-index`'s own
  `Writer`/`Reader` discipline) and sign it as a `mini_objects::Object`.
  `publish_index_segment`/`read_index_segment` (F2) wrap an
  `IndexSegment`'s own already-canonical `to_bytes()`/`from_bytes()`
  (D-0405) directly — no second codec. Both readers reject the wrong
  object type and an encrypted payload; neither verifies the wrapping
  object's signature itself — that stays the caller's job via
  `mini_objects::Object::verify_signature`, the same two-step pattern
  every signed-object reader in this workspace already follows. No new
  pseudonym-signing scheme invented — a caller wanting a scoped rather
  than root signing identity already has SPEC-01 §10's
  `incept_pairwise_pseudonym`. `federate_query` (F3) runs the
  *unmodified* `mini_query::search` (D-0420) once per local
  `FederationSource`, then merges the per-provider results: concatenate,
  deduplicate by canonical URL keeping the higher-scoring copy (ties
  broken on provider-pseudonym bytes), sort by score with a
  canonical-URL-string tiebreak, truncate to `max_results` — proven
  order-independent regardless of source list order. `local_rerank`
  (F4) recomputes each already-merged result's score under a different,
  caller-chosen profile with no re-query, via a new `mini_ranker::
  rescore` export (D-0424) that shares its formula with `rank`'s own
  internal `combine` through a common private helper, so a rescored
  value is bit-for-bit what a fresh `rank` call under that profile would
  have produced — proven by a test that flips the winner between two
  documents engineered to win on opposite single-signal profiles.
  Diversity is deliberately not recomputed on re-rank. `SnapshotIndex`
  (F7, D-0426) is a local, in-memory per-URL observation history built
  from F1's own already-stored `CrawlObservation`s: `history`/`latest`/
  `at_or_before(ms)`/`between(after_ms, before_ms)` (the identical
  inclusive-lower/exclusive-upper convention `mini_query::ParsedQuery`
  already uses) and `distinct_versions` (only snapshots whose content
  digest actually changed from the previous one, filtering out repeat
  fetches of unchanged content). **F3/F4/F7's own inputs and outputs
  remain local — no query ever leaves the caller's machine.** F2b
  (D-0433, below) gives a source's `Corpus`/`DocumentContextTable` a
  signed wire form, and a separate crate, `mini-search-federation-net`
  (D-0432/D-0433), carries F1/F2/F2b *objects* (not queries) between two
  peers over a bounded, authenticated real transport and can assemble a
  pulled segment+bundle into a real `federate_query`-ready source; see
  the dedicated bullets below. No peer discovery or scheduling on top of
  that bounded pull exists yet. Real, tested (8
  F1/F2 integration tests including a tampered-payload case proving
  decode-success and signature authenticity are genuinely separate
  checks; 6 F3 integration tests including the order-independence and
  shared-URL-dedup cases; 5 F4 integration tests plus 2 new
  `mini-ranker` unit tests for `rescore`; 9 F7 integration tests
  including insertion-order independence and the unchanged-content
  filter). Segments are bounded to `mini_objects::MAX_PAYLOAD_BYTES`
  (8 MiB) with no splitting mechanism (`mini-media`'s superblock pattern
  is the precedent if that ever proves insufficient); `CrawlObservationId`
  is trusted as caller-supplied with no derivation rule enforced
  anywhere in this workspace yet; `federate_query` has no cap on
  concurrently-queried sources and no cross-provider trust weighting;
  `local_rerank` accepts only `FederatedResult`, not a bare
  single-provider result list; `SnapshotIndex` is entirely in-memory and
  per-process, not persisted/signed/shared. F6 (private query transport)
  Phase 1 is now shipped (D-0435, below) -- bounded, confidential-in-transit
  query/response only, explicitly **not** a private-information-retrieval
  scheme (the queried provider sees the exact query text). F5 now
  has its Phase-0 doctrine (D-0427) plus a completed **deterministic,
  valueless Phase-2 falsification model** (D-0428) in `tools/
  f5_phase2_model.py`, with adversarial tests and a byte-exact checked-in
  JSONL result vector. Phase 1 is only the already-existing linkable
  D-0417/D-0404 baseline, not anti-collusion code. The Phase-2 accounting
  shell passes finite-budget conservation, exact funding-source binding,
  retry/same-event replay, requester-funded issuer/auditor independence,
  cross-domain rejection, bounded state/input, and finality-isolation
  checks. Its decisive attack gate **fails**: 100 colluding requester/
  provider pairs with distinct roots/tags and genuine delivery drain 100%
  of a bounded protocol budget against a precommitted 10% ceiling. A
  second gate **fails**: when the realized audit seed is known while claim
  inputs remain variable, all 60 submitted IDs grind outside the 5% sample.
  A third gate, retained-state capacity (measuring configured rather than
  friendly observed capacity), **was failing** — 100,000 replay keys
  estimate to 9,600,000 bytes, above the 8 MiB ceiling — but that
  specific gate carried no adversarial content (unlike the two above, its
  own detail string named no attack) and was a plain configuration
  default left over budget rather than a deliberate finding;
  **D-0476 fixes it** (`make_policy`'s default drops to 80,000 keys,
  7,680,000 bytes, under the ceiling) without touching the two genuine
  collusion/grinding gates, which remain **fail** exactly as before —
  `phase3_authorized` stays `false`. D-0476 also explicitly declines a
  broader anti-collusion mechanism redesign: D-0428's own Required
  follow-up requires external mechanism-design review before any such
  proposal, the same category as roadmap R16 (Tokenomics, `outside`). A
  separate vector remains **partial** by design: two independently committed
  policies can pay the same event because Mininet has no global activity
  registry; preventing unwanted overlap needs an explicit privacy-
  preserving policy-family rule. Issuer/auditor operational independence,
  cryptographic unlinkability, semantic event uniqueness, and physical
  weakest-device CPU/memory remain unmeasured. The generated report
  therefore sets `phase3_authorized` to `false`; no production settlement-
  integrity/delivery-challenge/audit crate, credential, nullifier,
  subsidy, or real-value activation is authorized. Phases 3-9 remain
  unstarted; F6 still has no doctrine document. See `docs/design/
  f5-phase2-settlement-model.md` and `docs/design/
  federated-search-exchange-f1-f2.md`.
- **shipped** — `mini-search-federation`'s F2b (D-0433, Track F required
  follow-up, issue #175): `publish_corpus_bundle`/`read_corpus_bundle`
  wrap a source's declared `(UrlId, DocumentMeta)`/`(UrlId,
  DocumentContext)` entries for one `IndexSegmentId` in a signed,
  content-addressed object, reusing F1's shared URL/media-type codec
  (moved into `codec.rs` as part of this change — `observation.rs`'s own
  copies were deleted, not duplicated) rather than a second one. Neither
  `mini_ranker::Corpus` nor `mini_query::DocumentContextTable` exposes
  enumeration (only point lookup by `UrlId`), so this works on the entry
  pairs a caller already holds rather than introspecting an assembled
  table. Every `AvailabilityState`/`RestrictionReason`/
  `UnavailabilityReason` variant round-trips, including the two
  `#[non_exhaustive]` enums' current variants, with a future-variant-safe
  fallback. Bounded the same way F1/F2 are: per-field length caps (title,
  snippet, jurisdiction, language), a pre-allocation entry-count ceiling
  independent of `mini_objects::MAX_PAYLOAD_BYTES`. Real, tested (8
  integration tests: full round trip across every availability/
  restriction variant, empty bundle, wrong object type, encrypted
  payload, two independent oversized-field rejections, tamper detection,
  independently-keyed doc/context counts).
- **shipped** — `mini-search-federation-net` (D-0432/D-0433, Track F
  required follow-up, issue #175): bounded, authenticated real-transport
  delivery of `mini-search-federation`'s F1/F2/F2b signed objects between
  two peers over any `mini_bearer::Bearer`/`Channel`, plus assembly of a
  pulled F2 segment + F2b bundle into a real, owned source ready for
  `federate_query`. Does not reinvent a trust boundary — the actual
  transfer is `mini_sync::request_retrieval`/`serve_retrieval`,
  unmodified. Adds four things on top: (1) a tiny bounded advertisement
  exchange (`serve_source`/`pull_source`'s `request_advertisement` step)
  so a client learns which ids to retrieve — id strings only, capped
  count, no query terms, ranking profile, or free text ever cross the
  wire (that would be Track F6, still undesigned and explicitly out of
  scope); (2) a federation-specific post-check that `mini-sync`'s generic
  ingest alone doesn't give: every returned object must decode as F1
  (`CRAWL_OBSERVATION_TYPE`), F2 (`INDEX_SEGMENT_TYPE`), or F2b
  (`CORPUS_BUNDLE_TYPE`), and, when the caller names an expected
  provider, must actually be authored by that identity — objects that
  fail either check stay in the local store (the generic trust boundary
  is not forked) but are excluded from the caller-visible `trusted` set,
  proven by two dedicated tests using a noncompliant server that bypasses
  `serve_source`'s own type filter and a compliant server relaying a
  second, differently-authored provider's content; (3) `pull_from_sources`
  bounds how many distinct peers one federation-refresh session may
  contact (`max_sources`), refusing rather than truncating an over-long
  peer list; (4) `assemble_federation_source` finds the one F2 segment
  and the F2b bundle declaring that exact `IndexSegmentId` among a
  trusted id set, rebuilds a fresh `Corpus`/`DocumentContextTable` from
  the bundle's declared entries, and returns an `OwnedFederationSource`
  whose `as_source()` borrows a real `FederationSource` — fails closed
  (not silently) on zero/multiple segments or no matching bundle, proven
  by 4 dedicated tests. Real, tested overall (2 unit tests exercising the
  noncompliant-peer defense-in-depth paths that a compliant peer alone
  cannot reach; 9 integration tests including a real two-peer pull over
  an actual TCP socket mirroring `mini-sync`'s own `sync_over_tcp.rs`,
  and — the capstone — a live test proving an unmodified `federate_query`
  call merges one local source with one pulled over a real TCP socket
  and ranks them correctly by `inbound_links` under the identical
  profile). What's deliberately NOT here: peer discovery or connection
  setup (callers dial/handshake exactly as any other `mini_bearer`/
  `mini_sync` caller); scheduling or refresh policy; fault isolation
  across peers in one `pull_from_sources` session — the first peer that
  errors aborts the whole call; auto-discovery of which pulled ids belong
  to which provider/segment when a peer serves several segments at once.
  See `docs/design/federated-search-exchange-f1-f2.md`'s "F1/F2/F2b
  transport and assembly" section.
- **shipped** — Track F6 Phase 1: bounded, confidential-in-transit remote
  query transport (D-0435, `mini-search-federation-net`'s new `query`
  module, roadmap #175). `remote_query`/`serve_query` let a caller send a
  bounded raw query string, `RankingProfile`, and `max_results` cap to one
  already-dialed peer and get back ranked results computed by the
  unmodified `mini_query::parse_query`/`search` against the peer's own
  held index — no bulk index pull required for a handful of results.
  **Not** a private-information-retrieval scheme: the queried peer sees
  the query text in full; true query-content privacy is separate future
  work gated behind issue #72's external crypto review, the same gate
  Sphinx/Loopix sits behind. The anonymous Phase 1 path uses identity-free
  CH1; PR #296's optional named path is mutual authentication and therefore
  discloses a requester root or pairwise identity. Responses are not wrapped
  in signed `Object`s (live answers, not durable ones). Real, tested: local/
  remote equivalence; request/result/field bounds before encoding and after
  decoding; canonical URL/profile validation; requested-profile attribution;
  displayability preservation; unknown future wire tags failing closed;
  tamper rejection; and real `TcpBearer` socket coverage. See
  `docs/design/f6-private-query-transport.md`.
- **shipped** — Track F6 Phase 2: wire remote query results into F3's
  federated merge (D-0436, roadmap #175). `mini-search-federation`'s
  `federate_query` merge step (dedup by URL; a locally-computed result
  always beats a remote-asserted one for the same URL as of D-0496 below;
  otherwise higher score wins, ties break on provider pseudonym bytes) is
  now a standalone public function, `merge_federated_results`, with
  `federate_query` itself unchanged in behavior beyond that origin
  tiebreak. `mini-search-federation-net`'s new `remote_merge` module
  bridges a `remote_query` response into that same policy:
  `federated_result_from_wire` converts one `WireResult` into a typed
  `mini_query::ResultProvenance` and invokes the same canonical-field,
  multihash, URL, score, and displayability validator as the wire decoder,
  repeating typed score conversion as defense in depth. `merge_remote_results`
  folds a whole response into a caller's local/pulled results and fails closed
  on the first invalid entry. Its legacy provider tag remains caller-asserted
  for anonymous/out-of-band use. PR #296 adds a separate named path:
  `SearchQuery`-purpose `AuthenticatedConnection`, private
  `AuthenticatedQueryResults`, an endpoint-derived provider label stable across
  channels to preserve F3 determinism and prevent handshake grinding, and a
  sealed merge that accepts no caller-selected replacement label. Endpoint
  rotation intentionally rotates the label; provider honesty and cross-rotation
  continuity remain unsolved. See `docs/design/f6-private-query-transport.md`.
- **hardened (D-0496, PR #327 finding F-21)** — the federated merge no
  longer lets a remote peer's self-reported `relevance_score_bps` silently
  outrank this process's own independently-computed result for the same
  URL merely by claiming a bigger number. `FederatedResult` now carries a
  `ResultOrigin` (`LocallyComputed`/`RemoteAsserted`), private and only
  settable via `federate_query` itself (`LocallyComputed`, real
  `mini_query::search` output) or the new `FederatedResult::
  remote_asserted` constructor (`RemoteAsserted`, always, regardless of
  what a caller might otherwise want to claim) — no caller anywhere can
  forge the origin label the merge tiebreak now depends on. A hostile
  max-score remote assertion for a URL this process already scored for
  real can no longer win; two competing remote, unverified assertions
  still resolve by score as before (no local evidence exists to prefer
  between them — no ranking truth oracle is claimed). `mini-ranker`'s
  `rescore`/`local_rerank`'s documented, order-dependent diversity-signal
  reuse was reviewed against this same finding and found already honestly
  labeled (their own doc comments already say "callers wanting re-ranked
  diversity need a fresh `rank` call" rather than silently claiming
  freshness); no code change was needed there.
- **shipped** — `mini-intake-types` (D-0313, Track B1): pure Mininet
  Intake vocabulary — `IntakeEnvelope`, `SourceRecord`,
  `DerivedRepresentation`, `AuthorityClass`, `ReviewState`, `IntakeLink`,
  a deterministic wire codec. Real, tested (35 unit tests).
- **shipped** — `mini-intake` (D-0315, Track B2): the trusted intake
  coordinator — `intake_local_file` hashes a local text/Markdown file
  (BLAKE3), stores the immutable bytes and a fresh `Unreviewed`/
  `UntrustedExternal` `IntakeEnvelope` via `mini_store::Backend`, and
  deduplicates by content digest (a dedup hit returns the existing
  envelope untouched, even if its review state was already advanced —
  no automatic promotion *or* demotion). Real, tested (13 tests,
  including a real `FsBackend` persistence round-trip). No cross-process
  locking (same documented limitation `mini-store::FsBackend` itself
  carries).
- **shipped** — `mini-extract-protocol` + `mini-extract-host` (D-0319,
  Track B3): the isolated extractor protocol and process host. Mirrors
  `mini-pipeline-protocol`/`mini-build-runner-wasmtime`'s spawn/frame/
  mpsc-timeout discipline (D-0069) rather than depending on it —
  `run_worker` spawns the compiled `mini-extract-worker` binary as a
  genuine child process and speaks real length-delimited framing over
  its stdin/stdout, killing it and reporting `ExtractionError::Timeout`
  on a missed `max_wall_clock_ms` deadline, `ExtractorCrashed` on an
  early exit with no result frame, `OutputTooLarge` on a declared result
  over `max_output_bytes`. One built-in extractor
  (`ExtractorKind::PlainTextNormalize`, lossy-UTF-8-decode + strip
  control characters + collapse whitespace) proves the isolation host
  end-to-end; PDF/HTML backends are Track B4, deliberately deferred
  pending licence/security review. Process-boundary isolation only (no
  seccomp, no OS resource limits beyond wall-clock and output size) —
  honestly weaker than `mini-build-runner-wasmtime`'s real Wasmtime
  sandbox, documented as such. Real, tested (30 tests: 17 protocol wire
  tests, 5 extractor unit tests, 8 adversarial/integration tests against
  the real compiled worker binary). Not yet wired to `mini-intake`'s
  coordinator — that integration is later follow-up. No PDF/HTML
  support, no network client, no AI model — Track B4 remains not
  started. (D-0324: the `max_wall_clock_ms == 0` case in `run_worker`
  is now a deterministic immediate timeout rather than racing the
  worker's real round trip against a zero-duration channel wait, fixing
  an intermittent CI failure in the test asserting that behavior.)
- **shipped, prototype (D-0360, Track B5)** — `IntakeEnvelope::add_link`
  is now gated: it returns `Result<(), IntakeError>` and rejects with
  `IntakeError::LinkRequiresAcceptedReview` unless the envelope's
  `ReviewState` is already `Accepted`. Closes a real gap D-0313 shipped
  with: `add_link` was previously ungated, letting any freshly-intaken,
  `Unreviewed`/`UntrustedExternal` envelope attach any `IntakeLink`
  (`Issue`/`Object`/`Audit`/`Research`/`Profile`/`Post`/`Release`) —
  contradicting this crate's own "no authority merely from parsing" core
  rule. Still not built: PR B4 (PDF/HTML extraction backends, blocked on
  licence/security review) and any real workflow wiring this gate into
  `mini-intake`'s coordinator or a review UI — a caller must still drive
  `advance_review_state`/`add_link` itself.
- **shipped, prototype (D-0361, Track C1)** — `mini-commons-policy`: pure
  typed `PublicCommonsPolicy`/`Entitlement` (`FreeProtocolRight` or
  `Unsupported`, deliberately no paid variant) turning the research
  doctrine's "speech, reading, and public participation are never
  paywalled" claim into a testable value.
  `commons_policy_for(WalletStanding)` proves, by ignoring its own
  input, that no balance or governance weight changes the result — a
  zero-MINI account and a `u64::MAX` account get the identical policy.
  `search_public_index` is honestly `Unsupported` (no search index
  exists yet; Track E). Two of the doctrine's five required properties
  (paid providers cannot suppress unpaid public objects; paid
  protection does not improve organic ranking) are not provable by this
  crate alone — no provider-settlement or ranking layer exists yet to
  test against (Track C4, Track E backlog); documented as open rather
  than silently assumed. Not yet wired into any real gating call site.
- **shipped, prototype (D-0362, Track C2/C3)** — `mini-commons-policy`
  gains `ContributionBudget` (Track C2): opt-in, bounded, visible,
  revocable local storage/bandwidth/CPU/battery/network/background
  contribution, defaulting entirely opted-out. Pure data — no scheduler,
  throttle, or sensor reads it yet, so declaring a budget today has no
  runtime effect. Also adds a real integration test (Track C3,
  `tests/social_commons.rs`, `mini-social` et al. as dev-dependencies
  only) that drives `mini-social`'s actual `publish_profile`,
  `publish_wall`, `publish_comment` (reply and nested comment), and
  `set_reaction` for a freshly-incepted, never-funded identity and
  shows every call succeeds — the operational half of "ensure public
  view/post/comment/reply/react paths do not require payment" that
  D-0361 alone (crate-only) could not demonstrate.
- **shipped (D-0429)** — `mini-social` gains a canonical, bounded `POST`
  model — `Post`/`PostKind`(`Plain`/`Media`)/`decode_post`/`publish_post`/
  `publish_media_post`/`resolve_post`/`MAX_POST_BYTES` — used by every
  producer and reader in this workspace, not left as an optional path
  alongside old raw ones: `mini-desktop`'s previously hand-built,
  unbounded `publish_media_post`/`post_text` are rewired onto it, and
  `mini_social::feed` now structurally validates every candidate via
  `decode_post` instead of admitting anything tagged `POST` by type
  alone. New leaf crate `mini-intake-social` composes this with
  `mini-intake` to close Track B5's remaining gap named in
  `mini-intake`'s own module docs ("no publication linking (Track B5)"):
  `publish_accepted_intake_as_post` takes an already-`Accepted`
  `IntakeEnvelope` (text/Markdown only, the only kinds Track B2 ever
  stores), publishes its source bytes as a real signed `Post` — now
  re-verified against the envelope's own declared digest/length/intake
  id via `mini_intake::read_verified_source_bytes`, not merely fetched
  by digest key, since a content-addressed backend can silently
  "repair" a blob under a key to different bytes — and returns the
  matching `IntakeLink::Post` target. `mini-cli` gains `mini intake
  add|show|advance|publish-post`, a real developer-facing caller driving
  the whole pipeline as one visible workflow, now idempotent and
  crash-recoverable: an OS-backed per-intake-id lock plus a persisted
  publish journal mean a crash between signing and completing an attempt
  is recovered by reusing the exact signed bytes on retry rather than
  signing a second, distinct, still feed-eligible orphan post, and a
  second `publish-post` call (or a concurrent one) returns the existing
  post instead of duplicating it. `IntakeEnvelope::add_link` is now
  idempotent (exact-duplicate no-op) and bounded at construction time,
  not only at decode time. All four of these hardenings were found by an
  exact-head AI-assisted review posted on the open PR (evidence, not one
  of the required human approvals) and verified against the actual code
  before being fixed. Intake material lives under a separate
  `<home>/intake` `FsBackend`, distinct from the signed-object `--store`
  path. No `--json` support yet (matches `identity`/`kel`/`repo`/`pr`/
  `sync`'s existing convention). `ReviewState::Accepted` remains a local
  workflow state only — no reviewer identity, signature, or reason is
  captured; a `mini-desktop` UI surface for the same workflow, and
  signed review attestations, both remain not built. See
  `docs/DECISION_LOG.md` D-0429.
- **shipped (D-0484)** — the crash-recovery publish journal above now
  verifies a recovered object is genuinely *this* envelope's own post
  (same author, same exact text) before ever trusting it, via new
  `mini_intake_social::verify_recovered_post_matches_intake`, closing a
  founder-vision-review finding (F-09): previously any well-formed,
  validly-signed `mini-social` object found at the journal path (keyed
  only by intake id) was trusted unconditionally, so a stale journal
  from an unrelated earlier run, a path-construction bug, or a
  substituted file would have been silently inserted and linked. See
  `docs/DECISION_LOG.md` D-0484.
- **shipped, prototype (D-0363, Track C4)** — `mini-commons-policy`
  gains `service_quote_for(entitlement, tier, prices, payload_mb,
  storage_days)`, the paid-service boundary against `mini-resource-pricing`
  (the crate's first production consumer). `PrivacyTier::Direct` is
  never quoted regardless of entitlement; every other tier is quoted
  identically to calling `mini_resource_pricing::quote` directly,
  regardless of entitlement — proving "only additional external service
  is quoted and settled" as asked. This is a necessary structural
  precondition for D-0361's still-deferred "paid providers cannot
  suppress unpaid public objects" property, not a proof of it — no
  provider-settlement layer exists yet to test the full claim against.
- **shipped, prototype (D-0364, Track D1/D2)** — new crate
  `mini-publication-policy`: `PublicationProfile` (Track D1) turns
  "visibility, attribution, transport, and persistence as independent
  choices" into a typed value with no cross-field validation of its own
  — every one of the 3 × 2 × 4 × 3 = 72 combinations constructs, so no
  future edit can silently couple two dimensions without a visible type
  change. `publication_routing_plan_for` (Track D2, renamed from
  `achieved_result_receipt_for` by D-0490 -- see below) is a thin
  composition of `mini-transport-policy::route` (fail-closed protection-
  property check) and `mini-resource-pricing::quote` (pricing), adding
  no new routing or pricing logic of its own; `quote` is `None` exactly
  at `PrivacyTier::Direct`, matching D-0363's "free base tier is never
  quoted" convention. Publishes nothing — no object store, no bytes over
  `mini-relay`/`mini-bridge`, no payment execution; `Attribution::
  Anonymous` is a declared intent the type does not itself enforce
  (D1's independence requirement forbids baking a
  `CounterpartyIpHiding`/`WhoTalksToWhomHiding` request into the type).
  Tracks D3-D6 (source-hiding path, mixed transport, suppression-
  resistant replication, unlinkable settlement) remain separately
  scoped; D3 and D5 are now shipped below, D4 is gated on a research/
  threat-model prerequisite, D6 is not started.
- **shipped, prototype (D-0365, Track D3)** — `mini-publication-policy`
  gains `source_hiding_publication_path_for`: plans `mini-relay` roles
  (`[Entry, Rendezvous]`) for a profile's publication by composing
  `mini-transport-policy::route` and `mini-relay::
  roles_for_route_decision` unchanged, adding no new routing/relay
  logic. Deliberately not gated on `Attribution` — network-counterparty
  hiding and identity-root disclosure are orthogonal, so an `Attributed`
  profile gets a source-hiding path exactly as readily as an `Anonymous`
  one. Fails closed at two layers: `Direct` tier is rejected by `route`
  itself (`CounterpartyIpHiding` needs at least `Relayed`); `Mixed`/
  `Burst` pass that check but are rejected by `mini-relay` (mix network
  not implemented, gated behind D-0047/D-0305). Still a role *plan*
  only — no relay identity is contacted, no `DeliveryAssignment` is
  produced; turning a role list into a real, discoverable relay path
  remains not-yet-scoped follow-up.
  **Renamed for honesty (D-0490)** — the D-0364 type above was named
  `AchievedResultReceipt`, which a caller reading only the type name
  (not its own prose docs) could reasonably mistake for proof a
  publication happened; it is, and always was, a routing plan and a
  quote, produced before any bytes move. Renamed to
  `PublicationRoutingPlan` (its `achieved` field to `achievable`, and
  `SourceHidingPublicationPath`'s field to match) so the type's own
  name states what it is (F-15). `mini-transport-security::
  ExecutableTransport` gained the same discipline from the other side:
  its variants now carry a private `Sealed` token, so no caller outside
  `mini-transport-security` can construct one except by calling
  `executable_transport` itself -- the Mixed/Burst rejection that gate
  performs can no longer be silently bypassed by manufacturing the enum
  value directly. See `docs/DECISION_LOG.md` D-0490.
- **shipped, prototype (D-0372, Track D5)** — new crate
  `mini-replication-policy`: closes the distribution-planning gap
  `mini-erasure`'s own docs named as unstarted. `plan_placement` assigns
  each shard of a `mini_erasure::ErasureParams` encoding to its own
  distinct `did_mini::Did` holder (so no single holder's removal/freeze/
  coercion costs more than one shard); `plan_repair_placement` replaces
  exactly the holders `mini_erasure::plan_repair` found missing with
  fresh holders distinct from every remaining holder in the same plan,
  keeping the diversity invariant intact across repairs, not just at
  first publication; `select_retrieval_set` picks a deterministic
  default subset for a retrieval client to query. An end-to-end
  integration test actually encodes a file, places it, loses three of
  seven holders, repairs both shard bytes and holder assignments, and
  reconstructs the original data by querying only the named holders —
  proving the bookkeeping lines up with real shard bytes, not just
  indices. No shard bytes, network I/O, or transport touched (stays
  `mini-erasure`'s and a future `mini-net`/`mini-relay` caller's job);
  distinctness is `Did` equality only, so a single operator controlling
  many `Did`s defeats it — the same project-wide Sybil-resistance gap
  (#18), not solved here. Track D6 (unlinkable settlement research)
  remains separately scoped and not started.

## Client coverage

- **partial** — `mini-desktop` is now a real Windows-first egui reference
  client. It includes root/public-account onboarding, a DPAPI-protected local
  identity vault, signed profiles/walls/follows/posts/comments/reactions/
  communities, local feed assembly, chunked-media publishing, offline object
  bundles, foreground encrypted direct-TCP sync, and a manual Inbox beta with
  DPAPI-protected conversation capabilities and selected-route private sync.
  The People workflow now adds opt-in LAN profile announcements, signed local
  profile sync, name/DID search, one-click signed follow actions, mutual-friend
  state, profile photos, and owner-selected optional location/age/custom public
  fields. Nearby announcements remain explicitly unverified until signed
  objects are synced. Desktop roots now use a separately DPAPI-protected,
  root-delegated primary device for social signatures; verified sync carries
  both KELs. One 60-second visible window accepts multiple bounded connections,
  and **Add friend** automatically delivers the locally durable signed follow
  when the exact verified DID still has a nearby endpoint. A Windows-only real
  TCP test proves two independent roots complete profile verification and
  signed-follow delivery through one visible window.
  Diagnostics (D-0520) runs the real protocol code on the user's own machine
  and shows the result: 24 checks over `mini-selftest` covering identity,
  storage, social objects, chunked media, encrypted messaging, two stores
  converging over a real loopback socket, a governed two-approval merge,
  erasure-coding recovery and storage proofs. Nine of them establish a
  *refusal* (one approval does not reach the two-approval floor, an approval
  bound to one commit does not carry to a substituted one, a second
  conversation's key reads none of the first one's messages). The same suite
  is `mini selftest`, and CI runs it.
  Version & install (D-0520) reads the same `mini-windows-setup` state
  `mininet-setup.exe` writes: installed version and package digest, rollback
  target, and where program files and user data each live. It can re-hash
  every installed file against its manifest and roll back to a version already
  on disk after verifying that version first. It cannot check for updates,
  fetch a release, or install one (INVARIANTS U1).
  It remains a reference client rather than a production release: no secure
  Inbox prekey/ratchet protocol, asynchronous mailbox delivery,
  calls, automatic Internet relay/NAT traversal, Internet-wide name directory,
  search, forge administration workflow, hardware-backed key custody,
  code signing, or independent security review.
- **partial** — Windows packaging and install (D-0520, `mini-windows-setup` +
  `mini-setup` + `packaging/windows/`). `mininet-setup.exe` is a real
  double-click installer: per-user, no administrator, no service, no network
  code in its dependency tree, every file verified out of the package and
  re-read and re-hashed from disk before activation, an approval naming one
  exact manifest digest, `mini_forge::check_no_rollback` on activation, an
  atomic pointer swap into versioned directories, Start Menu and Apps &
  features integration, and uninstall that keeps identities unless explicitly
  told otherwise. `mini windows pack` builds reproducible containers plus a
  readable manifest carrying BLAKE3 and SHA-256 per file, so a user can
  re-check every byte with `Get-FileHash` without running a Mininet binary.
  Not done: Authenticode code signing (so SmartScreen warns on first run, and
  is right to), bit-reproducible compiler output for the binaries inside the
  container (SPEC-11), a per-machine install, installer localization,
  and wiring `mini-update`'s adoption/provenance gates to this install path.
- **not started** — mobile and browser clients.

See `docs/PLATFORM_PRODUCT_ARCHITECTURE.md` for the unified product shell,
backend composition, maturity matrix, and implementation order.
A Windows-first desktop reference client exists; a browser client is not implemented.
`docs/UI_BETA_PLAN.md` is a plan, not code, for those. An Android client
foundation exists: a `mini-ffi` UniFFI command/event boundary plus a thin
Jetpack Compose onboarding shell, stopping at `RootCreationReady` with no
key or identity faked. This remote environment has no
JDK/Android SDK/NDK/Gradle/emulator, so only `mini-ffi`'s (and
`mini-social`'s/`mini-bearer`'s) own Rust side is verified here; Gradle
sync, APK assembly, and emulator/device tests remain unrun in every
environment used so far. A 9-slice beta roadmap (hub issue #196, target
~PR #200, D-0333) is scoped in `docs/mobile/ANDROID_FOUNDATION.md`.
Rust-side work is shipped through slice 5: an Android Keystore signer
adapter and root-to-device delegation ceremony (issue #197,
D-0334/D-0335); encrypted persisted app state surviving process death
via a caller-supplied `StorageCipher` (issue #198, D-0337/D-0338);
two-party device enrollment/revocation with no shared-secret transfer
(issue #199, D-0339); a bounded, capability-scoped, signed LAN/QR
pairing offer/acceptance protocol composing PR #170's follow graph
(issue #200, D-0340); and, in `mini-bearer`, the MTU-bounded
chunking/reassembly a BLE-backed `Bearer` needs to carry a frame across
GATT's small ATT MTU (issue #201, D-0342), now driven by a real, tested
`impl Bearer`: `android_ble::AndroidBleBearer<R: BleRadio>` (D-0374)
turns any `BleRadio` implementation into a full bearer, proven against an
in-memory mock radio (multi-chunk round-trips, in-order multi-frame
delivery, disconnect handling, tiny-MTU stress). `mini-ffi::ble`
(D-0375) now exposes that across the UniFFI boundary itself: a
`callback interface BleRadio` Kotlin can implement and a `BleBearerHandle`
UniFFI object wrapping `AndroidBleBearer` that Kotlin drives with
`send`/`recv`/`try_recv` — but still no real Kotlin
`BluetoothGattServer`/`BluetoothGattCallback` implementation of that
callback interface, so still no real Bluetooth hardware anywhere in this
environment. Dependency verification is also done: `cargo-deny`
installed and run for real for the first time, `deny.toml` genuinely
clean rather than an unverified guess, CI's `dependency-deny` job now
actually enforcing it (issue #203, D-0341). Issue #198's persistence
slice now has real Kotlin-side wiring (D-0370): `AndroidKeystoreCipher`
(`app/android/app/src/main/java/org/mininet/app/
AndroidKeystoreCipher.kt`) implements `StorageCipher` with a
non-exportable AES-256-GCM `AndroidKeyStore` key, and `MiniViewModel`
calls `RootCore.restore`/`persistState` around it, so a killed and
reopened app process now restores the same root/device identity rather
than losing it — a distinct `RestoreFailed` UI state (never a silent
fresh identity) covers the case where a persisted blob exists but
cannot be decrypted. Issue #200 now also has a real Android-facing bridge
(D-0373): `RootCore` owns the foreground listener and signing keys; the
Compose home screen renders or captures a signed expiring QR, performs the
same-LAN acceptance off the UI thread, creates signed follow objects on
both phones, and persists contacts plus replay memory. QR rendering/decoding
uses offline-only ZXing Core 3.5.4 and the system camera contract; no
telemetry or Play Services SDK is added. This is not yet a real-device
claim: CI must first compile the Kotlin, then two physical phones must prove
the camera/LAN path. The remaining mobile gaps include full profile/feed
sync, BLE, foreground-service/background policy wiring, hardware-backed
signing, and real multi-device tests — those, plus Gradle/emulator
verification of these Kotlin files (no
JDK/Android SDK/NDK/Gradle/emulator exists in this environment; Android
CI's real `assembleDebug` step, issue #204, is what actually verifies
Kotlin compiles) and the Android app's own dependency-verification
metadata, are Codex/the founder's local-machine half of the division of
labor stated in hub issue #196.
Beta explicitly means "builds, installs, golden path works, full Rust
suite green" — not that the custody layer has cleared external review
(D-0047 gate).

`mini-ffi` gained a second capability adapter beyond pairing (D-0539):
`RootCore.send_message`/`scan_conversation` bridge `mini-messaging`'s
sealed-envelope send/scan into the same persisted-state pipeline
(`PERSIST_VERSION` 2 → 3), with `signature_verified` deliberately scoped
to only ever validate against this process's own root and a device that
root's *own current KEL* actively delegates — never another person's,
which this module has no way to fetch, and never merely a device this
process happens to hold locally (a pre-merge review finding: those two
things can diverge via the cross-device enrollment path). `MainActivity.kt`'s
`HomeScreen` also gained a device list with confirm-before-revoke, the
first UI caller of `RootCore.revokeDelegatedDevice` since it shipped under
D-0335. `ConversationSecretHandle` crosses the FFI boundary as an opaque
UniFFI `interface`, not a `dictionary`, so neither generated Kotlin nor
Rust `Debug` output can print the raw conversation key. Same standing
limit as the rest of this section: the Rust side is tested (9 new tests,
72/72 green, clippy clean, UDL round-tripped through real `uniffi-bindgen`
Kotlin generation), the Kotlin UI change is not Gradle/emulator-verified
in this environment.

## 12. Edge / provider layer (Founder Directive 18, D-0352)

**shipped (Wave 1, D-0400)** — `mini-provider`: `ProviderDeclaration`
(with the four mandatory-honesty fields — `CustodyPosture`,
`FreezePowers`, `DeathDisposition`, `ExitTerms` — non-`Option` by
design), `EngagementGrant`, the device-local-only `LocalProviderPolicy`
off switch (no network-wide equivalent, INV-18-05), and the
`ProviderRanker` discovery trait (no canonical registry type,
INV-18-04). Pure data and structural well-formedness checks only — the
protocol never judges whether a provider is honest, licensed, or safe
(T2). Binding a declaration/grant to a real signed, content-addressed
`mini_objects::Object` and verifying a grant's `holder_commitment`
against a presented secret are not built yet.

**shipped (Wave 2, D-0402)** — `mini-engagement`: the general escrowed-
work state machine (`Offered → Accepted → Milestone* →
Completed/Disputed/TimedOut`), deliberately generic with no per-industry
variant (non-negotiable #10). Wraps a real, already-signed
`mini_settlement::PaymentClaim` and tracks released amounts against it,
never exceeding the claim's total. `timeout()` is a real function
encoding "every state has an edge back to the payer," not a convention.

**shipped (D-0403, roadmap #226)** — `mini-engagement::settlement::
canonical_completion_status`: reconciles `escrow_claim` against a real
`mini_settlement::CanonicalLedgerView` (via `mini_settlement::reconcile`)
and combines that with local `EngagementState`, so a caller can tell a
locally-recorded `Completed` from one the canonical ledger actually
agrees happened. Read-only, mirrors `reconcile` exactly — never submits
the claim anywhere and never finalizes anything itself. What is still
missing: getting the claim *in front of* a canonical ledger in the
first place (no networked chain-execution engine exists yet, roadmap
#36-#45), so today this has nothing real to reconcile against outside
tests.

**implemented and tested (Wave 4 Tier 0, D-0404, roadmap #227)** —
`mini-attest`: explicitly linkable engagement-proven reviews. A provider
can issue a signed, content-addressed `EngagementCompletionReceiptV1`
only when `mini-engagement` reports `CanonicallyCompleted`; verification
repeats that check against the caller's original engagement and
`CanonicalLedgerView`, verifies the provider KEL, checks the grant was
active at completion, and binds the receipt to the terms/declaration,
claim digest, holder commitment, review subject, and expiry epoch. The
grant's pairwise subject signs `SignedReviewV1`; a holder token is
presented separately and a verifier-local `ReviewRegistry` rejects the
same receipt/subject twice. The stable API label is
`LINKABLE_TIER_0`. Public receipt/review bytes omit payment amount,
payer/payee, free-form terms, and human-root DID, but provider, pairwise
pseudonym, receipt id, claim digest, timing, and subject commitments are
linkable by design. There is no canonical review registry, no revocation
feed, no standalone ledger inclusion proof, and no anonymity,
unlinkability, personhood, governance, or provider-honesty claim.

**shipped (D-0417)** — `mini-contribution`, the Contribution and
Settlement Coordinator: composes `mini-media`'s already-shipped chunked
manifest model, `mini-provider` declarations, `mini-engagement`'s
escrow state machine, `mini-storage::verify_serve`, and the D-0413–
D-0416 `mini-execution`/`mini-settlement` finalized-balance stack into
one publish → seed → request → deliver → receipt → settle → reward
lifecycle. `DeliveryRole`/`RewardSplit`/`split_amount` do deterministic
multi-party division (undistributed remainder, never a zero-amount
claim); `bind_delivery_evidence` binds a verified `ServeVerdict` to a
specific engagement; `settle_completed_engagement` builds the resulting
`PaymentClaim`s but never submits them. A three-identity integration
test (Alice publishes, Bob seeds, Carol requests) finalizes two real
claims through a quorum-certified `LedgerChain`, funded entirely from
Carol's own balance — no new issuance. Local shared-store discovery
only; no network transport, dispute/timeout coverage, or wallet/
dashboard/CLI surface yet. See `docs/design/contribution-and-settlement-
coordinator.md`.

**not started / research-gated** — Wave 3 (`mini-succession`, D-0410:
death, inheritance, a vote that structurally cannot transfer), Wave 4
Tier 1/2 (`mini-attest` accumulator and issuer-unlinkable proof research,
roadmap #228/#229; `mini-arbitration`, D-0406; `mini-org`, D-0412,
non-human roots that cannot vote), and Wave 5 (conversion/card providers
— built by independent parties, never this repo, and only after external
audits). The `crates/mini-invariants/tests/edge_wall.rs` dependency-wall
CI check that would flip INV-18-01/02/04/05/08 from `pending` to enforced
in `docs/INVARIANTS.md` also does not exist yet.

## 13. Airdrop eligibility (D-0354)

**shipped, prototype** — `mini-airdrop`: `SnapshotBuilder`/
`AirdropSnapshot` (one entry per identity root, bounded size, a
BLAKE3-256 content digest a claim binds to) and `verify_and_resolve_claim`
(campaign match → real `did-mini` KEL verification and scid match → KEL-
threshold signature check → snapshot membership → atomic
`ClaimedRegistry::try_reserve`). Returns a `ClaimOutcome` (amount +
recipient) only — never a `mini_settlement::PaymentClaim`, never holds
treasury signing authority. Composes only already-reviewed primitives
(`did-mini` KEL verification, `mini-crypto` BLAKE3); no new cryptography.

**Gated behind D-0047 like `mini-value`/`mini-treasury`** — prototype
only, no production/mainnet airdrop before external review of the
eligibility/claim protocol itself. **Does not solve Sybil resistance**:
`AllocationEntry::human_status` carries a `mini-uniqueness::HumanStatus`
signal purely as advisory campaign-operator information, read by nothing
in this crate's own verification logic — one identity root claiming
successfully proves control of that root's KEL keys, nothing about how
many humans control it (roadmap #18, still open).

**shipped, prototype (D-0355)** — `FileClaimedRegistry`: a real, fsynced
on-disk `ClaimedRegistry`. Originally a single append-only log with a
separate `already_claimed`-then-`mark_claimed` write path; superseded
in shape (not in the crate it lives in) by D-0495 below.

**hardened (D-0495, PR #327 finding F-20)** — `ClaimedRegistry`'s write
side is now one atomic `try_reserve(identity_root, outcome_digest,
at_ms)` call instead of a separate check-then-write pair, closing a real
double-award race: two callers (two threads sharing a registry, or two
processes each holding their own `FileClaimedRegistry` over the same
path) could previously both observe "not yet claimed" before either
persisted. `FileClaimedRegistry` now stores one exclusively-created
(`O_EXCL`-equivalent) marker file per identity root — named by a content
hash of the scid, never the raw scid text — inside a directory rather
than a single shared log, so every read goes straight to disk instead of
a per-instance in-memory cache; two independent instances over the same
directory agree immediately, not only after a reopen. A retry that
resolves to the *exact same* outcome (same identity root, amount,
recipient) as an already-reserved claim now returns
`ReservationOutcome::IdempotentRetry` and the same `ClaimOutcome`
instead of erroring — the finding's other concrete example, "a valid
claimant is marked claimed, then signing/submission fails; on retry the
system refuses the claim although no funds arrived," no longer strands
the claimant. A *different* outcome for an already-reserved root still
fails closed as `AirdropError::AlreadyClaimed`, and an existing marker
file this crate cannot decode (a truncated mid-write crash artifact)
fails closed as a new `AirdropError::CorruptReservationRecord` rather
than being silently trusted either way.

**shipped, prototype (D-0356)** — `mini-airdrop-treasury`: bridges a
`ClaimOutcome` to a `TreasuryApprovedPayout` by composing
`mini_treasury::TreasurySignerSet`/`meets_threshold` (ordinary
distinct-identity counting, not a cryptographic threshold scheme) with
real `did-mini` KEL signature verification per candidate approval.
Explicitly does **not** touch `mini_treasury::frost_sign` — that
module's own docs name it the "permanent honeypot" component requiring
external audit (D-0035) — and does **not** produce a signed
`mini_settlement::PaymentClaim`.

**hardened (D-0495)** — `TreasuryApprovedPayout`'s two fields are now
private with read-only accessors (`outcome()`/`approving_signers()`);
the type has no public constructor anywhere, so the only way to obtain
one is `verify_payout_approvals` actually checking real KEL signatures
against a real threshold. Previously every field was `pub`, so any
caller could hand-construct one without ever calling verification — the
finding's own words, "a public approval-shaped struct must not be
accepted as proof merely because it can be constructed." Nothing
downstream consumed the free-constructibility yet (no code anywhere
builds a settlement claim from a `TreasuryApprovedPayout` today), so
this closes the landmine before anything could step on it, not an
active exploit.

**Not built** — the actual settlement-claim construction/signing step
that would turn a `TreasuryApprovedPayout` into moved value. This is
genuinely blocked, not just unscheduled: `mini_treasury::frost_sign`
produces a Ristretto-curve Schnorr signature `mini_crypto::
SignatureSuite` (Ed25519/ML-DSA-65 only) cannot parse or verify, so
`mini_settlement::PaymentClaim` cannot hold a real FROST-quorum-signed
claim without either extending `mini_crypto::SignatureSuite` (touches a
shared foundational crate and the frozen crypto-agility invariant
enumeration) or a `mini_settlement`-side special case — a decision
deliberately deferred, not resolved, in D-0356.

**shipped, prototype (D-0358)** — an end-to-end integration test
(`crates/mini-airdrop-treasury/tests/end_to_end.rs`) proving `mini-
airdrop` and `mini-airdrop-treasury` actually compose across the full
snapshot → signed claim → `FileClaimedRegistry` → treasury-signer
approval path with real `did-mini` identities, not just within each
crate's own unit tests.

**shipped, prototype (D-0359)** — treasury balance reconciliation:
`check_snapshot_within_treasury_balance`/`total_allocated_micro`
(`crates/mini-airdrop-treasury/src/reconciliation.rs`) sum a snapshot's
allocations with checked arithmetic and compare against a caller-
supplied treasury balance, closing the gap named just above. This is
bookkeeping only — it is not wired into claim or approval verification,
reads no real balance from anywhere, and cannot itself detect a
dishonest `treasury_balance_micro` input.

## Where to look for more detail

- `WHITEPAPER.md` (repository root, D-0323) — the single-document public
  introduction, for a reader who has never opened this repository. It
  summarizes this file's shipped/prototype/not-started distinctions in
  plain language rather than restating them independently; if the two
  ever disagree, this file is correct and the whitepaper needs updating.
- `README.md`'s repository-map table — per-crate one-line status, kept
  in sync with this file but intentionally shorter.
- `docs/BETA_STATUS.md` — the narrower, nearer-term two-phone keystone
  beta target specifically, not the whole system.
- `docs/audits/` — point-in-time audit findings that inform several of
  the statuses above.
- `docs/DECISION_LOG.md` — why each of these choices was made; this file
  only says what's true today, not why.


## Privacy transport runtime convergence — D-0377 and proposed D-0438

- **shipped in PR #292** — optional channel-bound endpoint authentication,
  signed network-bound discovery, validity-window replay retention, local
  prefix-diverse dial planning, real three-hop destination-encrypted onion
  forwarding, and a runtime-fail-closed Mixed/Burst gate.
- **implemented in draft PR #296** — `AuthenticatedConnection<B>` fuses one
  bearer, exact CH1 channel, and peer verified on that channel. The TCP path
  performs signed-advertisement dial, responder-first proof, exact
  advertisement/session binding, and transactional freshness/replay commit.
- **implemented in draft PR #296** — bounded local retry discards every failed
  attempt whole; bridge-created channels enter the same authentication seam
  through the existing `mini-bridge` boundary; verified onion route assembly
  rejects visible endpoint/routing-key/root/device reuse across roles.
- **implemented in draft PR #296** — optional named F6 search uses the distinct
  `SearchQuery` purpose, derives a provider pseudonym from the verified advertised
  endpoint, keeps it stable across channels so F3 tie-breaks remain deterministic,
  and seals the authenticated merge input behind private fields. Anonymous search
  and caller-labeled legacy merge remain
  available as explicitly weaker contracts.
- **fail-closed** — `PrivacyTier::Mixed` and `Burst` still have no operational
  executor. `mini_transport_security::executable_transport` refuses them until
  the exact D-0305 Sphinx/Loopix implementation receives #72's independent
  review.
- **open exact limits** — first-contact KEL witness freshness; independent
  operator/ASN/jurisdiction evidence; NAT traversal and reconnect; private
  bridge operations; real camouflage adapters; ISP-throttling resistance;
  crash-persistent relay/destination replay state and flood controls; global
  timing/volume/intersection protection; and privacy-preserving
  continuity for rotating authenticated search providers.

**Authority boundary:** anonymous CH1 remains available; pairwise identities
remain valid; there is no CA, canonical relay/bootstrap registry, hosted
identity directory, trusted first peer, majority-by-download rule, admin or
unmasking key, or value-to-routing/voice path.

## Node deployment — Mininet Node Appliance (D-0446)

Doctrine: `docs/design/mininet-node-appliance.md`. A staged, Debian-Stable-
based deployment profile, explicitly not a from-scratch operating system —
Mininet owns the manifest/units/policy/installer, Debian keeps the kernel,
bootloader, hardware support, security patches, and package infrastructure.

- **shipped, prototype (Day 0)** — `deploy/`: a pinned package manifest
  (`packages.lock`, package names confirmed to resolve against a live apt
  cache — not yet hash-locked, see the file's own header), a minimal
  kernel-hardening sysctl baseline, a default-deny `nftables` ruleset
  (syntax-verified via `nft --check`), a declarative system user
  (`systemd-sysusers` format, dry-run-verified), two systemd units
  (`mininet.target`, `mininet-sync-listen.service` — the latter uses
  `Restart=always` supervision to turn `mini sync listen`'s existing
  one-shot semantics into an always-listening OS service without adding a
  daemon to `mini-cli`; both pass `systemd-analyze verify`), an idempotent
  installer script (`deploy/installer/install.sh`) that provisions a bare
  Debian Stable machine and builds/installs `mini-cli` as a one-time
  bootstrap, and a verification script (`deploy/verification/verify.sh`).
- **shipped, prototype (Day 0, second pass)** — the rest of the local
  lifecycle, because a tree that can only *install* is a demo rather than
  a deployment profile. `installer/preflight.sh` (read-only, non-root:
  architecture, init, disk, RAM, clock sync, port, existing state —
  `install.sh` now refuses to start on a hard failure, so a machine is
  never left half-provisioned); `installer/uninstall.sh` (clean removal
  that **keeps the identity by default**; deleting state is a separate,
  irreversible decision behind `--purge-state` and a typed confirmation —
  "no off switch" is about the network, never a claim that a person
  cannot remove software from their own machine);
  `backup/backup.sh`+`restore.sh` (passphrase-encrypted local archive of
  `/var/lib/mininet`, uploaded nowhere, restore refusing to overwrite live
  state without confirmation); `journald/mininet-privacy.conf` (bounded
  retention — a connection log is a record of who talked to this node and
  when); `systemd/mininet-verify.{service,timer}` (daily self-check that
  reports and never repairs, randomized so a fleet produces no correlated
  spike); and `verification/lock-packages.sh`, the script `packages.lock`
  referenced and which did not exist, resolving per-architecture pins
  against a live archive. **arm64 is now supported alongside amd64** — the
  cheap machine most people can buy is a single-board ARM computer, and an
  x86-64-only profile would have served exactly the operators the design
  exists not to privilege (Directive 11). Every script passes
  `shellcheck`, and `verify.sh` enforces that so the checks cannot rot.
  `docs/guides/node-operator-guide.md` is the operator-facing guide.
- **the backup gap this closed** — `/var/lib/mininet` holds the node's
  `did:mini` identity, and ID1 means there is no custodial recovery
  anywhere in Mininet. That is the right property with a consequence
  people meet too late: a dead disk without a backup is a permanently lost
  identity, and cheap hardware is exactly the hardware whose storage
  fails. Before this there was no backup path at all.
- **hardened (D-0491, F-16)** — three real bugs fixed in `backup/
  backup.sh`/`restore.sh`: the batch-mode passphrase reached `gpg` as a
  process argument (`--passphrase`), visible to any local process via the
  world-readable `/proc/<pid>/cmdline`, now `--passphrase-fd` instead;
  `restore.sh` extracted a decrypted archive with no explicit path
  validation, now rejects absolute paths, `..` traversal, and a
  symlinked top-level entry before extracting anything; and the restore
  sequence was `rm -rf` the old state then `mv` the new state in, so an
  interruption between those two steps could lose both — now the old
  state is staged aside (same filesystem, atomic rename) and only
  removed once the new state is fully in place, so an interruption at
  any point leaves one or the other fully recoverable, never neither.
  New `deploy/backup/test_backup_restore.sh` (8 real checks: round trip,
  wrong passphrase, missing `--force`, corrupted archive, path-traversal
  archive, interrupted-restore recovery, no-argv-leak) wired into CI as
  `deploy-backup-restore`. See `docs/DECISION_LOG.md` D-0491.
- **not run end-to-end** — no real Debian Stable machine or VM ran the
  installer in this session; verification was manifest lint (unit syntax,
  firewall syntax, sysusers dry-run, live package-name resolution) plus
  reasoning about the script's own logic, not a full live install.
- **not started** — Phase 2 (signed, reproducibly-built QCOW2/raw/cloud
  images), Phase 3 (immutable/A-B-updating root), and Phase 4 (a genuine
  Mininet OS, gated on Debian materially blocking a real requirement, not
  decided speculatively).

**Authority boundary:** the appliance installer never verifies or activates
a Mininet release itself — that stays exactly where D-0070/D-0071 already
put it (`mini-forge::release` + `mini-installer`). Any future signed image
must remain obtainable and verifiable as a content-addressed object synced
peer-to-peer per D-0020's [FREEZE]; no appliance work may introduce a
forced-update or remote-kill mechanism (D-0011/P3).
## Day-0 release code hardening — D-0442/D-0443 proposal

- **implemented on the proposal branch (D-0443 superseding D-0442's transcript
  version)** — block-header v2 commits `body_root`, making the exact body part
  of every vote/QC and durable archive proof; consensus message/proposal v3
  carries bounded monetary epoch plans losslessly; scalable epoch commitment
  v2 includes every nested Human Share field. Old messages, snapshots,
  state-sync responses, archive blocks, and install journals fail closed under
  the coordinated prelaunch migration. Proposal admission remains capped at
  4,096 claims.
- **implemented on the proposal branch** — monetary epoch progression fails
  at `u64::MAX`; payment admission preserves only the canonical
  `InsufficientFunds` retry; unsupported signing suites return an error instead
  of reaching an Ed25519-only panic path; pending-claim cleanup retains exact
  admitted wire sizes.
- **implemented on the proposal branch** — owner-only sealing reserves its
  full 60-byte framing/tag overhead; encrypted objects cannot enter advertising
  cache tiers; cache metadata is canonical.
- **implemented on the proposal branch** — crawler address admission rejects
  omitted special/transition ranges and validates the embedded IPv4 target in
  the globally reachable RFC 6052 NAT64 prefix.
- **still gated** — this is internal engineering evidence, not production
  approval. External cryptography/consensus/storage review (A1), personhood and
  validator formation, PR #296's authenticated transport convergence,
  chunked state transfer, bounded rejection history, a public payment service,
  owner-key recovery/rotation,
  storage-fraud consequences, the complete crawler/index pipeline, and private
  settlement integration remain open. The exact findings and validation record
  are in `docs/audits/day0-release-code-hardening-20260805.md`.
**Authority boundary:** anonymous CH1 and pairwise identities remain valid;
there is no CA, canonical relay/bootstrap registry, hosted identity directory,
trusted first peer, majority-by-download rule, admin/unmasking key, or
value-to-routing/ranking/voice path. An authenticated endpoint proves control of
one key-bound endpoint on one channel, not personhood, operator independence,
result truth, or governance standing.

## Connected desktop beta — 2026-09-15 (D-0523)

The Windows client now opens into an X-style black shell (rail, timeline,
discovery column) with real author names/times, a worker-loaded 50-card
timeline with Following and Everyone scopes, received-post search, a media
filter with inline images, and "Who to follow" from received profiles.
Connectivity: an owner-started hosting window that accepts many connections,
multi-peer sessions with backoff (15 min / 1 h / while open), pasteable
connection cards, opt-in private-conversation delivery through the same
link, and default-off "on launch" policies. One sealed intent frame after
the CH1 handshake selects public sync or one private route on one socket
(`mini_sync::sync_private_route_responder_any` serves the host side).

Verified: crate tests including a real-TCP host/session exchange, and two
live instances on one Windows machine exchanging a post and a follow.
Not verified: two machines behind different NATs. Still missing: relay,
rendezvous, NAT traversal, endpoint advertisements, durable outbox,
whole-exchange deadlines, indexed timelines, video playback, maps, dating
and business workflows. See `docs/proposals/connected-mininet-client.md`.

## Service tickets and the seedable Library — 2026-09-15 (D-0524)

`mini-ticket` adds signed, replicable service tickets issued by the receiver
of every desktop exchange, a ledger that credits hosts and creators in
micro-MINI (unsettled), and a redemption request only the named DID can
build or verify. The desktop's Library publishes files of any size (up to
64 GiB as an ordered collection of manifests), shows seeding progress, and
exports chunk by chunk; Earnings shows the ledger and rate. Verified over
real TCP and live with two instances. Not built: settlement or payout,
ticket pruning, agreed rates, streaming playback.

## Shorts, Watch and in-app playback — 2026-09-15 (D-0525)

Audio (MP3/FLAC/Ogg/WAV/AAC-in-MP4) plays in-app through pure-Rust
decoders with seek, pause, volume and a now-playing bar; animated GIF/WebP
loop in Shorts and Watch. Video does not decode in-app (no pure-Rust
decoder; no browser or external launch) and the UI says so, offering export.

## Limits closed — 2026-09-15 (D-0526)

Owner-triggered UPnP router mapping with honest public-address detection;
agreed per-exchange ticket rates written into tickets; in-process H.264
(no B-frames) + AAC video playback via OpenH264 and symphonia. Still not
built: relay/rendezvous for CGNAT, B-frame video, H.265/VP9/AV1, seekable
video, settlement. Media is a YouTube-style catalog (search, filters, sort,
poster grid) with per-author Channel pages; search covers this device only.

## Search my peers — 2026-09-15 (D-0527, D-0528)

Network search (saved peers, forwarded one further hop by hosts that allow
it) and targeted verified fetch through `mini-sync` retrieval, from the
Media view; a host that does not hold a hit pulls it from the origin and
then serves and seeds it. Idle exchanges no longer mint ticket objects.
`docs/BETA_TESTING.md` is the tester guide for this line.

## Abuse handling: `mini-safety` — 2026-09-21 (D-0533, issue #76)

New crate: device-local, typed block/mute primitives per constitution
principles 7 and 10. `SafetyProfile` holds a block list of identity roots
and content-mute rules (keyword substring or exact object id), mutated
only through named request types (`BlockIdentityRequest`,
`UnblockIdentityRequest`, `AddMuteRuleRequest`, `RemoveMuteRuleRequest`)
and read only through `visibility_for`/`filter`, which take caller-supplied
`(author, object_id, text)` so the crate has no dependency on
`mini-objects`/`mini-social`. Nothing here touches `mini-store` or network
replication — a block/mute changes only what this one device renders.
`SafetyProfile::import` is the sole, always-explicit path for adopting a
shared "community" list as one's own local rules (constitution principle
10); nothing auto-subscribes or auto-applies. Plain-text `to_lines`/
`from_lines` persistence generalizes `mini-desktop`'s D-0523 `muted.txt`
convention. 12 unit tests. Not yet wired into any client — `mini-desktop`
still has its own separate `muted.txt`, and integrating both onto
`mini-safety` is open follow-up.

### Owner-controlled seed runtime (draft branch)

The `mini-seed` pool and `mini seed` CLI connect owner-selected public signed
objects to retention days, bounded quotas, authenticated seed-only serving,
explicit-peer following and reseeding, and real mutually signed delivery
receipts. Optional paid delivery accepts external wallet-signed settlement claims
and exports their unchanged wire bytes as **pending**, never a finalized balance.
No global discovery, automatic payout/finality reconciliation, fair-exchange
escrow, web search/ranking pipeline integration, private-data seeding or remote deletion
is claimed. This developer profile is documented in `docs/design/seed-network.md`.

The draft seed runtime now also includes explicit owner-local seed contacts,
signed expiring provider snapshots, rollback-resistant bounded catalogues,
original-signature relay/import/export, multi-provider fallback and live mesh
following. `mini seed search` verifies returned signed public UTF-8 source
objects and produces excerpts locally, with literal matching and stable ID order;
it does not feed payments/replica counts into ranking. Current KELs are rechecked
before cached hints are used. Neither advertisements nor contact activation create
a canonical provider registry, personhood proof or automatic trust. Global DHT,
NAT traversal, web-ranking integration and finalized payouts remain unfinished.

The seed runtime now supports bounded reviewed collections: typed native commit
history and shared trees/blobs, strict media manifests/superblocks/chunks, or an
explicit general public link closure. Exact previews bind the full owner/home/store
selection and days; atomic pool admission publishes one manifest after all quota
and source checks. Collection retrieval resumes from verified ordinary-store
objects with shared attempt/body-byte windows, and media export streams verified
whole-digest bytes without overwriting an existing destination. Reconstructed
media and expanded source-tree work have independent bounds. Graph retrieval never
automatically shares downloaded material or alters governance/canonical state.

The draft desktop Seed network view now exposes the existing CLI node's pool,
contacts/catalogues, verified search/retrieval, reviewed collection retention,
bounded resumable fetch/export, authenticated hosting and explicit mesh following.
It uses typed subprocess actions against an owner-selected existing CLI profile,
separate from the desktop vault; view entry starts no jobs. This is a coding
checkpoint, with desktop/hardware launch validation still pending. See the
owner-control section in `docs/design/seed-network.md`.


Desktop seed onboarding now supports explicitly creating a separate CLI identity,
public-key export, verified KEL inspection, and exact-bundle-confirmed local trust.
Both bundled logs/delegation verify before trust writes; existing trusted histories
must extend without rollback/fork. Pairing does not activate an endpoint. Structured
identity/KEL JSON preserves existing human CLI output. Desktop vault unification,
OS-keychain protection for CLI seeds and CLI key rotation remain unfinished.
### Resident desktop reviewed local edits (draft)

The Resident AI desktop now composes bounded local file replacements, displays
original/replacement review and requires an exact preview-ID confirmation before
apply. Model answers are literal unapplied drafts. Cooperating patch writers are
serialized; staged originals support non-truncating best-effort rollback, and new
files use no-overwrite publication. Recovery artifacts are excluded from context
and Forge snapshots. This is an owner-reviewed local edit workflow, not autonomous
coding, test execution, proposal submission, multi-file crash atomicity or a
statement that the wider Mininet platform is production-ready.

Resident reviewed edits now have explicit workspace-local staged-draft save,
resume, metadata inspection and exact-ID removal in desktop and CLI. Resume
revalidates current source, rebuilds original review text and restores no apply
authorization. Private bounded source checkpoints are excluded from model context,
Forge snapshots and Git staging rules in this repository. Unstaged editor text,
autosave, durable execution receipts and automatic crash recovery are not added.

Resident drafts now protect unsaved work on ordinary close/workspace changes,
use compare-and-save in the desktop to reject competing checkpoint replacement,
and expose stale replacement/current-source comparison for explicitly acknowledged
manual repair. Recovery loads only an unstaged editor draft with the accepted
current baseline; it never silently rebases, stages, applies or restores approval.

### Native source snapshot review (draft)

The native CLI now previews a complete unsigned workspace manifest and can require
its exact snapshot ID before signing a source commit. Bytes, portable executable
modes, paths/empty directories and canonical root are bound; confirmed signing
uses the same in-memory snapshot and requires an existing identity. Source-only
confirmation does not bind project/branch/message/parent metadata, submit a
proposal, change governance or imply checks have run. See
`docs/design/reviewed-native-workspace.md` for the supported boundary.

Native reviewed workspace commits now also have a full signing-plan preview and
exact confirmation path binding source plus selected profile/store, signer DIDs,
project/branch/message and captured governed context. This is proposed-commit
construction, not canonical adoption, one-use authorization, distributed state
locking, source test execution or release approval.

Native proposal handoff now previews and confirms a plan binding exact commit
head, signer, project, title, branch and governed base/context. The reviewed path
checks head provenance and bounded checkout shape before sequence allocation,
rejects stale plans, and signs from the captured context. It creates a local
proposal only; replication, approval, quorum and merge remain explicit. Focused
CLI and unit checks cover end-to-end handoff, stale metadata/governance, untrusted
head provenance and missing-store refusal. No hardware or production claim.
## Proposed integrated runtime delivery slice

Draft PR #379 extends the existing application core with a bounded durable
public-post outbox, persistent peer authorization, authenticated exact-object
delivery, verified-storage acknowledgments, retry/cancellation state and idle
service scheduling. Networking stays default off and requires an unlocked
identity; queued bytes survive locked restarts. This is a reachable numeric-TCP
profile, not NAT traversal, a private messenger, calling, or whole-product beta
certification. See `docs/design/durable-public-delivery.md` and the journey-level
acceptance register in `docs/planning/integrated-beta-delivery.md`.

Desktop follow/unfollow mutations now have a proposed application-service path: a
bounded typed command, canonical legacy-compatible builder, exact-byte journal,
restart-safe receipts and feed events. All desktop follow call sites use this
path rather than renderer unlocking/sequencing. New signatures require explicit
core unlock; duplicate receipts remain readable while locked. Other social/media
mutators still need migration; this is not a whole-product readiness claim.

### `mini-anon` Tor provider (D-0568)

Adds a loopback SOCKS5 domain-CONNECT client (onion name never resolved locally,
username/password carries only a random isolation token), a fixed-shape torrc
generator, a shell-free supervised `tor` process with a pinned BLAKE3 binary
digest and a private state directory, the only `AnonymousConnector` (re-checks
the broker and the grant/locator match before dialing), public-read framing over
`mini-bearer`, and a test-time egress inventory guard. 79 `mini-anon` tests, all
against an in-process fake SOCKS proxy. **No live Tor test was run**; OS egress
rules, per-OS vaults/URI handlers and the browser adapter are not built; no
anonymity is claimed and nothing is audited.

### `mini-anon` local browser adapter (D-0569)

Loopback-only HTTP adapter over three typed commands (`status`, `read <link>`,
`stop`): Host/Origin/Sec-Fetch-Site checks, a single-use launch token exchanged
for an `HttpOnly; SameSite=Strict` session, per-session CSRF header, strict
request parsing with hard limits, a deny-everything CSP and a bundled page that
only uses `textContent`. 74 `mini-anon` tests (11 for the adapter, one over a
real loopback socket). **Not done:** real-browser and fuzz testing, a wired node
binary, per-OS URI handlers and vaults. Does not defend against other processes
running as the same OS user. No anonymity is claimed; unaudited.

### `mini-anon` node wiring (D-0570)

`AnonNode` composes broker, durable locator pins, contacts, the published view
and a connector; `serve_public` is the loopback accept loop the hidden service
forwards to; the `mini-anon-node` binary wires a supervised Tor process, the
public service and the browser adapter, starts offline, prints a single-use
launch URL and shuts down (killing Tor) when the owner presses Stop. While
offline it starts nothing; enabling starts Tor, waits for its port, and stops the
node with an error if Tor dies. 165 library, 6 mutation and 18 binary tests that drive
the real binary against **stand-in `tor` scripts**. **No live Tor test**; the node holds only publisher-level signing keys (`--signer`), the persona root
is used only by the offline `mini-anon-owner` tool, approved posts are durable
with a withdrawal tombstone, and locator sequences come from a durable counter
(plaintext seed files, not a vault), tested with the real binaries over a
stand-in SOCKS path; revoked-publisher content needs a root-signed manifest;
contacts load from files at start; no OS egress
rules, vaults or URI handlers; supervision is Unix-only. No anonymity is
claimed; unaudited.


### `mini-anon` beta operations (D-0571; draft PR #448)

An opt-in `--inbox DIR` allows the running reader to import bounded, strictly
verified `.contact` locator files and `.retirement` proof bundles through the
same node authorization/persistence rules used at startup. The browser remains
limited to `status`, `read`, and `stop`; no remote discovery or direct
network dialing is introduced. Scans are bounded, malformed/stale inputs
refused, and an unavailable directory stops the node rather than pretending
the contact import mechanism is healthy. Deleting a file does not revoke a
previously verified contact: a fresher signed key history or locator is needed.

An anonymous publisher refreshes the durable owner-approved public export
every 12 hours, before the 24-hour view expires. If the owner opted into
`--write-locator` and supplied a publisher-only signer, the same cadence
atomically renews the signed locator with a durable monotonic sequence;
operators must still deliver the new file to readers. A zero-object publication
unpublishes instead of claiming an empty approved view. The publication
journal rejects torn records, and a live owner holds an exclusive filesystem
lock to prevent concurrent writers from overwriting withdrawals.

**Open work for the anonymous node, in order (chief-engineer list):**

1. **Real-Tor two-host run** (P0, *the rehearsal is written but has never been
   run: the authoring sandbox has no `tor` package and no route to the Tor
   network*). `--require-bootstrap` now makes the node wait for Tor's own
   `Bootstrapped 100%` (tested with stand-in scripts), and the ignored test
   `real_tor_two_nodes_publish_and_read_across_the_actual_network` publishes a
   signed post from one node and reads and verifies it from another across the
   real network. **To run it** on a machine with Tor installed and outbound
   access: `MININET_REAL_TOR_BIN=/path/to/tor cargo test -p mini-anon --test
   node_binary real_tor -- --ignored --nocapture` (it can take several minutes
   for the onion descriptor to propagate). Still open: loss and restoration of
   connectivity, and results from real runs.
2. **OS-level egress enforcement** (P0). *Partly evidenced:* the real binaries
   under `strace -f` make no call beyond loopback and no resolver, netlink or
   UDP call, offline or anonymous with owner flows, and a control run proves the
   checker catches a leak. *Still open:* an enforced sandbox (firewall or
   namespace) and a packet capture against a real Tor client.
3. **Independent review and fuzzing** (P0). *Partly evidenced:* a deterministic
   mutation suite over every untrusted decoder and the HTTP parser. *Still
   open:* coverage-guided fuzzing, fault injection, and independent review of
   the final head.
4. **Typed integration with the existing `mini-app-service` Core and a real
   vault or hardware-backed signer** (P1): one application authority, no
   plaintext development key files.
5. **Delivery of locators, key histories and retirement proofs** (P1).
   *Partly done:* a publisher serves its own latest signed locator and the
   root's retirement endorsements, and a reader opening its persona page folds
   them in through the normal verification (publisher replacement and renewed
   locators now reach readers with no file copying, and no central directory).
   *Still open:* it only works while the reader's stored onion address still
   answers (no way to find a publisher that moved), nothing is served while no
   object is published, and there is no third-party or witnessed distribution.
6. ~~Runtime withdrawal~~ **Done:** `mini-anon-owner withdraw` withdraws an
   object from a running node (see D-0571). Replacing a publisher no longer needs a restart: the running node follows
   its signer file, adopts the replacement, re-signs the locator and refuses a
   replayed older file. *Still open:* a guided recovery UX, and noticing a
   compromise in the first place.
7. **`mininet://` URI handling, installer and onboarding** (P1).
8. **Physical-device and multi-hop acceptance matrix** (P2; Android beta, #196,
   #335).

**Draft status only:** PR #448 requires full workspace fmt, clippy, tests,
repository index regeneration, CI and independent review. This is **not**
a live-Tor, anonymity, ordinary-browser-resolution, vault-security, or
multi-device beta release claim. See D-0571 and PR #448 for the complete
follow-up and operational limits.
