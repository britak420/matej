# third_party — in-tree copies of upstream crates (D-0561)

Two upstream crates are carried here because their latest published
releases still depend on `curve25519-dalek` 4.x, which carries
RUSTSEC-2026-0620 (AVX-512 backend), and no 5.x-compatible release exists:

| Crate | Upstream version | Why it pins 4.x |
| --- | --- | --- |
| `frost-ristretto255` | 3.0.0 (ZcashFoundation/frost) | `curve25519-dalek = "=4.1.3"` |
| `bulletproofs` | 5.0.0 (dalek-cryptography/bulletproofs) | `curve25519-dalek = "^4.1.1"` |

They are wired in with `[patch.crates-io]` in the workspace `Cargo.toml`.
`frost-core`, `frost-rerandomized` and `merlin` are not copied: they do not
depend on `curve25519-dalek`.

## What differs from the published crates

Exact diffs against the pristine registry sources are in `patches/`
(`diff -ruN`, upstream as `a/`). In summary, and nothing else:

* **`Cargo.toml`** — `curve25519-dalek` `5`; dev-dependencies, tests and
  benches removed from the manifest (the test sources are not built here);
  `bulletproofs` keeps `digest 0.10` for its sha3 XOF use; the `group` and
  dalek `digest`/`rand_core` features are dropped.
* **`Scalar::random`** — dalek 5 takes a `rand_core` 0.10 generator, while
  both crates' public APIs (and merlin's transcript RNG) are `rand_core`
  0.6. Replaced by the same operation dalek performs (64 uniform bytes
  reduced mod the group order via `Scalar::from_bytes_mod_order_wide`).
* **`hash_from_bytes::<Sha3_512>`** (bulletproofs generators) — dalek 5's
  generic form is bound to `digest` 0.11; replaced by SHA3-512 then
  `RistrettoPoint::from_uniform_bytes`, which is what `hash_from_bytes`
  is defined as.
* **`batch_invert`** → `invert_batch_alloc`, and the range-proof
  `Group::is_identity() -> Choice` checks → `IsIdentity::is_identity() ->
  bool` (same predicate, verification logic unchanged).

* **Lints** — one `let mut` removed and `#[allow(dead_code)]` added to
  four items only used by the unsupported `yoloproofs` feature, so the
  copy builds under the workspace's `-D warnings` CI flags.

No algorithm, constant, transcript label or wire format was changed. The
bulletproofs `yoloproofs` (R1CS) feature is not used by Mininet and was
already uncompilable upstream (`CtOption::ok_or`); it is untouched and not
supported here.

## How this was checked, and what it does not show

The upstream test suites were run against the patched sources in a scratch
copy with the dev-dependencies restored: frost-ristretto255 (unit, RFC 9591
vectors, integration, serialization, serde, rerandomized, recreation) and
bulletproofs (30 unit tests, `range_proof` integration test, doctests).
The workspace tests for `mini-crypto`, `mini-value`, `mini-treasury`,
`mini-custody` and their dependents run against these copies. The upstream
`r1cs` tests were not run (yoloproofs, see above).

This is **not** an audit of these crates or of the port, and the copies are
unaudited code under external-audit gates #72 and #93. Treat any change here
as touching custody and range-proof cryptography.

## Removing these copies

Delete the `[patch.crates-io]` entries and this directory once upstream
`frost-ristretto255` and `bulletproofs` release versions that depend on
`curve25519-dalek` 5.x. Do not let these copies drift from upstream
silently: re-diff against the registry sources on every bump.
