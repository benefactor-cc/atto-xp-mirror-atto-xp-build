# `axp plan` provenance /2 admission — fail-closed migration

## Why this is required

Before this change, `axp plan` searched a text file for compiler/source digest
substrings and emitted a build plan without checking the schema, field duplication,
digest lengths, the actual `.atto` source-set or the committed LLVM IR bytes.
The committed counter/navigation fixtures in `atto-xp-examples` are still
`attolang.atto-xp.guest-provenance/1` and cannot be promoted to v2.

## Implemented contract

- **Only the canonical eight-field JSON serialized by `axp compile`** for
  `attolang.atto-xp.guest-provenance/2` is accepted. This is deliberately
  narrower than general JSON: field order, syntax and delimiters are fixed.
  Extra/duplicate fields, JSON escape tricks, malformed digests or unknown
  versions are rejected. The `sourceHashFormat` must be
  `atto-xp-source-set-v2`.
- The `app` field must match the canonical app directory name, using only
  ASCII letters, digits, underscores, hyphens or periods.
- Independently recalculate the v2 path-and-byte-bound source-set SHA-256
  from local `.atto` files, and the raw SHA-256 of the checked-in guest
  `guest/<app>.ll`; neither digest is trusted merely because it occurs in JSON.
- Bind **every** local `.atto` source blob, the IR and provenance manifest to
  the one captured, immutable Git commit tree with `git rev-parse <sha>:<path>` vs
  `git hash-object`; compare the complete tracked `.atto` source-file set
  against the local directory. Uncommitted, untracked or deleted source files
  are never allowed to inherit the old Git tree identity. All tree/blob
  queries use the same captured commit SHA, never a moving HEAD ref.
  These are local checks of current bytes, not independent GitHub API
  authenticity, builder provenance or a race-free filesystem snapshot.
- Reject symlinked guest directories, non-regular or symlinked provenance / IR files, and oversized inputs
  (4 KiB provenance, 64 MiB IR). These are size/type checks, not a claim of
  race-free file reads under a concurrently hostile local filesystem.
- Do not emit partial JSON on validation failure. `axp plan` remains a
  **locally verified build-plan assertion**. Matching hashes do not
  authenticate the claimed compiler source commit, compiler executable bytes,
  CI job, signing keys, target runtime or compiler-backed guest execution.

## Migration and release gate

The existing `atto-xp-examples/guest/{counter,navigation}.provenance.json`
files MUST fail this check until regenerated from independently reviewed
official compiler bytes. **Do not change the `schema` to /2 without also
recompiling and checking the digest.** Coordinate with
[Examples issue #7](https://github.com/atto-xp/atto-xp-examples/issues/7),
[ABI #12](https://github.com/atto-xp/atto-xp-abi/pull/12) and
[Build release issue #10](https://github.com/atto-xp/atto-xp-build/issues/10).

Tests: Rust module tests for accepted canonical shape, legacy versions,
malformed/duplicate fields, app identity and local digest mismatches; CLI
black-box tests for v1/forged records, duplicate fields, missing/symlinked
IR, provenance or guest directories, oversized files, a valid local v2 plan,
and one-byte local source / IR tampering. The positive plan case is deliberately
non-promoting: its compiler identity is synthetic.

**Evidence ceiling:** Tests currently require an admitted GitHub Actions
runner with nonzero steps on this PR's exact head/tree. Until then,
`TEST_EXECUTION=NOT_EXECUTED`. No automatic merge or official guest claim.
