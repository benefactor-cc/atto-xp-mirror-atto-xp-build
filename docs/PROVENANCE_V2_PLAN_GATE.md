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
  the one captured, immutable Git commit tree. Check the pinned `git ls-tree`
  mode is an ordinary 100644/100755 blob (not a Git symlink), enforce the
  `git cat-file -s` blob budget before reading, and compare one bounded
  worktree byte snapshot against `git cat-file blob <commit>:<path>`.
  Derive source and IR hashes exclusively from those verified snapshots:
  **never reopen the worktree path between verification and hashing**.
  Compare the complete tracked `.atto` source-file set against the local
  directory. Uncommitted, untracked or deleted source files are not allowed
  to inherit the old Git tree identity. All tree/blob queries use the same
  captured commit SHA rather than a moving HEAD ref.
- Reject symlinked guest directories, non-regular provenance / IR files, and
  excessive input sizes: **4 KiB** provenance, **64 MiB** IR, **4 MiB** per
  source file and **32 MiB** across all source files. Source discovery is
  capped at **1,024 `.atto` files**, **4,096 directory entries**, and **64**
  nested directory levels before hashing. Both file metadata and opened
  descriptors are checked, with reads limited to the declared byte budget.
  The manifest hasher sorts borrowed entries without cloning source buffers.
  On Linux, a final-component file open also uses `O_NOFOLLOW | O_NONBLOCK`
  to reject symlink/FIFO substitution after metadata inspection.
  These checks bound resources, but **do not** prove race-free path resolution
  when an adversary can rename parent directories or swap symlinks during
  worktree reads, particularly on non-Linux hosts. For such threat models,
  use trusted immutable checkout directories or descriptor-relative no-follow
  reads consistently for all relevant path components.
- These are local checks of bytes, not independent GitHub API authenticity,
  builder provenance, official compiler attestation or a complete race-free
  filesystem snapshot.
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
IR, provenance or guest directories, oversized pinned Git blobs, concurrently
expanded worktree sources, excessive directory nesting and source count, and
one-byte local source / IR tampering. Additional negative witnesses cover
Git-symlink-object laundering and concurrent worktree source/IR mutations. The positive plan case is deliberately
non-promoting: its compiler identity is synthetic.

**Evidence ceiling:** Tests currently require an admitted GitHub Actions
runner with nonzero steps on this PR's exact head/tree. Until then,
`TEST_EXECUTION=NOT_EXECUTED`. No automatic merge or official guest claim.
