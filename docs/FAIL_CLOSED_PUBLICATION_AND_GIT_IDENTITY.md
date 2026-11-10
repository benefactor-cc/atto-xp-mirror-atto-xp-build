# Fail-closed Git identity and artifact publication hardening

This draft is stacked on [Build PR #19](https://github.com/atto-xp/atto-xp-build/pull/19), itself stacked on #17/#16 and semantically reconciled with #13/#8. It adds safeguards without promoting a local host-only fixture into an authenticated compiler attestation.

## Git source identity

- `axp plan` and `axp compile` reject ambient `GIT_*` plumbing environment variables (including index, object directory, worktree and repository overrides). This is an intentional fail-closed compatibility restriction.
- `axp plan` checks that the app's inferred repository root equals `git rev-parse --show-toplevel`; it does not trust Git walking up to an unrelated parent checkout.
- All HEAD-bound source, sidecar, provenance and LLVM IR inputs must be **ordinary committed `100644 blob` entries**. A matching content digest cannot justify `120000` symlinks, `100755` executable files, uncommitted replacements or symlinked path components.
- The compiler's self-reported source SHA must be canonical and non-`unknown`. Its binary digest and source HEAD are measured before and after compilation; changed bytes/HEAD deny publication. **This does not authenticate the compiler's provenance, source repository, signature or build reproducibility.**

## Crash-gated publication

`axp compile` validates the guest IR, the source closure before and after the invocation, and compiler identity before publishing. It then writes each artifact to an **exclusive same-directory temporary file**, flushes and fsyncs each, creates and fsyncs `guest/<app>.incomplete`, atomically renames the individual final files and removes the marker only after the files and directory have been synced.

`axp plan` refuses **any** `guest/<app>.incomplete` marker, including a symlinked marker. Subsequent compiles also refuse an abandoned marker. A human must inspect the affected artifacts and decide whether to remove the marker and recompile; the CLI does **not** automatically resume potentially mixed outputs.

The protocol provides fail-closed **build-plan admission** when an operation fails after publication begins. It is **not an all-or-nothing filesystem transaction for three paths**, nor a guarantee for arbitrary consumers reading the raw files without the plan gate. Output directory ancestor swaps and true descriptor-relative atomic replacement remain unresolved. Directory fsync is performed on Unix; non-Unix requires platform-specific durability validation.

The compilation path also writes generated `strings.atto` through a same-directory exclusive temporary file and rename, rather than truncating the destination in place. The separate `axp gen-strings` command still has legacy arbitrary-destination behavior; that path is **not** claimed hardened here.

## Executable negative tests (Rust; not yet executed here)

- Four `artifact_publish` unit tests: successful byte-exact publication, deterministic failure after first of three renames leaving the `.incomplete` gate, existing output symlink with external sentinel, and abandoned marker denial.
- Eighteen real Rust `axp` CLI integration tests using a fake shell compiler. New cases cover `GIT_DIR` and `GIT_INDEX_FILE` overrides, parent-checkout alias, Git `100755` mode, crash marker blocking both compile and plan, failed compiler leaving no outputs, symlinked output and output root, compiler self-modification during execution. Existing closure and provenance mutation cases remain.
- Node 22 source-reference/ESM bridge regression: 26/26 locally passed against matching Git blob hashes. This is **not** an execution of the Rust changes.

### Required verification before review promotion

```bash
node --test tests/input_closure.test.mjs tests/cli_input_closure_bridge.test.mjs
node --test tests/*.test.mjs
cargo test --manifest-path cli/Cargo.toml -- --nocapture
RUSTFLAGS="-D warnings" cargo build --release --manifest-path cli/Cargo.toml
```

Obtain actual assigned runners, executed steps, exact head/tree, job/run/attempt receipts, sanitizer results and independent review. The AttoXP Actions source-free canary still reports zero-step failures: [atto-xp/.github#4](https://github.com/atto-xp/.github/issues/4).

**No source-to-binary compiler attestation, signed artifact, real AttoLang compiler-produced guest, iOS/Android simulator/device execution or cross-backend parity is claimed.** Release gating still requires compiler-side resolved-import telemetry, descriptor-relative secure writes, reconciliation of sibling drafts and independently admitted CI.
