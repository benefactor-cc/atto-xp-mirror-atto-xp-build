# Local compiler-input closure gate in axp (non-promoting)

This integration branch stacks on Build PR #17 and reconciles Build PR #13 (itself stacked on #8). It preserves the existing `atto-xp-source-set-v2` digest exactly as defined. It does **not** silently redefine the v2 digest to include imported vendor files.

## Changed CLI execution

- `axp compile apps/<app> --out <dir> --compiler <reviewed-compiler-path>` regenerates `strings.atto` and invokes the embedded Node 22-compatible compiler-input inventory **before** the compiler is started. No reachable source may be missing, inaccessible, symlinked or outside the declared repository root.
- After compiler execution, `axp compile` computes the same inventory again, comparing the full canonical JSON bytes. Changed app, generated-string or transitive vendored input bytes abort artifact publishing.
- Before generating `strings.atto`, `axp compile` rejects an existing symlink/non-file target and symlinked generator input; this is still subject to concurrent swap races.
- A successful local compilation writes three files: `<app>.ll`, `<app>.provenance.json` (unchanged /2 schema), and **new** `<app>.input-closure.json` with `attolang.atto-xp.compiler-input-closure/1`. This sidecar expressly retains `LOCAL_UNAUTHENTICATED_NOT_CERTIFIED`.
- `axp plan` recomputes the current source closure and **refuses** a missing, changed, or stale `guest/<app>.input-closure.json` before emitting a build plan.
- Only the canonical `apps/<app>/main.atto` repository layout is supported by this gate. Missing Node, incompatible Node, invalid imports, non-UTF8 inputs and invalid path structure fail closed rather than silently skipping verification.

The checked-in counter/navigation examples currently have no independently verified closure sidecar and still contain legacy provenance metadata. **Do not invent or relabel metadata to force `axp plan` to succeed.** Generate a fresh sidecar with an authorized real compiler after a reviewed integration of build provenance policy.

## Tests and evidence

```bash
node --test tests/*.test.mjs
cargo test --manifest-path cli/Cargo.toml
RUSTFLAGS="-D warnings" cargo build --release --manifest-path cli/Cargo.toml
```

- Source closure and Node-invocation bridge: 26 deterministic tests, including transitive vendor mutation, compiler input changes between pre/postflight, stale generator/sidecar, deleted files and traversal attacks.
- Seven additional native Rust CLI integration tests are authored at `cli/tests/input_closure_integration.rs`: real `axp` invocation with a **fake, untrusted shell compiler**, its transitive vendor mutation, fail-before-compiler check, plan stale/missing sidecars, and two generated-string symlink denial controls. They require `cargo test` and are **NOT_EXECUTED** without a Rust runner; do not equate these with an official compiler proof.
- The Node bridge tests execute the **same embedded ESM program** the Rust CLI launches, but do **not** execute the Rust `axp` command itself; this remains mandatory on an authorized Rust toolchain.
- No PR is mergeable for security evidence purposes merely because a branch was committed. Require exact PR-head and tree, job/run/attempt IDs, assigned runner, real executed steps, and independent review.
- Source-free runner admission is independently blocked: https://github.com/atto-xp/.github/issues/4

## Security boundaries and remaining work

1. The inventory is a lexical host reference, not a compiler-verified import-resolution trace or signed source-to-binary proof. Compiler flags, root semantics, real ORES_PATHS discovery and all compiler-resolved dependencies must be independently reconciled. This branch covers current canonical relative and `+` root imports only.
2. The Node scanner checks symlink components but does not hold file descriptors across asynchronous work. Hostile concurrent filesystem modifications remain a TOCTOU risk; use descriptor-relative secure reads and compiler-side file-open telemetry for a release-grade gate.
3. The Rust CLI requires a trusted Node executable on PATH for the new commands; it deliberately strips `NODE_OPTIONS` and `NODE_PATH` from the verifier process. A compromised executable/toolchain is outside this control.
4. Existing `axp plan` provenance parsing on the #16 base still uses legacy substring extraction; **Build PR #13** contains separate strict /2 parsing and secure vendor-read work. Integrate those changes semantically and rerun exact-head tests before any release claim.
5. No official AttoLang LLVM compiler proof, native simulator/emulator, physical device, signed artifact, multi-backend parity or approved cross-org source transfer is established by this branch.

Keep the branch stacked, draft and non-promoting until all required gates actually execute.

## Integrated strict v2 plan guard

The combined `axp plan` requires a canonical /2 provenance record, verifies the artifact and app source blobs against the claimed Git HEAD, **and** requires the local closure sidecar to be a bounded, regular, committed Git blob at that same head. It reruns the lexical closure verifier and compares it byte-for-byte against the sidecar. No `/1` metadata or self-reported sidecar can silently satisfy these guards. Vendored manifest/source reads preserve Build #8's Linux descriptor-relative `openat2` path; other operating systems and output writes remain TOCTOU-limited. Existing positive provenance plan tests now generate and commit matching local sidecars via Node 22. Seven Rust CLI fake-compiler tests set up a source Git repository before compiling so their synthetic provenance uses a canonical Git SHA.

No Rust/Cargo run, exact-head hosted step execution or official AttoLang source-to-guest receipt is claimed merely from committing the integration.
