# AttoXP Immutable Guest Generation v1 (local, non-promoting)

This draft stacks on [Build PR #21](https://github.com/atto-xp/atto-xp-build/pull/21). Its goal is a **single atomic selection of a complete content-addressed artifact generation**, rather than independently overwriting three guest files. It does not weaken Build #19's strict v2 provenance checks or Build #21's compilation lease.

## Layout

```text
guest/
  counter.incomplete                 # durable exclusive compile lease; absent after success
  counter.current                    # canonical single-selector text, committed for axp plan
  generations/
    counter/
      <64-digit-lowercase-sha256>/
        counter.ll
        counter.provenance.json
        counter.input-closure.json
        manifest.json
```

The selector has exactly two lines: `atto-xp-generation-v1` and a lowercase 64-character generation ID. The ID is SHA-256 over domain-separated, length-framed application name, LLVM IR, strict provenance /2, and input-closure /1 bytes. The manifest is canonical JSON recording app identity, generation ID, and three individual SHA-256 digests; it is independently verified by `generation_store::selected`.

A second build of identical bytes can reuse the same checked generation directory. Different inputs produce a different generation ID, retaining the prior directory unchanged. The pointer file is prepared exclusively and atomically renamed **once** after the entire generation directory and contents have been fsynced and validated.

## CLI consumers

- `axp compile ... --out guest` invokes the official compiler path provided by the caller, checks app/transitive closure and compiler identity, then writes only the new immutable generation and updates `guest/<app>.current`. It no longer overwrites the three flat output files.
- `axp plan` resolves the selected generation, validates its canonical selector and manifest, pins **pointer, manifest, IR, closure sidecar, and provenance** to ordinary `100644` blobs at the same claimed Git HEAD, rechecks the transitive input closure and strict provenance /2, then verifies the selector did not change during plan verification. The `<app>.incomplete` gate is checked before and after validation.
- `axp build/run/smoke` resolves the selected generation from the app-local `.axp` or committed repository `guest` before passing its exact IR path to the platform script. This path is still a host development/CI handoff, not native guest execution evidence.
- A legacy **committed** flat-artifact plan can still be inspected only when that app has never had a generation store. If a generation directory exists but the selector is absent, corrupted, symlinked or ambiguous, `axp plan` **fails closed** instead of downgrading.
- Existing historical flat files in an already-migrated workspace are ignored by new-plan selection; they may be removed after consumers are upgraded and their historical Git identity is preserved.

## Crash and recovery semantics

The per-app `BuildLease` is acquired durably **before** compilation. An ordinary compilation error before generation publication releases the lease and leaves any preceding selected generation intact. A process kill leaves `<app>.incomplete`, which forbids plans/retries until a human audits the interrupted attempt.

In generation publication, failure before the pointer flip cannot expose an unselected incomplete generation through the supported selected reader. Failure after the flip may select the fully built new generation, but the lease gate is retained until manual recovery. Do not automatically remove `.incomplete` and assume that the artifact's Git identity is pinned.

There is **no automatic deletion or garbage collection** of older generations. The design intentionally avoids removing a still-referenced generation while concurrent readers may hold its immutable path.

## Tests and evidence limits

New Rust module tests cover pointer switching, byte-for-byte reuse, deleted/corrupt selector denial, forged IR/manifest, symlinked selector/generation root, and abandoned staging directory behavior. Additional Rust CLI tests cover plan Git-blob pinning, migration downgrade denial, successive builds retaining prior generations, manifest corruption, desktop script handoff, rejection of uncommitted generation selectors, and denial of legacy symlinked IR in platform handoff. The consolidated Rust CLI integration file now contains 28 authored tests.

These Rust tests are **authored but not yet compiled or executed in the current local environment** (no `cargo` or `rustc`). The source organization's GitHub Actions runner admission is a separate P0 blocker: [atto-xp/.github issue #4](https://github.com/atto-xp/.github/issues/4). The pre-existing 26-case Node closure suite ran previously on the upstream stack; no new Rust test may be counted as passing from that Node evidence.

Required on the exact draft PR head:

```bash
node --test tests/*.test.mjs
cargo test --manifest-path cli/Cargo.toml -- --nocapture
RUSTFLAGS="-D warnings" cargo build --release --manifest-path cli/Cargo.toml
```

### Still not proven

- The selector rename is atomic at the individual file level; the filesystem is **not** a full ACID transaction, and concurrent hostile ancestor swaps are not prevented without descriptor-relative operations.
- Output immutability is a *content-addressed consistency contract*, not kernel-enforced file immutability; same-user modification is detected at validation, not physically prevented.
- Crash consistency on Windows, macOS, APFS, NTFS, network mounts or device-specific filesystems has not been independently established.
- A reader that bypasses `selected`, the build-plan gate or Git blob verification is outside the supported contract. The platform handoff selects one verified-local generation but does **not** itself attest source compilation or sign artifacts.
- Compiler-resolved imports, authenticated compiler provenance, native guest execution, platform simulator/device E2E and five-backend parity remain independent release gates.
