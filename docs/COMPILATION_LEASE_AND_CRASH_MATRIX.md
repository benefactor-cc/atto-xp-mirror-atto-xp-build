# Exclusive compilation lease and crash-boundary verification

This work is stacked on [Build #20](https://github.com/atto-xp/atto-xp-build/pull/20), and preserves its `guest/<app>.incomplete` build-plan gate. This is a local hardening step, **not** an authenticated release or multi-file ACID transaction.

## Problem fixed

Prior to this change, two `axp compile` commands could execute their compilers concurrently and only contend when staging/finalizing the three guest artifacts. A build plan might also start before the publication marker existed.

Now `BuildLease::begin(out_dir, app)` atomically creates a durable per-application `.incomplete` marker **before** generated-source processing and before the compiler is invoked. A second cooperative `axp compile` for the same output directory fails at lease acquisition, without invoking its compiler. `axp plan` checks that marker at admission and just before printing a plan.

### Defined completion and recovery semantics

- A normal compiler/input-validation error **before publishing any final artifact** drops the Rust lease and removes its marker (best-effort), leaving the prior generation untouched. A crash or power loss skips normal drop, so the marker persists and prevents plans/retries until inspected.
- Each artifact is staged using an exclusive same-directory temporary name, written and fsynced. `BuildLease::publish` atomically renames all three artifact files, syncs the directory, removes the marker, then syncs the directory again before reporting success.
- After entering the publication phase, **any error** retains the marker; it is deliberately not removed by a destructor. No automatic marker repair/retry is implemented. Operators must inspect interrupted outputs and restore a known generation before explicitly clearing the marker.
- The marker is not a universal filesystem transaction: uncooperative readers of raw `.ll`/`.provenance.json` files can still see mixed generations; hostile concurrent directory replacement and descriptor-level publication races remain unresolved. `axp plan` checks the marker twice but does not hold an OS-wide shared lock over every read.
- Per-file atomic renames and Unix fsync do not establish crash-consistency on every filesystem. They require controlled power-loss testing on the supported devices.

## Authored verification

Four **new** Rust artifact-publication unit tests (eight total in the module) check exclusive acquisition, ordinary early-error rollback, every simulated publication boundary (durable lease before rename, after each of the 3 renames, after directory sync) and generated-source symlink denial.

Three **new** Rust black-box CLI integration tests (21 total in `cli/tests/input_closure_integration.rs`) cover an in-flight compiler blocked on a deterministic ready/release handshake, competing compiler and plan rejection, actual process kill of the `axp` parent while the fake compiler is running with a persistent incomplete marker, and ordinary compiler failure preserving an older committed artifact set.

To execute exact-head host regression:

```sh
node --test tests/input_closure.test.mjs tests/cli_input_closure_bridge.test.mjs
node --test tests/*.test.mjs
cargo test --manifest-path cli/Cargo.toml -- --nocapture
RUSTFLAGS="-D warnings" cargo build --release --manifest-path cli/Cargo.toml
```

The existing Node closure suite has been run locally (26/26 pass, 0 fail) against matching Git blob sources. **Rust is not installed in this execution environment; the new Rust code and tests are committed but not compiled or executed here.** The source-org Actions failure remains a P0 runner-admission issue: [atto-xp/.github#4](https://github.com/atto-xp/.github/issues/4). Job results with `steps=null` are **not test evidence**.

## Release gates still required

Obtain exact-head, assigned-runner, stepful CI and Rust `-D warnings` build; independent review and sanitizer/race testing; canonical Git tree and input closure attestations; compiler-resolved import graph matched to pinned inputs; runtime linked-guest E2E across relevant AttoXP platforms. No action on original draft branches or `main` is performed here.
