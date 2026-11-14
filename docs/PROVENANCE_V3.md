# Provenance v3 — imported AttoLang source closure

The `axp compile` source checksum now uses
`attolang.atto-xp.guest-provenance/3` with
`sourceHashFormat: "atto-xp-source-graph-v3"`.

Previous v2 hashed `.atto` files discovered inside a single app directory.
AttoXP apps also import `.atto` modules in sibling `vendor/` trees. An
unmodified app could therefore compile different guest code after a vendor
change while retaining the same reported source-set digest.

## Source closure

Starting from all `.atto` files under `apps/<app>`, recursively follow
the compiler's static `import module NAME from "PATH";` declarations.
Admitted paths are explicit relative imports (`./`, `../`) and project-root
`+` paths. Every imported module must resolve to an ordinary, non-symlink
`.atto` file inside the app workspace. Dynamic, malformed, missing, escaped,
or unsupported import declarations fail closed. Cyclic imports are deduplicated
and the source graph is bounded at 256 files.

The source workspace is the directory containing `apps/`. Each relative
filename in the digest is anchored to that workspace, so vendored modules
are never excluded. The v3 framing consists of:

- the exact UTF-8/NUL prefix `atto-xp-source-graph-v3\0`;
- a little-endian u64 file count;
- for each unique sorted slash-normalized relative filename: u64 filename
  byte length, UTF-8 filename bytes, u64 content byte length, and file bytes.

This changes the meaning of `sourceSha256` and deliberately requires a new
provenance schema rather than silently reinterpreting v2.

## Compile-time fencing

The CLI snapshots the graph and digest **before** running the pinned compiler,
then re-discovers and re-hashes it afterward. A modified source graph or changed
compiler binary causes an error without publishing the compiled result. Every
guest ABI export is also checked for exactly one signed-i64 definition with
the expected arity. This is **local admission**, not independent attestation.

A filesystem attacker able to race path replacements between inspection and
reads can still exploit standard `canonicalize`/`read` TOCTOU windows; fully
hostile local directories require descriptor-relative, no-symlink, beneath-root
opens, plus a hermetic compiler sandbox. Do not label v3 a signed or reproducible
builder receipt until those controls and independent CI checks exist.

Older v1/v2 manifests remain historical evidence and must not be upgraded
without rebuilding from exact approved source and imported module revisions.
