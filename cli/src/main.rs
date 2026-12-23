//! `axp`: the AttoXP command line.
mod sha256;
mod strings;
mod vendor_policy;
mod source_manifest;
mod secure_reads;
mod provenance_policy;

use std::collections::HashSet;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

// Every guest export has the exact portable signed-i64 ABI arity.
const GUEST_ARITIES: [usize; 10] = [0, 0, 0, 2, 1, 2, 2, 2, 2, 3];
const GUEST_EXPORTS: [&str; 10] = [
    "axp_guest_abi_major",
    "axp_guest_abi_minor",
    "axp_guest_init",
    "axp_guest_update",
    "axp_guest_node_count",
    "axp_guest_node_kind",
    "axp_guest_node_parent",
    "axp_guest_node_action",
    "axp_guest_node_text_len",
    "axp_guest_node_text_byte",
];

const USAGE: &str = "axp: AttoXP command line

  axp doctor                               report toolchains available per target
  axp new [dir]                            scaffold an app (default: starter)
  axp gen-strings <strings.axp> <out.atto> generate an app's string module
  axp compile [app-dir] [--out <dir>] [--compiler <oreslang-llvmc>]
       [--compiler-sha256 <hex64>] [--compiler-source-head <git-sha>]
                                           compile .atto to portable guest IR
  axp vendor sync|check [--repo <dir>] [--workspace <dir>]
                                           refresh or verify vendored sources
  axp build --target <t> --app <dir> [--workspace <dir>]
  axp run   --target <t> --app <dir> [--workspace <dir>]
  axp test  [--target <t>] [--app <dir>]    run native smoke tests\n  axp smoke --target <t> --app <dir> [--workspace <dir>]
       [--guest-origin compiler --compiler <path> --compiler-sha256 <hex64>
        --compiler-source-head <git-sha>]
                                           build and drive the real widgets
  axp plan  --target <t> --app <dir>       print a build plan for atto-xp-build's checker
  axp package --target <t> --app <dir>     ad-hoc signed .app (macos only)

From a scaffold root or app, build/run/test/plan default to that app and host.\nDesktop plan is a local preview only. Mobile plans require committed sources and guest provenance.\nTargets: macos linux windows ios-sim android
Use --guest-origin compiler to forbid checked-in guest IR and require a
freshly compiled guest, exact compiler binary digest and source Git HEAD.
Without it, precompiled IR is allowed for development ONLY, not compiler proof.
Environment: ATTOXP_COMPILER (oreslang-llvmc), ATTOXP_WORKSPACE (dir of repo checkouts)
";

type Res<T = ()> = Result<T, String>;

struct Opts {
    positional: Vec<String>,
    flags: Vec<(String, String)>,
}

impl Opts {
    fn parse(args: &[String]) -> Res<Opts> {
        let mut o = Opts { positional: vec![], flags: vec![] };
        let mut i = 0;
        while i < args.len() {
            if let Some(name) = args[i].strip_prefix("--") {
                let value = args.get(i + 1).ok_or(format!("--{name} needs a value"))?;
                if o.flags.iter().any(|(old, _)| old == name) {
                    return Err(format!("duplicate flag --{name}"));
                }
                o.flags.push((name.to_string(), value.clone()));
                i += 2;
            } else {
                o.positional.push(args[i].clone());
                i += 1;
            }
        }
        Ok(o)
    }
    fn flag(&self, name: &str) -> Option<&str> {
        self.flags.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn need(&self, name: &str) -> Res<&str> {
        self.flag(name).ok_or(format!("missing --{name}"))
    }
    fn only(&self, allowed: &[&str]) -> Res {
        for (name, _) in &self.flags {
            if !allowed.contains(&name.as_str()) {
                return Err(format!("unknown flag --{name}"));
            }
        }
        Ok(())
    }
}

fn read(path: &Path) -> Res<Vec<u8>> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}
fn read_text(path: &Path) -> Res<String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}
fn write(path: &Path, data: &[u8]) -> Res {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
}
fn capture(cmd: &mut Command) -> Res<String> {
    let out = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if !out.status.success() {
        return Err(format!(
            "{:?} failed: {}",
            cmd.get_program(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
fn json_escape(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32).chars().collect(),
            c => vec![c],
        })
        .collect()
}
fn git_head(dir: &Path) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(dir).args(["rev-parse", "HEAD"]).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}
fn git_dirty(dir: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["status", "--porcelain"])
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(true)
}

fn gen_strings(input: &Path, output: &Path) -> Res {
    let entries = strings::parse(&read_text(input)?)?;
    write(output, strings::generate(&entries).as_bytes())
}

/// Fail closed before unbounded recursive filesystem discovery can
/// exhaust the CLI stack or allocate an arbitrarily large source manifest.
const MAX_SOURCE_DISCOVERY_ENTRIES: usize = 4096;
const MAX_SOURCE_DIRECTORY_DEPTH: usize = 64;

/// Every `.atto` the guest could have been built from, sorted for a stable digest.
fn atto_files(dir: &Path, out: &mut Vec<PathBuf>) -> Res {
    fn visit(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, visited: &mut usize) -> Res {
        if depth > MAX_SOURCE_DIRECTORY_DEPTH {
            return Err("AttoLang directory nesting exceeds source limit".into());
        }
        let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            *visited += 1;
            if *visited > MAX_SOURCE_DISCOVERY_ENTRIES {
                return Err("AttoLang source discovery exceeds entry limit".into());
            }
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() {
                return Err(format!("symlink in AttoLang source tree: {}", path.display()));
            }
            if kind.is_dir() {
                visit(&path, out, depth + 1, visited)?;
            } else if kind.is_file() && path.extension().is_some_and(|x| x == "atto") {
                if out.len() >= PLAN_MAX_SOURCE_FILES {
                    return Err("AttoLang source count exceeds limit".into());
                }
                out.push(path);
            }
        }
        Ok(())
    }
    let mut visited = 0;
    visit(dir, out, 0, &mut visited)?;
    out.sort();
    Ok(())
}

fn is_llvm_intrinsic(declaration: &str) -> bool {
    declaration.contains(" @llvm.")
}

/// Fails closed: the output must be portable, freestanding, and export the full ABI.
fn check_guest_ir(ir: &str) -> Res {
    if ir.is_empty() || ir.len() > 20 * 1024 * 1024 {
        return Err("empty or oversized compiler IR".into());
    }
    for line in ir.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("target triple") || trimmed.starts_with("target datalayout") {
            return Err(format!("guest IR is target-specific: {line}"));
        }
        if trimmed.starts_with("declare ") && !is_llvm_intrinsic(trimmed) {
            return Err(format!("guest needs a native runtime, which a guest may not: {line}"));
        }
    }
    for (name, arity) in GUEST_EXPORTS.iter().zip(GUEST_ARITIES.iter()) {
        let needle = format!("define i64 @{name}(");
        let defs: Vec<&str> = ir.lines().map(str::trim_start)
            .filter(|line| line.starts_with(&needle)).collect();
        if defs.len() != 1 {
            return Err(format!("guest must define {name} exactly once"));
        }
        let after_name = defs[0].strip_prefix(&needle)
            .ok_or("malformed ABI export header")?;
        let (params, body) = after_name.split_once(')')
            .ok_or("unterminated ABI export signature")?;
        if !body.trim().starts_with('{') {
            return Err(format!("guest export {name} has no function body"));
        }
        let arguments: Vec<&str> = if params.trim().is_empty() {
            vec![]
        } else {
            params.split(',').collect()
        };
        if arguments.len() != *arity || arguments.iter().any(|p| {
            let rest = p.trim_start().strip_prefix("i64").unwrap_or("");
            !rest.is_empty() && !rest.trim_start().starts_with('%')
        }) {
            return Err(format!("guest export {name} has wrong signed-i64 ABI signature"));
        }
    }
    Ok(())
}

fn compile(opts: &Opts) -> Res {
    opts.only(&["out", "compiler", "compiler-sha256", "compiler-source-head"])?;
    let app = PathBuf::from(opts.positional.first().ok_or("usage: axp compile <app-dir> --out <dir>")?);
    let out_dir = PathBuf::from(opts.need("out")?);
    let compiler = opts
        .flag("compiler")
        .map(String::from)
        .or_else(|| std::env::var("ATTOXP_COMPILER").ok())
        .ok_or("no compiler: pass --compiler or set ATTOXP_COMPILER to oreslang-llvmc")?;
    // Resolve only a file executable supplied by the operator, never the shell.
    // The digest and Git HEAD pins are independent requirements for proof mode.
    let compiler_metadata = fs::symlink_metadata(&compiler)
        .map_err(|e| format!("{compiler}: {e}"))?;
    if compiler_metadata.file_type().is_symlink() || !compiler_metadata.is_file() {
        return Err("compiler path must be an ordinary file, not a symlink".into());
    }
    let compiler = fs::canonicalize(&compiler).map_err(|e| format!("{compiler}: {e}"))?;
    let observed_binary_sha256 = sha256::hex(&read(&compiler)?);
    if let Some(expected) = opts.flag("compiler-sha256") {
        if expected.len() != 64 || !expected.bytes().all(|b|
            b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || observed_binary_sha256 != expected {
            return Err("compiler SHA-256 pin missing, noncanonical or mismatched".into());
        }
    }
    let compiler_dir = compiler.parent().unwrap_or(Path::new("."));
    let source_head = git_head(compiler_dir);
    if let Some(expected) = opts.flag("compiler-source-head") {
        if expected.len() != 40 || !expected.bytes().all(|b|
            b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || source_head.as_deref() != Some(expected) {
            return Err("compiler source Git HEAD missing, invalid or mismatched".into());
        }
    }
    let app = fs::canonicalize(&app)
        .map_err(|e| format!("{}: {e}", app.display()))?;
    let name = app.file_name()
        .ok_or("app dir has no name")?
        .to_string_lossy()
        .into_owned();

    let strings_src = app.join("strings.axp");
    if strings_src.exists() {
        gen_strings(&strings_src, &app.join("strings.atto"))?;
    }
    // Bind the exact recursive .atto source graph before any compilation.
    // The app convention is <workspace>/apps/<app>; imported vendored modules
    // must be fingerprinted too, not only sources inside apps/<app>.
    let source_root = app.parent().and_then(Path::parent)
        .ok_or("AttoXP app must be in <workspace>/apps/<name>")?;
    let source_snapshot = || -> Res<String> {
        let mut initial = Vec::new();
        atto_files(&app, &mut initial)?;
        let closed = source_manifest::source_closure(source_root, &initial)?;
        source_manifest::digest_files(source_root, &closed)
    };
    let source_sha256 = source_snapshot()?;
    let mut cmd = Command::new(&compiler);
    cmd.arg("--tree-shake");
    for export in GUEST_EXPORTS {
        cmd.arg(format!("--tree-shake-root={export}"));
    }
    cmd.arg("--target=host").arg(app.join("main.atto"));
    let ir = capture(&mut cmd)?;
    check_guest_ir(&ir)?;
    // Source or compiler swapping while compilation runs must invalidate the
    // locally asserted provenance. The open/read sequence is not an atomic
    // sandbox against hostile filesystem writers; see provenance documentation.
    if source_snapshot()? != source_sha256 {
        return Err("AttoLang source/import graph changed during compilation".into());
    }
    if sha256::hex(&read(&compiler)?) != observed_binary_sha256 {
        return Err("compiler bytes changed during compilation".into());
    }
    let provenance = format!(
        "{{\n  \"schema\": \"attolang.atto-xp.guest-provenance/3\",\n  \"app\": \"{}\",\n  \"compilerBackend\": \"llvm\",\n  \"compilerSourceCommit\": \"{}\",\n  \"compilerBinarySha256\": \"{}\",\n  \"sourceHashFormat\": \"atto-xp-source-graph-v3\",\n  \"sourceSha256\": \"{}\",\n  \"irSha256\": \"{}\"\n}}\n",
        json_escape(&name),
        source_head.unwrap_or_else(|| "unknown".into()),
        observed_binary_sha256,
        source_sha256,
        sha256::hex(ir.as_bytes()),
    );
    write(&out_dir.join(format!("{name}.ll")), ir.as_bytes())?;
    write(&out_dir.join(format!("{name}.provenance.json")), provenance.as_bytes())?;
    println!("axp: compiled {name} -> {}", out_dir.join(format!("{name}.ll")).display());
    Ok(())
}

/// `vendor/attoxp/vendor.txt` lists `<repo> <path>` lines. Copies are pinned by
/// `vendor.lock` and `SHA256SUMS`, which CI can verify with no other tooling.
fn vendor(opts: &Opts) -> Res {
    opts.only(&["repo", "workspace"])?;
    let mode = opts.positional.first().map(String::as_str).ok_or("usage: axp vendor sync|check")?;
    let repo = PathBuf::from(opts.flag("repo").unwrap_or("."));
    let root = repo.join("vendor/attoxp");
    match mode {
        "check" => {
            let sums = String::from_utf8(secure_reads::read_beneath(&root, "SHA256SUMS")?)
                .map_err(|e| e.to_string())?;
            let mut count = 0;
            let mut seen = HashSet::new();
            for line in sums.lines() {
                let (want, rel) = line.split_once("  ").ok_or(format!("bad SHA256SUMS line: {line}"))?;
                if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                    return Err(format!("invalid vendor SHA256 digest for {rel}"));
                }
                if !seen.insert(rel.to_string()) {
                    return Err(format!("duplicate vendored path: {rel}"));
                }
                if !vendor_policy::safe_relative_file(rel) {
                    return Err(format!("unsafe vendored file path: {rel}"));
                }
                let canonical_root = fs::canonicalize(&root).map_err(|e| e.to_string())?;
                let canonical_file = fs::canonicalize(root.join(rel)).map_err(|e| e.to_string())?;
                if !canonical_file.starts_with(&canonical_root) {
                    return Err(format!("vendored path escapes root: {rel}"));
                }
                vendor_policy::reject_symlink_components(&root, rel)?;
                if !canonical_file.is_file() {
                    return Err(format!("vendored entry is not a regular file: {rel}"));
                }
                if sha256::hex(&secure_reads::read_beneath(&root, rel)?) != want {
                    return Err(format!("vendored file modified: {rel}"));
                }
                count += 1;
            }
            if count == 0 { return Err("no vendored files to verify".into()); }
            println!("axp: {count} vendored files match SHA256SUMS");
            Ok(())
        }
        "sync" => {
            let workspace = workspace(opts, &repo)?;
            let manifest = String::from_utf8(secure_reads::read_beneath(&root, "vendor.txt")?)
                .map_err(|e| e.to_string())?;
            let mut sums = String::new();
            let mut seen_paths = HashSet::new();
            let mut locks: Vec<String> = Vec::new();
            for line in manifest.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let (source, path) = line.split_once(' ').ok_or(format!("bad vendor.txt line: {line}"))?;
                if !vendor_policy::safe_relative_file(source) || source.contains('/') ||
                    !vendor_policy::safe_relative_file(path) {
                    return Err(format!("unsafe vendor manifest path: {source} {path}"));
                }
                if !seen_paths.insert(format!("{source}/{path}")) {
                    return Err(format!("duplicate vendor manifest source: {source}/{path}"));
                }
                let source_dir = workspace.join(source);
                if git_dirty(&source_dir) {
                    return Err(format!("{source} has uncommitted changes; commit before vendoring"));
                }
                let commit = git_head(&source_dir).ok_or(format!("{source} is not a git checkout"))?;
                let entry = format!("{source} {commit}");
                if !locks.contains(&entry) {
                    locks.push(entry);
                }
                let source_root = fs::canonicalize(&source_dir).map_err(|e| e.to_string())?;
                let source_file = fs::canonicalize(source_dir.join(path)).map_err(|e| e.to_string())?;
                if !source_file.starts_with(&source_root) {
                    return Err(format!("source path escapes repository: {path}"));
                }
                vendor_policy::reject_symlink_components(&source_dir, path)?;
                if !source_file.is_file() { return Err(format!("vendor source not a regular file: {path}")); }
                let data = secure_reads::read_beneath(&source_dir, path)?;
                let rel = format!("{source}/{path}");
                let destination = root.join(&rel);
                let parent = destination.parent().ok_or("vendor destination has no parent")?;
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                let canonical_root = fs::canonicalize(&root).map_err(|e| e.to_string())?;
                let canonical_parent = fs::canonicalize(parent).map_err(|e| e.to_string())?;
                if !canonical_parent.starts_with(&canonical_root) {
                    return Err(format!("vendor destination escapes root: {rel}"));
                }
                if fs::symlink_metadata(&destination)
                    .map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                    return Err(format!("vendor destination is a symlink: {rel}"));
                }
                write(&destination, &data)?;
                sums += &format!("{}  {rel}\n", sha256::hex(&data));
            }
            write(&root.join("SHA256SUMS"), sums.as_bytes())?;
            write(&root.join("vendor.lock"), (locks.join("\n") + "\n").as_bytes())?;
            println!("axp: vendored {} files from {} repos", sums.lines().count(), locks.len());
            Ok(())
        }
        other => Err(format!("unknown vendor mode {other}")),
    }
}

fn workspace(opts: &Opts, from: &Path) -> Res<PathBuf> {
    if let Some(w) = opts.flag("workspace") {
        return Ok(PathBuf::from(w));
    }
    if let Ok(w) = std::env::var("ATTOXP_WORKSPACE") {
        return Ok(PathBuf::from(w));
    }
    let here = fs::canonicalize(from).map_err(|e| e.to_string())?;
    here.parent().map(Path::to_path_buf).ok_or("cannot infer workspace; pass --workspace".into())
}

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Build,
    Run,
    Smoke,
}

fn platform_script(target: &str, workspace: &Path) -> Res<(PathBuf, &'static str)> {
    let (repo, script, plat) = match target {
        "macos" => ("atto-xp-desktop", "scripts/build-unix.sh", "macos"),
        "linux" => ("atto-xp-desktop", "scripts/build-unix.sh", "linux"),
        "windows" => ("atto-xp-desktop", "scripts/build-windows.ps1", "windows"),
        "ios-sim" => ("atto-xp-ios", "scripts/build-sim.sh", "ios-sim"),
        "android" => ("atto-xp-android", "scripts/build.sh", "android"),
        other => return Err(format!("unknown target `{other}`; expected macos linux windows ios-sim android")),
    };
    Ok((workspace.join(repo).join(script), plat))
}

/* The platform receives a checked immutable-by-convention input digest.
 * Platform-specific build scripts independently check the bytes before and
 * after native compilation. This does NOT authenticate an external builder. */
fn pinned_guest_digest(guest: &Path) -> Res<String> {
    let metadata = fs::symlink_metadata(guest).map_err(|e| e.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("compiled guest IR must be an ordinary non-symlink file".into());
    }
    Ok(sha256::hex(&read(guest)?))
}

/// Compiles the app if a compiler is available, otherwise uses IR already next
/// to it, then hands off to the platform repo's own script.
fn drive(opts: &Opts, action: Action) -> Res {
    opts.only(&["target", "app", "workspace", "compiler",
                "guest-origin", "compiler-sha256", "compiler-source-head"])?;
    let origin = opts.flag("guest-origin").unwrap_or("auto");
    if origin != "auto" && origin != "compiler" {
        return Err("--guest-origin must be auto or compiler".into());
    }
    let has_compiler = opts.flag("compiler").is_some() || std::env::var("ATTOXP_COMPILER").is_ok();
    if origin == "compiler" && (!has_compiler ||
        opts.flag("compiler-sha256").is_none() ||
        opts.flag("compiler-source-head").is_none()) {
        return Err("compiler guest origin requires a compiler, exact SHA-256 and source HEAD".into());
    }
    if !has_compiler && (opts.flag("compiler-sha256").is_some() ||
                         opts.flag("compiler-source-head").is_some()) {
        return Err("compiler pins require a compiler".into());
    }
    let target = opts.need("target")?;
    let app = fs::canonicalize(opts.need("app")?).map_err(|e| format!("--app: {e}"))?;
    let name = app.file_name().ok_or("app dir has no name")?.to_string_lossy().into_owned();
    let workspace = workspace(opts, Path::new("."))?;
    let (script, _) = platform_script(target, &workspace)?;
    if !script.exists() {
        return Err(format!("{} not found; check --workspace", script.display()));
    }
    let out = app.join(".axp");
    let mut guest = out.join(format!("{name}.ll"));
    if has_compiler {
        let mut flags = vec![("out".to_string(), out.to_string_lossy().into_owned())];
        for key in ["compiler", "compiler-sha256", "compiler-source-head"] {
            if let Some(value) = opts.flag(key) {
                flags.push((key.into(), value.into()));
            }
        }
        compile(&Opts { positional: vec![app.to_string_lossy().into_owned()], flags })?;
    } else if !guest.exists() {
        let committed = app
            .parent()
            .and_then(Path::parent)
            .map(|repo| repo.join("guest").join(format!("{name}.ll")))
            .filter(|p| p.exists());
        guest = committed.ok_or("no ATTOXP_COMPILER set and no compiled guest found")?;
    }
    let mut cmd = if target == "windows" {
        let mut c = Command::new("pwsh");
        c.args(["-NoProfile", "-File"]).arg(&script);
        c
    } else {
        let mut c = Command::new("bash");
        c.arg(&script);
        c
    };
    if origin == "compiler" {
        cmd.env("AXP_REQUIRE_PINNED_GUEST", "1")
            .env("AXP_GUEST_LL_SHA256", pinned_guest_digest(&guest)?);
    } else {
        // Never inherit stale evidence labels into a development-mode launch.
        cmd.env_remove("AXP_REQUIRE_PINNED_GUEST")
            .env_remove("AXP_GUEST_LL_SHA256");
    }
    cmd.env("AXP_APP_NAME", &name)
        .env("AXP_GUEST_LL", &guest)
        .env("AXP_SMOKE_C", app.join("smoke.c"))
        .env("AXP_TARGET", target)
        .env("AXP_OUT", out.join(target))
        .env(
            "AXP_ACTION",
            match action {
                Action::Build => "build",
                Action::Run => "run",
                Action::Smoke => "smoke",
            },
        );
    let status = cmd.status().map_err(|e| format!("{}: {e}", script.display()))?;
    if !status.success() {
        return Err(format!("{} failed", script.display()));
    }
    Ok(())
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn doctor() {
    let line = |label: &str, ok: bool, need: &str| {
        println!("{} {label:<9} {need}", if ok { "ok " } else { "-- " });
    };
    let compiler = std::env::var_os("ATTOXP_COMPILER").is_some_and(|p| {
        let Ok(meta) = fs::metadata(p) else { return false };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 { return false; }
        }
        meta.is_file()
    });
    line("compiler", compiler, "ATTOXP_COMPILER=path/to/oreslang-llvmc");
    line("clang", have("clang"), "clang");
    let mac = cfg!(target_os = "macos");
    line("macos", mac && have("clang"), "macOS with clang");
    let sim_sdk = mac
        && Command::new("xcrun")
            .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    line("ios-sim", sim_sdk, "full Xcode with the iOS Simulator SDK");
    let gtk = Command::new("pkg-config").args(["--exists", "gtk4"]).status().map(|s| s.success()).unwrap_or(false);
    line("linux", cfg!(target_os = "linux") && gtk, "Linux with libgtk-4-dev");
    line("windows", cfg!(windows) && have("clang"), "Windows with LLVM clang and the Windows SDK");
    line("android", std::env::var("ANDROID_HOME").is_ok() && have("gradle"), "ANDROID_HOME with NDK, and gradle");
}

const NEW_MAIN: &str = r#"// An AttoXP app: pure functions over one integer of state.
import module ui from "../../vendor/attoxp/atto-xp-ui/src/ui";
import module strings from "./strings";

pub fnc axp_guest_abi_major(): int { return 1; }
pub fnc axp_guest_abi_minor(): int { return 0; }
pub fnc axp_guest_init(): int { return 0; }
pub fnc axp_guest_update(int state, int action): int {
  if (action == 1) { return state + 1; } fi
  return state;
}
pub fnc axp_guest_node_count(int state): int { return 3; }
pub fnc axp_guest_node_kind(int state, int node): int {
  if (node == 0) { return ui.column(); } fi
  if (node == 1) { return ui.text(); } fi
  return ui.button();
}
pub fnc axp_guest_node_parent(int state, int node): int {
  if (node == 0) { return ui.root_parent(); } fi
  return 0;
}
pub fnc axp_guest_node_action(int state, int node): int {
  if (node == 2) { return 1; } fi
  return 0;
}
pub fnc axp_guest_node_text_len(int state, int node): int {
  if (node == 1) { return ui.dec_len(state); } fi
  if (node == 2) { return strings.len(strings.press_me()); } fi
  return 0;
}
pub fnc axp_guest_node_text_byte(int state, int node, int pos): int {
  if (node == 1) { return ui.dec_byte(state, pos); } fi
  if (node == 2) { return strings.byte(strings.press_me(), pos); } fi
  return 0;
}
"#;

const NEW_STRINGS: &str = "press_me = \"Press me\"\n";

/// Revision 1 creates column, label and button. Revision 2 updates the label to 1.
const NEW_SMOKE: &str = r#"#include "attoxp_smoke.h"

/* Ids are node index + 1: 2 is the label, 3 is the button. */
static const axp_smoke_step STEPS[] = {
    {AXP_SMOKE_EXPECT, 2, "0"},
    {AXP_SMOKE_PRESS, 3, 0},
    {AXP_SMOKE_EXPECT, 2, "1"},
    {AXP_SMOKE_END, 0, 0},
};

static const axp_smoke_script SCRIPT = {"__APP__", STEPS, 2, 0xebf1d6004e0b2a74ull};

const axp_smoke_script *axp_smoke_linked(void) { return &SCRIPT; }
"#;

/// Copies the shipped UI library and app template into a new app directory.
fn new_app(opts: &Opts) -> Res {
    opts.only(&["workspace"])?;
    let dir = PathBuf::from(opts.positional.first().ok_or("usage: axp new <dir>")?);
    if dir.symlink_metadata().is_ok() {
        return Err(format!("{} already exists", dir.display()));
    }
    let workspace = workspace(opts, Path::new("."))?;
    let ui = read(&workspace.join("atto-xp-ui/src/ui.atto"))?;
    let name = dir.file_name().ok_or("<dir> has no name")?.to_string_lossy().into_owned();
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("use letters, digits, underscore or hyphen for the app name".into());
    }
    let app = dir.join("apps").join(&name);
    write(&dir.join("vendor/attoxp/atto-xp-ui/src/ui.atto"), &ui)?;
    write(&app.join("main.atto"), NEW_MAIN.as_bytes())?;
    write(&app.join("strings.axp"), NEW_STRINGS.as_bytes())?;
    write(&app.join("smoke.c"), NEW_SMOKE.replace("__APP__", &name).as_bytes())?;
    write(&dir.join(".gitignore"), b".axp/\n")?;
    println!("axp: created {}. Next: axp run --target <t> --app {}", app.display(), app.display());
    Ok(())
}

/// Bind a local source/artifact byte stream to the named HEAD tree blob,
/// not merely to a Git commit printed beside mutable working-copy files.
fn verified_git_path(repo: &Path, path: &Path) -> Result<String, String> {
    let relative = path.strip_prefix(repo).map_err(|e| e.to_string())?;
    let rel = relative.to_str().ok_or("non-UTF8 git path")?.replace('\\', "/");
    if !vendor_policy::safe_relative_file(&rel) {
        return Err("unsafe or noncanonical Git tree path".into());
    }
    Ok(rel)
}
const PLAN_MAX_SOURCE_FILES: usize = 1024;
const PLAN_MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const PLAN_MAX_SOURCE_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const PLAN_MAX_PROVENANCE_BYTES: u64 = 4096;
const PLAN_MAX_IR_BYTES: u64 = 64 * 1024 * 1024;

/// Return exactly one bounded byte snapshot after comparing it to the
/// immutable Git object for the pinned HEAD. Callers MUST hash/parse only
/// these bytes, never reopen the worktree path after verification.
fn pinned_worktree_bytes(
    repo: &Path, path: &Path, pinned_head: &str, max_bytes: u64
) -> Res<Vec<u8>> {
    let rel = verified_git_path(repo, path)?;
    // Reject symlink blobs in the pinned Git tree, even if the working copy
    // was replaced with a regular file containing identical link text.
    let tree_entry = capture(Command::new("git").arg("-C").arg(repo)
        .arg("ls-tree").arg(pinned_head).arg("--").arg(&rel))?;
    let (header, listed) = tree_entry.trim_end_matches('\n')
        .split_once('\t').ok_or("missing or malformed Git tree entry")?;
    if listed != rel ||
       !(header.starts_with("100644 blob ") || header.starts_with("100755 blob ")) {
        return Err(format!("Git HEAD path is not an ordinary blob: {rel}"));
    }
    // Check the immutable blob size BEFORE loading it into memory. An
    // attacker-controlled tracked file must never cause unbounded allocation.
    let object_size = capture(Command::new("git").arg("-C").arg(repo)
        .arg("cat-file").arg("-s").arg(format!("{pinned_head}:{rel}")))?;
    let expected_size: u64 = object_size.trim().parse()
        .map_err(|_| format!("invalid Git object size: {rel}"))?;
    if expected_size > max_bytes {
        return Err(format!("pinned Git blob exceeds plan byte budget: {rel}"));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!("not an ordinary worktree file: {rel}"));
    }
    if meta.len() > max_bytes {
        return Err(format!("worktree file exceeds plan byte budget: {rel}"));
    }
    // Bound even a concurrent file expansion after metadata inspection.
    // Verify the OPEN descriptor is a regular file before reading its bytes.
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW prevents a final-component symlink swap after lstat;
        // O_NONBLOCK prevents a swapped-in FIFO from hanging at open().
        // Linux constants are stable across supported Linux architectures.
        const O_NOFOLLOW: i32 = 0o400000;
        const O_NONBLOCK: i32 = 0o4000;
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    let file = options.open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err(format!("opened path is not a regular file: {rel}"));
    }
    let mut snapshot = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut snapshot)
        .map_err(|e| format!("failed bounded read {rel}: {e}"))?;
    if snapshot.len() as u64 != expected_size {
        return Err(format!("worktree file length differs from Git HEAD: {rel}"));
    }
    // Git blob data is binary. Do not use lossy UTF-8 conversion or the
    // process exit status alone as the byte comparison. The immutable Git
    // blob has already been checked against the declared byte budget.
    let object = Command::new("git").arg("-C").arg(repo)
        .arg("cat-file").arg("blob").arg(format!("{pinned_head}:{rel}"))
        .output().map_err(|e| e.to_string())?;
    if !object.status.success() {
        return Err(format!("missing Git HEAD blob {rel}: {}",
            String::from_utf8_lossy(&object.stderr).trim()));
    }
    if snapshot != object.stdout {
        return Err(format!("worktree file differs from Git HEAD blob: {rel}"));
    }
    Ok(snapshot)
}

fn plan(opts: &Opts) -> Res {
    opts.only(&["target", "app"])?;
    let target = match opts.need("target")? {
        t @ ("linux" | "macos" | "windows") => {
            let app = fs::canonicalize(opts.need("app")?).map_err(|e| format!("--app: {e}"))?;
            if !app.join("main.atto").is_file() { return Err("missing main.atto".into()); }
            let name = app.file_name().ok_or("app dir has no name")?.to_string_lossy();
            println!("{{\"schema\":\"attolang.atto-xp.local-preview/1\",\"target\":\"{t}\",\"app\":\"{}\",\"entry\":\"main.atto\",\"output\":\".axp/{t}\"}}", json_escape(&name));
            return Ok(());
        }
        "ios-sim" => "ios-arm64",
        "android" => "android-arm64",
        other => return Err(format!("unknown target {other}")),
    };
    let app = fs::canonicalize(opts.need("app")?).map_err(|e| format!("--app: {e}"))?;
    let name = app.file_name().ok_or("app dir has no name")?.to_string_lossy().into_owned();
    let repo = app.parent().and_then(Path::parent).ok_or("cannot find the app's repo")?;
    let commit = git_head(repo).ok_or("app is not in a git checkout")?;
    if commit.len() != 40 || !commit.bytes().all(|b|
            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("noncanonical Git SHA-1 source commit".into());
    }
    let tree = capture(Command::new("git").arg("-C").arg(repo)
        .arg("rev-parse").arg(format!("{commit}^{{tree}}")))?;
    let guest_dir = repo.join("guest");
    let guest_meta = fs::symlink_metadata(&guest_dir).map_err(|e| e.to_string())?;
    if !guest_meta.file_type().is_dir() {
        return Err("guest artifact directory is not an ordinary directory".into());
    }
    let provenance_path = guest_dir.join(format!("{name}.provenance.json"));
    let provenance_meta = fs::symlink_metadata(&provenance_path).map_err(|e| e.to_string())?;
    if !provenance_meta.file_type().is_file() || provenance_meta.len() > 4096 {
        return Err("non-regular or oversized provenance file".into());
    }
    let provenance = String::from_utf8(
        pinned_worktree_bytes(repo, &provenance_path, &commit, PLAN_MAX_PROVENANCE_BYTES)?)
        .map_err(|e| format!("invalid provenance UTF-8: {e}"))?;
    let mut sources = Vec::new();
    atto_files(&app, &mut sources)?;
    if sources.len() > PLAN_MAX_SOURCE_FILES {
        return Err("too many AttoLang sources in build plan".into());
    }
    let app_rel = verified_git_path(repo, &app)?;
    let tree_list = capture(Command::new("git").arg("-C").arg(repo)
        .args(["ls-tree", "-r", "--name-only"]).arg(&commit)
        .arg("--").arg(&app_rel))?;
    let tracked_sources: HashSet<String> = tree_list.lines()
        .filter(|path| path.ends_with(".atto")).map(str::to_string).collect();
    let actual_sources: HashSet<String> = sources.iter()
        .map(|path| verified_git_path(repo, path))
        .collect::<Result<_,_>>()?;
    if tracked_sources != actual_sources || actual_sources.is_empty() {
        return Err("local AttoLang source-set differs from claimed Git tree".into());
    }
    let mut pinned_sources = Vec::new();
    let mut remaining = PLAN_MAX_SOURCE_TOTAL_BYTES;
    for source in &sources {
        let rel = source.strip_prefix(&app).map_err(|e| e.to_string())?;
        let rel = rel.to_str().ok_or("non-UTF8 source path")?.replace('\\', "/");
        let bytes = pinned_worktree_bytes(
            repo, source, &commit, PLAN_MAX_SOURCE_BYTES.min(remaining))?;
        remaining -= bytes.len() as u64;
        pinned_sources.push((rel, bytes));
    }
    let current_source_hash = source_manifest::digest_entries_tagged(&pinned_sources, source_manifest::SOURCE_SET_V2_TAG)?;
    let ir_path = guest_dir.join(format!("{name}.ll"));
    let ir_meta = fs::symlink_metadata(&ir_path).map_err(|e| e.to_string())?;
    if !ir_meta.file_type().is_file() || ir_meta.len() > 64 * 1024 * 1024 {
        return Err("non-regular or oversized guest IR".into());
    }
    let current_ir_hash = sha256::hex(
        &pinned_worktree_bytes(repo, &ir_path, &commit, PLAN_MAX_IR_BYTES)?);
    // No legacy /1, ambiguous free-text substring extraction, or forged hashes.
    // This remains a local build plan: a matching hash does NOT authenticate
    // the claimed compiler binary/source commit or certify guest execution.
    let verified = provenance_policy::inspect(
        &provenance, &name, &current_source_hash, &current_ir_hash)?;
    println!(
        "{{\"schema\":\"attolang.atto-xp.build-plan/1\",\"target\":\"{target}\",\"abi\":{{\"major\":1,\"minor\":0}},\"source\":{{\"entry\":\"apps/{name}/main.atto\",\"commit\":\"{commit}\",\"tree\":\"{}\",\"fixtureSha256\":\"{}\"}},\"compiler\":{{\"backend\":\"llvm\",\"sourceCommit\":\"{}\",\"binarySha256\":\"{}\"}},\"delivery\":{{\"kind\":\"bundled-aot\",\"downloadedExecutableCode\":false,\"signatureRequired\":true}},\"permissions\":{{\"network\":false,\"camera\":false,\"location\":false}}}}",
        tree.trim(),
        verified.source_sha256,
        verified.compiler_source_commit,
        verified.compiler_binary_sha256,
    );
    Ok(())
}

/// Store signing needs credentials and a device; refuse rather than pretend.
fn package(opts: &Opts) -> Res {
    opts.only(&["target", "app", "workspace", "compiler",
                "guest-origin", "compiler-sha256", "compiler-source-head"])?;
    if opts.need("target")? != "macos" {
        return Err("axp package only covers macos (ad-hoc). Release signing for iOS and Android is not implemented".into());
    }
    drive(opts, Action::Build)?;
    let app = fs::canonicalize(opts.need("app")?).map_err(|e| e.to_string())?;
    let name = app.file_name().ok_or("app dir has no name")?.to_string_lossy().into_owned();
    let bundle = app.join(".axp/macos").join(format!("{name}.app"));
    capture(Command::new("codesign").args(["--force", "--deep", "--sign", "-"]).arg(&bundle))?;
    println!("axp: ad-hoc signed {} (not notarized; for local use only)", bundle.display());
    Ok(())
}

fn current_app() -> Res<String> {
    let dir = std::env::current_dir().map_err(|e| e.to_string())?;
    if dir.join("main.atto").is_file() { return Ok(".".into()); }
    if let Some(name) = dir.file_name() {
        let app = dir.join("apps").join(name);
        if app.join("main.atto").is_file() {
            return app.into_os_string().into_string().map_err(|_| "app path requires UTF-8".into());
        }
    }
    Err("run in an app or scaffold root, or specify the app directory".into())
}

fn defaults(command: &str, opts: &mut Opts) -> Res {
    match command {
        "doctor" | "new" | "compile" | "plan" | "build" | "run" | "test" | "smoke" => (),
        _ => return Ok(()),
    }
    let max = usize::from(matches!(command, "new" | "compile"));
    if opts.positional.len() > max { return Err(format!("unexpected argument for axp {command}")); }
    let mut seen = HashSet::new();
    for (key, value) in &opts.flags {
        if !seen.insert(key) || value.is_empty() || value.starts_with("--") {
            return Err(format!("duplicate or missing value for --{key}"));
        }
    }
    match command {
        "doctor" => opts.only(&[])?,
        "new" => {
            if opts.positional.is_empty() { opts.positional.push("starter".into()); }
        }
        "compile" => {
            if opts.positional.is_empty() { opts.positional.push(current_app()?); }
            if opts.flag("out").is_none() {
                let out = Path::new(&opts.positional[0]).join(".axp");
                opts.flags.push(("out".into(), out.to_string_lossy().into_owned()));
            }
        }
        _ => {
            if opts.flag("app").is_none() { opts.flags.push(("app".into(), current_app()?)); }
            if opts.flag("target").is_none() {
                opts.flags.push(("target".into(), std::env::consts::OS.into()));
            }
        }
    }
    Ok(())
}

fn real_main(args: &[String]) -> Res {
    let command = args.first().map(String::as_str).unwrap_or("help");
    let mut opts = Opts::parse(args.get(1..).unwrap_or(&[]))?;
    defaults(command, &mut opts)?;
    match command {
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            Ok(())
        }
        "doctor" => {
            doctor();
            Ok(())
        }
        "new" => new_app(&opts),
        "gen-strings" => {
            let [input, output] = opts.positional.as_slice() else {
                return Err("usage: axp gen-strings <strings.axp> <out.atto>".into());
            };
            gen_strings(Path::new(input), Path::new(output))
        }
        "compile" => compile(&opts),
        "vendor" => vendor(&opts),
        "build" => drive(&opts, Action::Build),
        "run" => drive(&opts, Action::Run),
        "test" | "smoke" => drive(&opts, Action::Smoke),
        "plan" => plan(&opts),
        "package" => package(&opts),
        other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match real_main(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("axp: error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_ir() -> String {
        GUEST_EXPORTS.iter().zip(GUEST_ARITIES.iter()).map(|(n, count)| {
            let args = (0..*count).map(|i| format!("i64 %arg{i}"))
                .collect::<Vec<_>>().join(", ");
            format!("define i64 @{n}({args}) {{\nentry:\n ret i64 0\n}}\n")
        }).collect()
    }

    #[test]
    fn accepts_complete_freestanding_ir() {
        assert!(check_guest_ir(&good_ir()).is_ok());
    }

    #[test]
    fn rejects_target_specific_runtime_dependent_or_partial_ir() {
        assert!(check_guest_ir(&format!("target triple = \"x\"\n{}", good_ir())).is_err());
        assert!(check_guest_ir(&format!("target datalayout = \"e\"\n{}", good_ir())).is_err());
        assert!(check_guest_ir(&format!("declare i64 @ores_string_literal(ptr)\n{}", good_ir())).is_err());
        assert!(check_guest_ir(&good_ir().replace("axp_guest_update", "other")).is_err());
        assert!(check_guest_ir(&format!("  target triple = \"x\"\n{}", good_ir())).is_err());
        assert!(check_guest_ir(&good_ir().replace(
            "define i64 @axp_guest_update(i64 %arg0, i64 %arg1)",
            "define i64 @axp_guest_update(i64 %arg0)"
        )).is_err());
        assert!(check_guest_ir(&format!("{}\ndefine i64 @axp_guest_init() {{}}", good_ir())).is_err());
        assert!(check_guest_ir(&good_ir().replace(
            "define i64 @axp_guest_init() {", "; define i64 @axp_guest_init() {"
        )).is_err());
    }

    #[test]
    fn allows_only_llvm_intrinsic_declarations() {
        let checked = format!("declare {{ i64, i1 }} @llvm.sadd.with.overflow.i64(i64, i64)\n{}", good_ir());
        assert!(check_guest_ir(&checked).is_ok());
        let spoofed = format!("declare i64 @my_llvm_thing(i64)\n{}", good_ir());
        assert!(check_guest_ir(&spoofed).is_err());
    }

    #[test]
    fn parses_flags_and_rejects_unknown() {
        let args: Vec<String> = ["x", "--target", "macos"].iter().map(|s| s.to_string()).collect();
        let o = Opts::parse(&args).unwrap();
        assert_eq!(o.positional, ["x"]);
        assert_eq!(o.flag("target"), Some("macos"));
        assert!(o.only(&["app"]).is_err());
        assert!(Opts::parse(&["--target".to_string()]).is_err());
        assert!(Opts::parse(&["--target".to_string(), "macos".to_string(),
            "--target".to_string(), "linux".to_string()]).is_err());
    }

    #[test]
    fn verified_guest_origin_requires_all_cryptographic_pins_before_platform_dispatch() {
        let args: Vec<String> = ["build", "--target", "linux", "--app", ".",
            "--guest-origin", "compiler"].iter().map(|s| s.to_string()).collect();
        assert!(real_main(&args).unwrap_err().contains("compiler guest origin requires"));
        let bad: Vec<String> = ["build", "--target", "linux", "--app", ".",
            "--guest-origin", "stored-ir"].iter().map(|s| s.to_string()).collect();
        assert!(real_main(&bad).unwrap_err().contains("--guest-origin must"));
    }

    #[test]
    fn compiled_guest_ir_digest_is_bytes_and_rejects_missing_inputs() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("attoxp-guest-{}-{n}.ll",
            std::process::id()));
        std::fs::write(&path, b"define i64 @demo() { ret i64 42 }").unwrap();
        let a = pinned_guest_digest(&path).unwrap();
        assert_eq!(a.len(), 64);
        std::fs::write(&path, b"define i64 @demo() { ret i64 43 }").unwrap();
        assert_ne!(pinned_guest_digest(&path).unwrap(), a);
        std::fs::remove_file(&path).unwrap();
        assert!(pinned_guest_digest(&path).is_err());
    }

    #[test]
    fn package_refuses_mobile_signing() {
        let args: Vec<String> =
            ["package", "--target", "ios-sim", "--app", "x"].iter().map(|s| s.to_string()).collect();
        assert!(real_main(&args).unwrap_err().contains("not implemented"));
    }
}
