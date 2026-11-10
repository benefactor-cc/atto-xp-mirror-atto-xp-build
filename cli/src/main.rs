//! `axp`: the AttoXP command line.
mod sha256;
mod strings;
mod vendor_policy;
mod source_manifest;
mod input_closure;
mod secure_reads;
mod provenance_policy;
mod artifact_publish;
mod generation_store;

use std::collections::HashSet;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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
  axp new <dir>                            scaffold an app
  axp gen-strings <strings.axp> <out.atto> generate an app's string module
  axp compile <app-dir> --out <dir> [--compiler <oreslang-llvmc>]
                                           compile .atto to portable guest IR
  axp vendor sync|check [--repo <dir>] [--workspace <dir>]
                                           refresh or verify vendored sources
  axp build --target <t> --app <dir> [--workspace <dir>]
  axp run   --target <t> --app <dir> [--workspace <dir>]
  axp smoke --target <t> --app <dir> [--workspace <dir>]
                                           build and drive the real widgets
  axp plan  --target <t> --app <dir>       print a build plan for atto-xp-build's checker
  axp package --target <t> --app <dir>     ad-hoc signed .app (macos only)

Targets: macos linux windows ios-sim android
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
        .map(|o| !o.status.success() || !o.stdout.is_empty())
        .unwrap_or(true)
}

fn gen_strings(input: &Path, output: &Path) -> Res {
    let entries = strings::parse(&read_text(input)?)?;
    write(output, strings::generate(&entries).as_bytes())
}

/// Every `.atto` the guest could have been built from, sorted for a stable digest.
fn atto_files(dir: &Path, out: &mut Vec<PathBuf>) -> Res {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_symlink() {
            return Err(format!("symlink in AttoLang source tree: {}", path.display()));
        }
        if kind.is_dir() {
            atto_files(&path, out)?;
        } else if kind.is_file() && path.extension().is_some_and(|x| x == "atto") {
            out.push(path);
        }
    }
    out.sort();
    Ok(())
}

fn is_llvm_intrinsic(declaration: &str) -> bool {
    declaration.contains(" @llvm.")
}

/// Fails closed: the output must be portable, freestanding, and export the full ABI.
fn check_guest_ir(ir: &str) -> Res {
    for line in ir.lines() {
        if line.starts_with("target triple") || line.starts_with("target datalayout") {
            return Err(format!("guest IR is target-specific: {line}"));
        }
        if line.starts_with("declare ") && !is_llvm_intrinsic(line) {
            return Err(format!("guest needs a native runtime, which a guest may not: {line}"));
        }
    }
    for name in GUEST_EXPORTS {
        if !ir.contains(&format!("define i64 @{name}(")) {
            return Err(format!("guest does not export {name}"));
        }
    }
    Ok(())
}

fn compile(opts: &Opts) -> Res {
    opts.only(&["out", "compiler"])?;
    let app = PathBuf::from(opts.positional.first().ok_or("usage: axp compile <app-dir> --out <dir>")?);
    let out_dir = PathBuf::from(opts.need("out")?);
    reject_git_identity_overrides()?;
    let compiler = opts
        .flag("compiler")
        .map(String::from)
        .or_else(|| std::env::var("ATTOXP_COMPILER").ok())
        .ok_or("no compiler: pass --compiler or set ATTOXP_COMPILER to oreslang-llvmc")?;
    let compiler = fs::canonicalize(&compiler).map_err(|e| format!("{compiler}: {e}"))?;
    let name = fs::canonicalize(&app)
        .map_err(|e| format!("{}: {e}", app.display()))?
        .file_name()
        .ok_or("app dir has no name")?
        .to_string_lossy()
        .into_owned();
    let compiler_dir = compiler.parent().ok_or("compiler has no parent")?;
    let compiler_commit = git_head(compiler_dir)
        .ok_or("compiler source commit unavailable; refusing unauthenticated metadata")?;
    if compiler_commit.len() != 40 || !compiler_commit.bytes().all(|b|
        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("compiler source commit is not a canonical Git SHA-1".into());
    }
    let compiler_binary_sha = sha256::hex(&read(&compiler)?);
    // Claim the per-app output generation BEFORE source generation or compiler
    // invocation; concurrent compilers cannot race to overwrite the same guest.
    let mut build_lease = artifact_publish::BuildLease::begin(&out_dir, &name)?;

    let strings_src = app.join("strings.axp");
    if strings_src.exists() {
        // Prevent a generated-string symlink from writing outside the app
        // before the transitive compiler-input closure runs.
        input_closure::admit_generator(&app)?;
        let entries = strings::parse(&read_text(&strings_src)?)?;
        artifact_publish::replace_generated(
            &app.join("strings.atto"), strings::generate(&entries).as_bytes())?;
    }
    // Fail closed before handing any bytes to a compiler; the source-set v2
    // digest below remains unchanged and separate from this closure contract.
    let closure_before = input_closure::snapshot(&app)?;
    let mut cmd = Command::new(&compiler);
    cmd.arg("--tree-shake");
    for export in GUEST_EXPORTS {
        cmd.arg(format!("--tree-shake-root={export}"));
    }
    cmd.arg("--target=host").arg(app.join("main.atto"));
    let ir = capture(&mut cmd)?;
    check_guest_ir(&ir)?;
    // The bytes used to assert compiler identity must not change while the
    // compiler runs. These comparisons are local integrity checks only.
    if git_head(compiler_dir).as_deref() != Some(compiler_commit.as_str()) ||
        sha256::hex(&read(&compiler)?) != compiler_binary_sha {
        return Err("compiler binary or source HEAD changed during compilation".into());
    }
    let closure_after = input_closure::snapshot(&app)?;
    if closure_before != closure_after {
        return Err("AttoLang compiler input closure changed during compilation".into());
    }

    let mut sources = Vec::new();
    atto_files(&app, &mut sources)?;
    let source_sha256 = source_manifest::digest_files(&app, &sources)?;
    let provenance = format!(
        "{{\n  \"schema\": \"attolang.atto-xp.guest-provenance/2\",\n  \"app\": \"{}\",\n  \"compilerBackend\": \"llvm\",\n  \"compilerSourceCommit\": \"{}\",\n  \"compilerBinarySha256\": \"{}\",\n  \"sourceHashFormat\": \"atto-xp-source-set-v2\",\n  \"sourceSha256\": \"{}\",\n  \"irSha256\": \"{}\"\n}}\n",
        json_escape(&name),
        compiler_commit,
        compiler_binary_sha,
        source_sha256,
        sha256::hex(ir.as_bytes()),
    );
    // No output is touched until the IR, source inventory and provenance are
    // all validated. The durable .incomplete marker blocks build plans across
    // partial rename, compiler failure, or process crash.
    let generation = build_lease.publish_generation(ir.as_bytes(),
        provenance.as_bytes(), closure_after.as_bytes())?;
    println!("axp: compiled {name} -> {} (generation {})",
        generation.ir.display(), generation.id);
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

/// Compiles the app if a compiler is available, otherwise uses IR already next
/// to it, then hands off to the platform repo's own script.
fn drive(opts: &Opts, action: Action) -> Res {
    opts.only(&["target", "app", "workspace", "compiler"])?;
    let target = opts.need("target")?;
    let app = fs::canonicalize(opts.need("app")?).map_err(|e| format!("--app: {e}"))?;
    let name = app.file_name().ok_or("app dir has no name")?.to_string_lossy().into_owned();
    let workspace = workspace(opts, Path::new("."))?;
    let (script, _) = platform_script(target, &workspace)?;
    if !script.exists() {
        return Err(format!("{} not found; check --workspace", script.display()));
    }
    let out = app.join(".axp");
    let has_compiler = opts.flag("compiler").is_some() || std::env::var("ATTOXP_COMPILER").is_ok();
    if has_compiler {
        let mut flags = vec![("out".to_string(), out.to_string_lossy().into_owned())];
        if let Some(c) = opts.flag("compiler") {
            flags.push(("compiler".into(), c.into()));
        }
        compile(&Opts { positional: vec![app.to_string_lossy().into_owned()], flags })?;
    }
    let mut guest = if out.exists() {
        generation_store::selected(&out, &name)?
            .map(|g| g.ir)
    } else {
        None
    };
    if guest.is_none() && !has_compiler {
        let repo_guest = app.parent().and_then(Path::parent)
            .ok_or("cannot resolve the application's repository")?.join("guest");
        if repo_guest.exists() {
            guest = generation_store::selected(&repo_guest, &name)?
                .map(|g| g.ir);
            // The old committed layout is a separate strict legacy fallback;
            // a migrated store with a missing pointer is denied by selected().
            if guest.is_none() {
                let old = repo_guest.join(format!("{name}.ll"));
                if old.exists() { guest = Some(old); }
            }
        }
        if guest.is_none() {
            let old = out.join(format!("{name}.ll"));
            if old.exists() { guest = Some(old); }
        }
    }
    let guest = guest.ok_or("no valid immutable or legacy guest found")?;
    let guest_mode = fs::symlink_metadata(&guest)
        .map_err(|e| format!("cannot inspect selected guest IR: {e}"))?;
    if !guest_mode.file_type().is_file() {
        return Err("selected guest IR must be an ordinary, non-symlink file".into());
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
    let compiler = std::env::var("ATTOXP_COMPILER").is_ok();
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

/// A real script from the start. The trace is 0 until the first `axp smoke` run
/// fails and prints the measured value to pin.
const NEW_SMOKE: &str = r#"#include "attoxp_smoke.h"

/* Ids are node index + 1: 2 is the label, 3 is the button. */
static const axp_smoke_step STEPS[] = {
    {AXP_SMOKE_EXPECT, 2, "0"},
    {AXP_SMOKE_PRESS, 3, 0},
    {AXP_SMOKE_EXPECT, 2, "1"},
    {AXP_SMOKE_END, 0, 0},
};

static const axp_smoke_script SCRIPT = {"__APP__", STEPS, 2, 0x0ull};

const axp_smoke_script *axp_smoke_linked(void) { return &SCRIPT; }
"#;

/// Copies the shipped UI library and app template into a new app directory.
fn new_app(opts: &Opts) -> Res {
    opts.only(&["workspace"])?;
    let dir = PathBuf::from(opts.positional.first().ok_or("usage: axp new <dir>")?);
    if dir.exists() {
        return Err(format!("{} already exists", dir.display()));
    }
    let workspace = workspace(opts, Path::new("."))?;
    let ui = read(&workspace.join("atto-xp-ui/src/ui.atto"))?;
    let name = dir.file_name().ok_or("<dir> has no name")?.to_string_lossy().into_owned();
    let app = dir.join("apps").join(&name);
    write(&dir.join("vendor/attoxp/atto-xp-ui/src/ui.atto"), &ui)?;
    write(&app.join("main.atto"), NEW_MAIN.as_bytes())?;
    write(&app.join("strings.axp"), NEW_STRINGS.as_bytes())?;
    write(&app.join("smoke.c"), NEW_SMOKE.replace("__APP__", &name).as_bytes())?;
    write(&dir.join(".gitignore"), b".axp/\n")?;
    println!("axp: created {}. Next: axp run --target <t> --app {}", app.display(), app.display());
    Ok(())
}

/// Ambient Git plumbing variables can redirect HEAD, index and config to a
/// different checkout while the caller prints a plausible commit identity.
fn reject_git_identity_overrides() -> Res {
    if let Some((name, _)) = std::env::vars_os()
        .find(|(name, _)| name.to_string_lossy().starts_with("GIT_"))
    {
        return Err(format!(
            "Git identity environment override is forbidden: {}",
            name.to_string_lossy()
        ));
    }
    Ok(())
}
fn require_checkout_root(repo: &Path) -> Res {
    let top = capture(Command::new("git").arg("-C").arg(repo)
        .args(["rev-parse", "--show-toplevel"]))?;
    let top = fs::canonicalize(top.trim())
        .map_err(|e| format!("invalid Git toplevel: {e}"))?;
    let expected = fs::canonicalize(repo)
        .map_err(|e| format!("invalid expected checkout: {e}"))?;
    if top != expected {
        return Err("Git toplevel differs from expected app repository root".into());
    }
    Ok(())
}

fn verified_git_path(repo: &Path, path: &Path) -> Result<String, String> {
    let relative = path.strip_prefix(repo).map_err(|e| e.to_string())?;
    let rel = relative.to_str().ok_or("non-UTF8 git path")?.replace('\\', "/");
    if !vendor_policy::safe_relative_file(&rel) {
        return Err("unsafe or noncanonical Git tree path".into());
    }
    Ok(rel)
}
/// Bind actual bytes AND Git mode to a regular non-symlink HEAD blob.
/// A matching Git hash of a symlink target is insufficient release evidence.
fn require_head_blob(repo: &Path, path: &Path, pinned_head: &str) -> Res {
    let rel = verified_git_path(repo, path)?;
    vendor_policy::reject_symlink_components(repo, &rel)?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!("committed input is not a regular file: {rel}"));
    }
    let expected = capture(Command::new("git").arg("-C").arg(repo)
        .arg("rev-parse").arg(format!("{pinned_head}:{rel}")))?;
    let expected = expected.trim();
    if expected.len() != 40 || !expected.bytes().all(|b|
            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("noncanonical committed Git blob ID: {rel}"));
    }
    let tree_entry = capture(Command::new("git").arg("-C").arg(repo)
        .args(["ls-tree", "-z", "--full-tree"])
        .arg(pinned_head).arg("--").arg(&rel))?;
    if tree_entry != format!("100644 blob {expected}\t{rel}\0") {
        return Err(format!("input is not ordinary committed 100644 blob: {rel}"));
    }
    let actual = capture(Command::new("git").arg("-C").arg(repo)
        .arg("hash-object").arg("--").arg(path))?;
    if expected != actual.trim() {
        return Err(format!("working file differs from Git HEAD blob: {rel}"));
    }
    Ok(())
}

fn plan(opts: &Opts) -> Res {
    opts.only(&["target", "app"])?;
    let target = match opts.need("target")? {
        "ios-sim" => "ios-arm64",
        "android" => "android-arm64",
        other => return Err(format!("the plan schema covers ios-sim and android, not {other}")),
    };
    let app = fs::canonicalize(opts.need("app")?).map_err(|e| format!("--app: {e}"))?;
    let name = app.file_name().ok_or("app dir has no name")?.to_string_lossy().into_owned();
    let repo = app.parent().and_then(Path::parent).ok_or("cannot find the app's repo")?;
    reject_git_identity_overrides()?;
    require_checkout_root(repo)?;
    artifact_publish::require_complete(&repo.join("guest"), &name)?;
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
    // Only a selected immutable generation is authoritative for migrated apps.
    // A missing pointer cannot downgrade to the legacy committed layout.
    let active = generation_store::selected(&guest_dir, &name)?;
    if let Some(generation) = &active {
        require_head_blob(repo, &generation.pointer, &commit)?;
        require_head_blob(repo, &generation.manifest, &commit)?;
    }
    // Local closure inventory alone is not a committed build identity.
    // Require a bounded, ordinary sidecar pinned to the SAME claimed Git HEAD.
    let closure_path = active.as_ref().map_or_else(
        || guest_dir.join(format!("{name}.input-closure.json")),
        |generation| generation.closure.clone());
    let closure_meta = fs::symlink_metadata(&closure_path).map_err(|e| e.to_string())?;
    if !closure_meta.file_type().is_file() || closure_meta.len() > 4 * 1024 * 1024 {
        return Err("non-regular or oversized compiler input closure sidecar".into());
    }
    require_head_blob(repo, &closure_path, &commit)?;
    let recorded_closure = read_text(&closure_path)?;
    let observed_closure = input_closure::snapshot(&app)?;
    if recorded_closure != observed_closure {
        return Err("build plan compiler input closure mismatch or stale sidecar".into());
    }
    let provenance_path = active.as_ref().map_or_else(
        || guest_dir.join(format!("{name}.provenance.json")),
        |generation| generation.provenance.clone());
    let provenance_meta = fs::symlink_metadata(&provenance_path).map_err(|e| e.to_string())?;
    if !provenance_meta.file_type().is_file() || provenance_meta.len() > 4096 {
        return Err("non-regular or oversized provenance file".into());
    }
    let provenance = read_text(&provenance_path)?;
    let mut sources = Vec::new();
    atto_files(&app, &mut sources)?;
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
    for source in &sources { require_head_blob(repo, source, &commit)?; }
    let current_source_hash = source_manifest::digest_files(&app, &sources)?;
    let ir_path = active.as_ref().map_or_else(
        || guest_dir.join(format!("{name}.ll")),
        |generation| generation.ir.clone());
    let ir_meta = fs::symlink_metadata(&ir_path).map_err(|e| e.to_string())?;
    if !ir_meta.file_type().is_file() || ir_meta.len() > 64 * 1024 * 1024 {
        return Err("non-regular or oversized guest IR".into());
    }
    require_head_blob(repo, &provenance_path, &commit)?;
    require_head_blob(repo, &ir_path, &commit)?;
    let current_ir_hash = sha256::hex(&read(&ir_path)?);
    // No legacy /1, ambiguous free-text substring extraction, or forged hashes.
    // This remains a local build plan: a matching hash does NOT authenticate
    // the claimed compiler binary/source commit or certify guest execution.
    let verified = provenance_policy::inspect(
        &provenance, &name, &current_source_hash, &current_ir_hash)?;
    // Revalidate the transaction gate immediately before plan emission. This
    // narrows (but does not eliminate) uncontrolled filesystem races.
    artifact_publish::require_complete(&guest_dir, &name)?;
    if let Some(generation) = &active {
        let current = generation_store::selected(&guest_dir, &name)?
            .ok_or("active immutable generation disappeared")?;
        if current.id != generation.id {
            return Err("immutable generation selection changed during plan verification".into());
        }
    }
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
    opts.only(&["target", "app", "workspace", "compiler"])?;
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

fn real_main(args: &[String]) -> Res {
    let command = args.first().map(String::as_str).unwrap_or("help");
    let opts = Opts::parse(args.get(1..).unwrap_or(&[]))?;
    match command {
        "help" | "-h" => {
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
        "smoke" => drive(&opts, Action::Smoke),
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
        GUEST_EXPORTS.iter().map(|n| format!("define i64 @{n}() {{\n}}\n")).collect()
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
    }

    #[test]
    fn package_refuses_mobile_signing() {
        let args: Vec<String> =
            ["package", "--target", "ios-sim", "--app", "x"].iter().map(|s| s.to_string()).collect();
        assert!(real_main(&args).unwrap_err().contains("not implemented"));
    }
}
