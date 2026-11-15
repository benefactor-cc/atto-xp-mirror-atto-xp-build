//! `axp`: the AttoXP command line.
mod sha256;
mod strings;
mod vendor_policy;
mod source_manifest;
mod secure_reads;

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
  axp new [dir]                            scaffold an app (default: starter)
  axp gen-strings <strings.axp> <out.atto> generate an app's string module
  axp compile [app-dir] [--out <dir>] [--compiler <oreslang-llvmc>]
                                           compile .atto to portable guest IR
  axp vendor sync|check [--repo <dir>] [--workspace <dir>]
                                           refresh or verify vendored sources
  axp build --target <t> --app <dir> [--workspace <dir>]
  axp run   --target <t> --app <dir> [--workspace <dir>]
  axp test  [--target <t>] [--app <dir>]    run native smoke tests\n  axp smoke --target <t> --app <dir> [--workspace <dir>]
                                           build and drive the real widgets
  axp plan  --target <t> --app <dir>       print a build plan for atto-xp-build's checker
  axp package --target <t> --app <dir>     ad-hoc signed .app (macos only)

From a scaffold root or app, build/run/test/plan default to that app and host.\nDesktop plan is a local preview only. Mobile plans require committed sources and guest provenance.\nTargets: macos linux windows ios-sim android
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
        .map(|o| !o.stdout.is_empty())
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
    // An incidental @llvm. substring in a comment or attribute must never
    // authorize an unrelated external native symbol.
    let signature = declaration.split(';').next().unwrap_or("").trim();
    let Some((prefix, _)) = signature.split_once('(') else {
        return false;
    };
    let mut tokens = prefix.split_whitespace();
    if tokens.next() != Some("declare") {
        return false;
    }
    let symbol = prefix.split_whitespace().last().unwrap_or("");
    symbol.strip_prefix("@llvm.").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            && prefix.matches('@').count() == 1
    })
}

// The guest ABI consists only of signed 64-bit scalar arguments/results.
// This is a structural admission check, NOT a full LLVM verifier or proof
// of compiler provenance. Clang/LLVM must still parse and link this IR.
const GUEST_EXPORT_ARITIES: [usize; 10] = [0, 0, 0, 2, 1, 2, 2, 2, 2, 3];

/// Fails closed: exports must be actual unique definitions, not comments,
/// forward declarations, wrong signatures, or arbitrary substrings.
fn check_guest_ir(ir: &str) -> Res {
    let mut seen = HashSet::new();
    for line in ir.lines() {
        let code = line.trim_start();
        if code.is_empty() || code.starts_with(';') { continue; }
        if code.starts_with("target triple") || code.starts_with("target datalayout") {
            return Err(format!("guest IR is target-specific: {code}"));
        }
        if code.starts_with("declare ") && !is_llvm_intrinsic(code) {
            return Err(format!("guest needs a native runtime, which a guest may not: {code}"));
        }
        if code.starts_with("define ") && code.contains("@axp_guest_") &&
            !code.starts_with("define i64 @") {
            return Err(format!("guest has a non-i64/unsupported export declaration: {code}"));
        }
        if let Some(rest) = code.strip_prefix("define i64 @") {
            if let Some((name, tail)) = rest.split_once('(') {
                if name.starts_with("axp_guest_") {
                    // Reject extra ABI-visible exports, not just missing ones.
                    let index = GUEST_EXPORTS.iter().position(|e| *e == name)
                        .ok_or_else(|| format!("unapproved guest ABI export: {name}"))?;
                    let (args, suffix) = tail.split_once(')').ok_or_else(||
                        format!("unclosed guest export signature: {name}"))?;
                    if !suffix.trim_end().ends_with('{') {
                        return Err(format!("guest export is missing a definition body: {name}"));
                    }
                    let args: Vec<&str> = if args.trim().is_empty() {
                        vec![]
                    } else {
                        args.split(',').map(str::trim).collect()
                    };
                    if args.len() != GUEST_EXPORT_ARITIES[index] ||
                        args.iter().any(|arg| !arg.starts_with("i64 ") && *arg != "i64") {
                        return Err(format!("guest export has wrong i64 signature: {name}"));
                    }
                    if !seen.insert(name.to_string()) {
                        return Err(format!("duplicate guest export: {name}"));
                    }
                }
            }
        }
    }
    for name in GUEST_EXPORTS {
        if !seen.contains(name) {
            return Err(format!("guest does not define {name}"));
        }
    }
    Ok(())
}

fn compile(opts: &Opts) -> Res {
    opts.only(&["out", "compiler"])?;
    let app = PathBuf::from(opts.positional.first().ok_or("usage: axp compile <app-dir> --out <dir>")?);
    let out_dir = PathBuf::from(opts.need("out")?);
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

    let strings_src = app.join("strings.axp");
    if strings_src.exists() {
        gen_strings(&strings_src, &app.join("strings.atto"))?;
    }
    let mut cmd = Command::new(&compiler);
    cmd.arg("--tree-shake");
    for export in GUEST_EXPORTS {
        cmd.arg(format!("--tree-shake-root={export}"));
    }
    cmd.arg("--target=host").arg(app.join("main.atto"));
    let ir = capture(&mut cmd)?;
    check_guest_ir(&ir)?;

    let mut sources = Vec::new();
    atto_files(&app, &mut sources)?;
    let source_sha256 = source_manifest::digest_files(&app, &sources)?;
    let compiler_dir = compiler.parent().unwrap_or(Path::new("."));
    let provenance = format!(
        "{{\n  \"schema\": \"attolang.atto-xp.guest-provenance/2\",\n  \"app\": \"{}\",\n  \"compilerBackend\": \"llvm\",\n  \"compilerSourceCommit\": \"{}\",\n  \"compilerBinarySha256\": \"{}\",\n  \"sourceHashFormat\": \"atto-xp-source-set-v2\",\n  \"sourceSha256\": \"{}\",\n  \"irSha256\": \"{}\"\n}}\n",
        json_escape(&name),
        git_head(compiler_dir).unwrap_or_else(|| "unknown".into()),
        sha256::hex(&read(&compiler)?),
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
    let mut guest = out.join(format!("{name}.ll"));
    let has_compiler = opts.flag("compiler").is_some() || std::env::var("ATTOXP_COMPILER").is_ok();
    if has_compiler {
        let mut flags = vec![("out".to_string(), out.to_string_lossy().into_owned())];
        if let Some(c) = opts.flag("compiler") {
            flags.push(("compiler".into(), c.into()));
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
    let tree = capture(Command::new("git").arg("-C").arg(repo).args(["rev-parse", "HEAD^{tree}"]))?;
    let guest_dir = repo.join("guest");
    let provenance = read_text(&guest_dir.join(format!("{name}.provenance.json")))?;
    let field = |key: &str| -> Res<String> {
        let tag = format!("\"{key}\": \"");
        let start = provenance.find(&tag).ok_or(format!("provenance lacks {key}"))? + tag.len();
        let rest = &provenance[start..];
        Ok(rest[..rest.find('"').ok_or("bad provenance")?].to_string())
    };
    println!(
        "{{\"schema\":\"attolang.atto-xp.build-plan/1\",\"target\":\"{target}\",\"abi\":{{\"major\":1,\"minor\":0}},\"source\":{{\"entry\":\"apps/{name}/main.atto\",\"commit\":\"{commit}\",\"tree\":\"{}\",\"fixtureSha256\":\"{}\"}},\"compiler\":{{\"backend\":\"llvm\",\"sourceCommit\":\"{}\",\"binarySha256\":\"{}\"}},\"delivery\":{{\"kind\":\"bundled-aot\",\"downloadedExecutableCode\":false,\"signatureRequired\":true}},\"permissions\":{{\"network\":false,\"camera\":false,\"location\":false}}}}",
        tree.trim(),
        field("sourceSha256")?,
        field("compilerSourceCommit")?,
        field("compilerBinarySha256")?,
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
        GUEST_EXPORTS.iter().zip(GUEST_EXPORT_ARITIES).map(|(name, arity)| {
            let args = (0..arity).map(|i| format!("i64 %a{i}")).collect::<Vec<_>>().join(", ");
            format!("define i64 @{name}({args}) {{\nentry:\n  ret i64 0\n}}\n")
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
    }

    #[test]
    fn allows_only_llvm_intrinsic_declarations() {
        let checked = format!("declare {{ i64, i1 }} @llvm.sadd.with.overflow.i64(i64, i64)\n{}", good_ir());
        assert!(check_guest_ir(&checked).is_ok());
        let spoofed = format!("declare i64 @my_llvm_thing(i64)\n{}", good_ir());
        assert!(check_guest_ir(&spoofed).is_err());
    }

    #[test]
    fn rejects_comment_only_and_declaration_only_export_spoofs() {
        let comments = GUEST_EXPORTS.iter()
            .map(|name| format!("; define i64 @{name}() {{\n"))
            .collect::<String>();
        assert!(check_guest_ir(&comments).is_err());
        let declarations = GUEST_EXPORTS.iter()
            .map(|name| format!("declare i64 @{name}()\n"))
            .collect::<String>();
        assert!(check_guest_ir(&declarations).is_err());
    }

    #[test]
    fn rejects_duplicate_exports_wrong_arity_and_wrong_types() {
        let good = good_ir();
        let duplicate = format!("{good}\ndefine i64 @axp_guest_init() {{\n}}\n");
        assert!(check_guest_ir(&duplicate).is_err());
        let wrong_arity = good.replace(
            "define i64 @axp_guest_update(i64 %a0, i64 %a1) {",
            "define i64 @axp_guest_update(i64 %a0) {");
        assert!(check_guest_ir(&wrong_arity).is_err());
        let wrong_type = good.replace(
            "define i64 @axp_guest_update(i64 %a0, i64 %a1) {",
            "define i64 @axp_guest_update(i32 %a0, i64 %a1) {");
        assert!(check_guest_ir(&wrong_type).is_err());
        let wrong_return = good.replace(
            "define i64 @axp_guest_init() {",
            "define i32 @axp_guest_init() {");
        assert!(check_guest_ir(&wrong_return).is_err());
    }

    #[test]
    fn rejects_missing_function_body_and_indented_target_triples() {
        let good = good_ir();
        assert!(check_guest_ir(&good.replace(
            "define i64 @axp_guest_init() {",
            "define i64 @axp_guest_init()")).is_err());
        assert!(check_guest_ir(&format!(
            "    target triple = \"x86_64-unknown-linux-gnu\"\n{good}"
        )).is_err());
    }

    #[test]
    fn rejects_unapproved_guest_abi_exports() {
        let valid = good_ir();
        for extra in [
            "define i64 @axp_guest_backdoor() {\n  ret i64 1\n}\n",
            "define i64 @axp_guest_init_v2() {\n  ret i64 1\n}\n",
            "  define i64 @axp_guest_debug(i64 %x) {\n  ret i64 %x\n}\n",
        ] {
            let forged = format!("{valid}\n{extra}");
            assert!(check_guest_ir(&forged).is_err(), "accepted unexpected guest export: {extra}");
        }
    }

    #[test]
    fn rejects_incidental_llvm_names_in_external_declaration_comments() {
        let valid = good_ir();
        for forgery in [
            "declare i64 @unapproved_native() ; @llvm.sadd.with.overflow.i64",
            "declare i64 @unapproved_native(i64) #0 ; @llvm.memcpy.p0.p0.i64",
            "declare i64 @unapproved_native @llvm.fake(i64)",
        ] {
            let forged = format!("{forgery}\n{valid}");
            assert!(check_guest_ir(&forged).is_err(), "accepted spoofed declaration: {forgery}");
        }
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
