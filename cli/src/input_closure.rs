//! Local, non-promoting transitive .atto compiler-input closure admission.
//! The Node reference verifier is embedded at Rust build time; a stale runtime
//! checkout cannot silently substitute a different JS verification program.
//! This is not an authenticated compiler import graph or a release attestation.
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

type Res<T> = Result<T, String>;
const NODE_GATE: &str = r#"
const report=inspectInputClosure({root:process.argv[1],entry:process.argv[2]});
process.stdout.write(JSON.stringify(report,null,2)+'\n');
"#;

pub fn snapshot(app: &Path) -> Res<String> {
    let app = fs::canonicalize(app).map_err(|e| format!("closure app: {e}"))?;
    if !app.is_dir() { return Err("closure app must be a directory".into()); }
    let name = app.file_name().and_then(OsStr::to_str)
        .ok_or("non-UTF8 closure app name")?;
    if name.is_empty() || name.len() > 128 ||
       !name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
        return Err("unsafe closure app identity".into());
    }
    let apps = app.parent().ok_or("closure app has no parent")?;
    if apps.file_name() != Some(OsStr::new("apps")) {
        return Err("closure requires repository apps/<app> layout".into());
    }
    let root = apps.parent().ok_or("closure repository root missing")?;
    let entry = format!("apps/{name}/main.atto");
    let program = format!("{}\n{}", include_str!("../../lib/input_closure.mjs"), NODE_GATE);
    let output = Command::new("node")
        .args(["--input-type=module", "--eval"])
        .arg(program)
        .arg("--")
        .arg(root)
        .arg(&entry)
        // Node's ambient injection options must not change the verification program.
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .output()
        .map_err(|e| format!("closure Node verifier unavailable (fail closed): {e}"))?;
    if !output.status.success() {
        return Err(format!("compiler input closure denied: {}",
            String::from_utf8_lossy(&output.stderr).trim()));
    }
    if output.stdout.len() > 4 * 1024 * 1024 {
        return Err("compiler input closure report exceeds output budget".into());
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "non-UTF8 compiler input closure receipt")?;
    if !text.contains("\"schema\": \"attolang.atto-xp.compiler-input-closure/1\"") ||
       !text.contains("\"classification\": \"LOCAL_UNAUTHENTICATED_NOT_CERTIFIED\"") ||
       !text.ends_with("\n}\n") {
        return Err("unexpected local closure report schema".into());
    }
    Ok(text)
}

/// Refuse dangerous generator file targets before gen_strings writes any bytes.
/// This is an early lexical check, not a descriptor-relative atomic read/write.
pub fn admit_generator(app: &Path) -> Res<()> {
    let input = app.join("strings.axp");
    let input_meta = fs::symlink_metadata(&input)
        .map_err(|e| format!("generator input cannot be inspected: {e}"))?;
    if !input_meta.file_type().is_file() || input_meta.len() > 1024 * 1024 {
        return Err("strings.axp must be a bounded regular, non-symlink file".into());
    }
    let output = app.join("strings.atto");
    match fs::symlink_metadata(&output) {
        Ok(meta) if !meta.file_type().is_file() || meta.len() > 1024 * 1024 =>
            Err("strings.atto must be a bounded regular, non-symlink file".into()),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("generator output cannot be inspected: {error}")),
    }
}
