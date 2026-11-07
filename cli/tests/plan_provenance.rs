//! Black-box `axp plan` regression: stale/forged provenance must never produce
//! a seemingly authenticated build plan. Local test Git repos have no real compiler.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Sandbox { root: PathBuf }
impl Drop for Sandbox {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); }
}
impl Sandbox {
    fn new() -> Self {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!(
            "attoxp-plan-v2-{}-{stamp}-{}", std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("apps/counter")).unwrap();
        fs::create_dir_all(root.join("guest")).unwrap();
        fs::write(root.join("apps/counter/main.atto"),
                  "pub fnc axp_guest_init(): int { return 0; }\n").unwrap();
        fs::write(root.join("guest/counter.ll"),
                  "define i64 @axp_guest_init() { ret i64 0 }\n").unwrap();
        assert!(Command::new("git").arg("init").arg("-q").arg(&root)
                .status().unwrap().success());
        assert!(Command::new("git").current_dir(&root).args(["-c",
            "user.name=AttoXP Test","-c","user.email=test@atto-xp.invalid",
            "commit","--allow-empty","-qm","create repo"]).status().unwrap().success());
        Self { root }
    }
    fn write(&self, contents: &str) {
        fs::write(self.root.join("guest/counter.provenance.json"), contents).unwrap();
    }
    fn plan(&self) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_axp"))
            .args(["plan", "--target", "ios-sim", "--app"])
            .arg(self.root.join("apps/counter"))
            .output().unwrap()
    }
}
const C40: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const H64: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn canonical_v2() -> String {
    format!("{{\n  \"schema\": \"attolang.atto-xp.guest-provenance/2\",\n  \"app\": \"counter\",\n  \"compilerBackend\": \"llvm\",\n  \"compilerSourceCommit\": \"{C40}\",\n  \"compilerBinarySha256\": \"{H64}\",\n  \"sourceHashFormat\": \"atto-xp-source-set-v2\",\n  \"sourceSha256\": \"{H64}\",\n  \"irSha256\": \"{H64}\"\n}}\n")
}
fn assert_denied(s: &Sandbox, input: &str) {
    s.write(input);
    let output = s.plan();
    assert!(!output.status.success(),
            "unsafe plan admitted:\n{}", String::from_utf8_lossy(&output.stdout));
    assert!(output.stdout.is_empty(), "failed plan must not emit partial JSON");
}

#[test]
fn legacy_provenance_v1_must_not_generate_a_plan() {
    let s = Sandbox::new();
    assert_denied(&s, &canonical_v2().replace("guest-provenance/2","guest-provenance/1"));
    assert_denied(&s, &canonical_v2().replace("atto-xp-source-set-v2","raw-concatenation"));
}

#[test]
fn valid_shape_with_invented_hashes_must_not_generate_a_plan() {
    let s = Sandbox::new();
    assert_denied(&s, &canonical_v2()); // hashes are synthetic, not computed.
    assert_denied(&s, &canonical_v2().replace(C40, "dddddddddddddddddddddddddddddddddddddddd"));
}

#[test]
fn duplicate_keys_and_reordered_fields_must_not_generate_a_plan() {
    let s = Sandbox::new();
    let p = canonical_v2();
    assert_denied(&s, &p.replace("  \"schema\":",
        "  \"schema\": \"fake\",\n  \"schema\":"));
    assert_denied(&s, &p.replace("  \"schema\":",
        "  \"extra\": \"fake\",\n  \"schema\":"));
    assert_denied(&s, &p.replace(
        "\"compilerBackend\": \"llvm\"",
        "\"compilerBackend\": \"forged\""));
}

#[test]
fn missing_ir_must_never_emit_unverified_plan() {
    let s = Sandbox::new();
    s.write(&canonical_v2());
    fs::remove_file(s.root.join("guest/counter.ll")).unwrap();
    let output=s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_manifest_and_ir_are_denied() {
    use std::os::unix::fs::symlink;
    let s = Sandbox::new();
    let provenance = s.root.join("guest/counter.provenance.json");
    let external = s.root.join("forged.json");
    fs::write(&external, canonical_v2()).unwrap();
    symlink(&external, &provenance).unwrap();
    let output = s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    fs::remove_file(&provenance).unwrap();
    s.write(&canonical_v2());
    let ir = s.root.join("guest/counter.ll");
    fs::remove_file(&ir).unwrap();
    symlink(&external, &ir).unwrap();
    let output = s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn oversized_provenance_is_rejected_without_partial_output() {
    let s = Sandbox::new();
    let oversized = format!("{}{}", canonical_v2(), "x".repeat(4096));
    assert_denied(&s, &oversized);
}
