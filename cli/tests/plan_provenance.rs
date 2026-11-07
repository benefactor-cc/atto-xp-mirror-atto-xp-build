//! Black-box `axp plan` regression: stale/forged provenance must never produce
//! a seemingly authenticated build plan. Local test Git repos have no real compiler.
#[path = "../src/sha256.rs"]
mod sha256;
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
    fn commit_artifacts(&self) {
        assert!(Command::new("git").current_dir(&self.root)
            .args(["add","apps/counter/main.atto","guest/counter.ll",
                   "guest/counter.provenance.json"]).status().unwrap().success());
        assert!(Command::new("git").current_dir(&self.root).args(["-c",
            "user.name=AttoXP Test","-c","user.email=test@atto-xp.invalid",
            "commit","--allow-empty","-qm","pin fixture bytes"]).status().unwrap().success());
    }
    fn write(&self, contents: &str) {
        fs::write(self.root.join("guest/counter.provenance.json"), contents).unwrap();
        self.commit_artifacts();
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

fn digest_local_test_source(s: &Sandbox) -> String {
    // Independent literal implementation of the v2 framing contract for the
    // single main.atto file. This is not a compiler provenance signature.
    let bytes=fs::read(s.root.join("apps/counter/main.atto")).unwrap();
    let name=b"main.atto";
    let mut framed=b"atto-xp-source-set-v2\0".to_vec();
    framed.extend_from_slice(&1u64.to_le_bytes());
    framed.extend_from_slice(&(name.len() as u64).to_le_bytes());
    framed.extend_from_slice(name);
    framed.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    framed.extend_from_slice(&bytes);
    sha256::hex(&framed)
}
fn bound_v2(s: &Sandbox) -> String {
    let source=digest_local_test_source(s);
    let ir=sha256::hex(&fs::read(s.root.join("guest/counter.ll")).unwrap());
    canonical_v2()
        .replace(&format!("\"sourceSha256\": \"{H64}\""),
                 &format!("\"sourceSha256\": \"{source}\""))
        .replace(&format!("\"irSha256\": \"{H64}\""),
                 &format!("\"irSha256\": \"{ir}\""))
}

#[test]
fn local_v2_digest_binding_accepts_then_detects_source_tamper() {
    let s=Sandbox::new();
    let trusted_local_bytes=bound_v2(&s);
    s.write(&trusted_local_bytes);
    let output=s.plan();
    assert!(output.status.success(), "plan failed on local bound bytes: {}",
            String::from_utf8_lossy(&output.stderr));
    let stdout=String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("attolang.atto-xp.build-plan/1"));
    assert!(stdout.contains(&digest_local_test_source(&s)));
    assert!(!stdout.contains("guest-provenance/1"));
    fs::write(s.root.join("apps/counter/main.atto"), "pub fnc x(): int { return 1; }\n").unwrap();
    let result=s.plan();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
fn local_v2_digest_binding_detects_ir_tamper() {
    let s=Sandbox::new();
    s.write(&bound_v2(&s));
    fs::write(s.root.join("guest/counter.ll"),
              "define i64 @axp_guest_init() { ret i64 1 }\n").unwrap();
    let result=s.plan();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_guest_directory_is_denied_before_artifact_use() {
    use std::os::unix::fs::symlink;
    let s=Sandbox::new();
    s.write(&bound_v2(&s));
    let guest=s.root.join("guest");
    let alternate=s.root.join("relocated_guest");
    fs::rename(&guest, &alternate).unwrap();
    symlink(&alternate, &guest).unwrap();
    let result=s.plan();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}


#[test]
fn untracked_atto_source_cannot_be_covered_by_old_git_tree() {
    let s=Sandbox::new();
    s.write(&bound_v2(&s));
    fs::write(s.root.join("apps/counter/hidden.atto"), "pub fnc hidden(): int { return 1; }\n").unwrap();
    let result=s.plan();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
fn uncommitted_provenance_identity_change_cannot_claim_old_head() {
    let s=Sandbox::new();
    s.write(&bound_v2(&s));
    let manifest=s.root.join("guest/counter.provenance.json");
    let original=fs::read_to_string(&manifest).unwrap();
    fs::write(&manifest, original.replace(C40, "dddddddddddddddddddddddddddddddddddddddd")).unwrap();
    let result=s.plan();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
fn committed_file_deleted_from_worktree_cannot_be_ignored() {
    let s=Sandbox::new();
    s.write(&bound_v2(&s));
    fs::remove_file(s.root.join("apps/counter/main.atto")).unwrap();
    let result=s.plan();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
fn concurrent_worktree_mutations_never_emit_forged_plan() {
    use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
    use std::thread;

    let s = Sandbox::new();
    let trusted_provenance = bound_v2(&s);
    s.write(&trusted_provenance);
    let trusted_source_digest = digest_local_test_source(&s);
    let source = s.root.join("apps/counter/main.atto");
    let ir = s.root.join("guest/counter.ll");
    let original_source = fs::read(&source).unwrap();
    let original_ir = fs::read(&ir).unwrap();
    let running = Arc::new(AtomicBool::new(true));
    let thread_running = Arc::clone(&running);
    let swapper = thread::spawn(move || {
        while thread_running.load(Ordering::Relaxed) {
            fs::write(&source, b"pub fnc forged(): int { return 999; }\n").unwrap();
            fs::write(&ir, b"define i64 @axp_guest_init() { ret i64 999 }\n").unwrap();
            thread::yield_now();
            fs::write(&source, &original_source).unwrap();
            fs::write(&ir, &original_ir).unwrap();
        }
        fs::write(&source, &original_source).unwrap();
        fs::write(&ir, &original_ir).unwrap();
    });
    // A passing plan can only contain the immutable Git-verified source
    // digest. A partial or inconsistent read must fail without JSON output.
    for _ in 0..32 {
        let output = s.plan();
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains(&format!(
                r#""fixtureSha256":"{trusted_source_digest}""#
            )), "non-HEAD source bytes were promoted: {stdout}");
        } else {
            assert!(output.stdout.is_empty(), "failure emitted partial plan JSON");
        }
    }
    running.store(false, Ordering::Relaxed);
    swapper.join().unwrap();
    let restored = s.plan();
    assert!(restored.status.success(), "restored HEAD bytes should pass: {}",
            String::from_utf8_lossy(&restored.stderr));
}

#[cfg(unix)]
#[test]
fn pinned_git_symlink_blob_cannot_be_laundered_as_regular_ir() {
    use std::os::unix::fs::symlink;
    let s = Sandbox::new();
    let source_digest = digest_local_test_source(&s);
    let ir = s.root.join("guest/counter.ll");
    let link_text = "forged-ir-target";
    fs::remove_file(&ir).unwrap();
    symlink(link_text, &ir).unwrap();
    // The provenance and Git object can agree on identical link-target bytes.
    // A regular worktree file replacing a symlink Git blob must still be denied.
    let ir_hash = sha256::hex(link_text.as_bytes());
    let provenance = canonical_v2()
        .replace(&format!(r#""sourceSha256": "{H64}""#),
                 &format!(r#""sourceSha256": "{source_digest}""#))
        .replace(&format!(r#""irSha256": "{H64}""#),
                 &format!(r#""irSha256": "{ir_hash}""#));
    s.write(&provenance);
    fs::remove_file(&ir).unwrap();
    fs::write(&ir, link_text.as_bytes()).unwrap();
    let output = s.plan();
    assert!(!output.status.success(),
            "committed Git symlink blob was laundered into a regular IR file");
    assert!(output.stdout.is_empty());
}

#[test]
fn oversized_committed_source_is_rejected_before_blob_allocation() {
    let s = Sandbox::new();
    let source = s.root.join("apps/counter/main.atto");
    fs::write(&source, vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
    s.write(&bound_v2(&s));
    let output = s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("pinned Git blob exceeds plan byte budget"));
}

#[test]
fn oversized_mutated_worktree_source_is_rejected_without_output() {
    let s = Sandbox::new();
    s.write(&bound_v2(&s));
    fs::write(s.root.join("apps/counter/main.atto"),
              vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
    let output = s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("worktree file exceeds plan byte budget"));
}

#[test]
fn nested_source_directories_are_bounded_before_recursion() {
    let s = Sandbox::new();
    s.write(&bound_v2(&s));
    let mut current = s.root.join("apps/counter");
    for _ in 0..66 {
        current = current.join("nest");
        fs::create_dir(&current).unwrap();
    }
    let output = s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("directory nesting exceeds source limit"));
}

#[test]
fn excessive_source_file_count_is_rejected_during_discovery() {
    let s = Sandbox::new();
    s.write(&bound_v2(&s));
    let root = s.root.join("apps/counter");
    for index in 0..1024 {
        fs::write(root.join(format!("extra_{index}.atto")), b"").unwrap();
    }
    let output = s.plan();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("source count exceeds limit"));
}
