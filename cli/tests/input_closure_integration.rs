//! Exercise the actual axp Rust binary with a fake compiler. HOST ONLY.
#![cfg(unix)]
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
static NEXT: AtomicU64 = AtomicU64::new(0);
const EXPORTS: [&str; 10] = [
    "axp_guest_abi_major", "axp_guest_abi_minor", "axp_guest_init",
    "axp_guest_update", "axp_guest_node_count", "axp_guest_node_kind",
    "axp_guest_node_parent", "axp_guest_node_action", "axp_guest_node_text_len",
    "axp_guest_node_text_byte",
];
struct Fixture { root: PathBuf, compiler: PathBuf }
impl Drop for Fixture {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); }
}
fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, bytes).expect("write");
}
fn fixture() -> Fixture {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let root = std::env::temp_dir().join(format!(
        "attoxp-cli-{}-{time}-{}", std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root).expect("temp root");
    write(&root.join("apps/counter/main.atto"),
        b"import module ui from \"../../vendor/attoxp/ui\";\n");
    write(&root.join("vendor/attoxp/ui.atto"),
        b"import module helper from \"./helper\";\n");
    write(&root.join("vendor/attoxp/helper.atto"), b"define module helper as\nend\n");
    let compiler = root.join("fake-compiler.sh");
    let mut script = String::from("#!/bin/sh\nset -e\n");
    script.push_str("if [ -n \"$AXP_CALLED_MARKER\" ]; then printf called > \"$AXP_CALLED_MARKER\"; fi\n");
    script.push_str("if [ -n \"$AXP_MUTATE_VENDOR\" ]; then printf '\\n// changed\\n' >> \"$AXP_MUTATE_VENDOR\"; fi\n");
    script.push_str("if [ -n \"$AXP_FAIL_COMPILER\" ]; then exit 23; fi\n");
    script.push_str("if [ -n \"$AXP_MUTATE_COMPILER\" ]; then printf '\\n# modified binary\\n' >> \"$0\"; fi\n");
    script.push_str("if [ -n \"$AXP_READY_FILE\" ]; then printf ready > \"$AXP_READY_FILE\"; while [ ! -f \"$AXP_RELEASE_FILE\" ]; do sleep 0.1; done; fi\n");
    script.push_str("cat <<'IR'\n");
    for name in EXPORTS {
        script.push_str(&format!("define i64 @{name}() {{\n  ret i64 0\n}}\n"));
    }
    script.push_str("IR\n");
    write(&compiler, script.as_bytes());
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o700)).expect("chmod");
    let f=Fixture {root, compiler};
    // CompilerSourceCommit is canonical only when a real Git HEAD exists.
    // Commit the fake compiler first; artifacts are committed after compile.
    commit(&f);
    f
}
fn axp(f: &Fixture, mode: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_axp"));
    c.arg(mode);
    if mode == "compile" {
        c.arg(f.root.join("apps/counter")).arg("--out").arg(f.root.join("guest"))
            .arg("--compiler").arg(&f.compiler);
    } else {
        c.arg("--target").arg("android").arg("--app")
            .arg(f.root.join("apps/counter"));
    }
    c.env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .env_remove("AXP_CALLED_MARKER").env_remove("AXP_MUTATE_VENDOR")
        .env_remove("AXP_FAIL_COMPILER").env_remove("AXP_MUTATE_COMPILER")
        .env_remove("AXP_READY_FILE").env_remove("AXP_RELEASE_FILE");
    c
}
fn err(result: &Output) -> String { String::from_utf8_lossy(&result.stderr).into_owned() }
fn compile(f: &Fixture) {
    let result = axp(f, "compile").output().expect("axp");
    assert!(result.status.success(), "{}", err(&result));
}
/// Resolve only the currently selected immutable guest generation.
fn active_file(f: &Fixture, file_name: &str) -> PathBuf {
    let pointer=fs::read_to_string(f.root.join("guest/counter.current"))
        .expect("active generation pointer");
    let id=pointer.strip_prefix("atto-xp-generation-v1\n")
        .and_then(|s|s.strip_suffix('\n')).expect("canonical pointer");
    assert_eq!(id.len(),64);
    f.root.join("guest/generations/counter").join(id).join(file_name)
}
fn commit(f: &Fixture) {
    for args in [
        vec!["init", "-q"], vec!["config", "user.name", "AttoXP Test"],
        vec!["config", "user.email", "test@example.invalid"],
        vec!["add", "-A"], vec!["commit", "-qm", "test fixture"]
    ] {
        let ok = Command::new("git").arg("-C").arg(&f.root)
            .args(&args).status().expect("git");
        assert!(ok.success(), "git {args:?}");
    }
}
#[test]
fn actual_cli_compile_writes_distinct_local_closure_and_v2_provenance() {
    let f=fixture(); compile(&f);
    let closure=fs::read_to_string(active_file(&f,"counter.input-closure.json")).expect("closure");
    let meta=fs::read_to_string(active_file(&f,"counter.provenance.json")).expect("meta");
    assert!(closure.contains("attolang.atto-xp.compiler-input-closure/1"));
    assert!(closure.contains("LOCAL_UNAUTHENTICATED_NOT_CERTIFIED"));
    assert!(closure.contains("vendor/attoxp/helper.atto"));
    assert!(meta.contains("\"sourceHashFormat\": \"atto-xp-source-set-v2\""));
    assert!(active_file(&f,"counter.ll").exists());
}
#[test]
fn compiler_transitive_vendor_mutation_denied_before_output() {
    let f=fixture();
    let r=axp(&f,"compile").env("AXP_MUTATE_VENDOR",
        f.root.join("vendor/attoxp/helper.atto")).output().expect("axp");
    assert!(!r.status.success());
    assert!(err(&r).contains("closure changed during compilation"), "{}",err(&r));
    assert!(!f.root.join("guest/counter.current").exists());
    assert!(!f.root.join("guest/counter.current").exists());
}
#[test]
fn invalid_import_denied_before_fake_compiler_invoked() {
    let f=fixture();
    write(&f.root.join("apps/counter/main.atto"),
        b"import module missing from \"../../vendor/attoxp/missing\";\n");
    let marker=f.root.join("called");
    let r=axp(&f,"compile").env("AXP_CALLED_MARKER",&marker).output().expect("axp");
    assert!(!r.status.success());
    assert!(err(&r).contains("compiler input closure denied"), "{}",err(&r));
    assert!(!marker.exists());
}
#[test]
fn actual_cli_plan_rejects_mutated_vendor_dependency() {
    let f=fixture(); compile(&f); commit(&f);
    let valid=axp(&f,"plan").output().expect("axp");
    assert!(valid.status.success(), "{}",err(&valid));
    write(&f.root.join("vendor/attoxp/helper.atto"),b"define module helper as\n// changed\nend\n");
    let invalid=axp(&f,"plan").output().expect("axp");
    assert!(!invalid.status.success());
    assert!(err(&invalid).contains("closure mismatch"), "{}",err(&invalid));
}
#[test]
fn actual_cli_plan_denies_missing_or_replayed_sidecar() {
    let f=fixture(); compile(&f); commit(&f);
    let path=active_file(&f,"counter.input-closure.json");
    let saved=fs::read(&path).expect("sidecar");
    fs::remove_file(&path).expect("remove");
    assert!(!axp(&f,"plan").status().expect("axp").success());
    write(&path,b"{}\n");
    let invalid=axp(&f,"plan").output().expect("axp");
    assert!(!invalid.status.success());
    assert!(err(&invalid).contains("immutable generation digest or manifest mismatch"), "{}",err(&invalid));
    assert!(invalid.stdout.is_empty(), "no partial build plan on forged sidecar");
    write(&path,saved);
    assert!(axp(&f,"plan").status().expect("axp").success());
}

#[test]
fn symlinked_generated_strings_output_cannot_write_outside_app() {
    let f=fixture();
    write(&f.root.join("apps/counter/strings.axp"), b"title = \"Hello\"\n");
    let sentinel=f.root.join("unrelated-file");
    write(&sentinel, b"DO-NOT-CHANGE");
    symlink(&sentinel,f.root.join("apps/counter/strings.atto")).expect("symlink");
    let r=axp(&f,"compile").output().expect("axp");
    assert!(!r.status.success());
    assert!(err(&r).contains("strings.atto must be"), "{}",err(&r));
    assert_eq!(fs::read(&sentinel).expect("sentinel"), b"DO-NOT-CHANGE");
}
#[test]
fn symlinked_generator_input_is_rejected_before_processing() {
    let f=fixture();
    let original=f.root.join("outside-generator");
    write(&original,b"title = \"Injected\"\n");
    symlink(&original,f.root.join("apps/counter/strings.axp")).expect("symlink");
    let r=axp(&f,"compile").output().expect("axp");
    assert!(!r.status.success());
    assert!(err(&r).contains("strings.axp must be"), "{}",err(&r));
    assert!(!f.root.join("apps/counter/strings.atto").exists());
}

#[test]
fn tampered_but_well_formed_closure_report_cannot_replace_committed_head_blob() {
    let f=fixture(); compile(&f); commit(&f);
    let path=active_file(&f,"counter.input-closure.json");
    let original=fs::read_to_string(&path).expect("sidecar");
    let poisoned=original.replace("LOCAL_UNAUTHENTICATED_NOT_CERTIFIED",
        "LOCAL_UNAUTHENTICATED_NOT_CERTIFIED_FORGED");
    write(&path,poisoned.as_bytes());
    let denied=axp(&f,"plan").output().expect("axp");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("immutable generation digest or manifest mismatch"), "{}",err(&denied));
}
#[test]
fn symlinked_closure_sidecar_is_rejected_without_dereference() {
    let f=fixture(); compile(&f); commit(&f);
    let path=active_file(&f,"counter.input-closure.json");
    let target=f.root.join("external-report.json");
    fs::copy(&path,&target).expect("copy");
    fs::remove_file(&path).expect("remove");
    symlink(&target,&path).expect("symlink");
    let denied=axp(&f,"plan").output().expect("axp");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("unsafe generation file mode"),
        "{}",err(&denied));
}


#[test]
fn git_plumbing_override_denies_plan_without_json_output() {
    let f=fixture(); compile(&f); commit(&f);
    let denied=axp(&f,"plan")
        .env("GIT_INDEX_FILE",f.root.join("forged-index"))
        .output().expect("axp");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("Git identity environment override"),"{}",err(&denied));
}
#[test]
fn git_plumbing_override_denies_compile_before_compiler_execution() {
    let f=fixture();
    let marker=f.root.join("compiler-executed");
    let denied=axp(&f,"compile")
        .env("GIT_DIR",f.root.join("forged-git"))
        .env("AXP_CALLED_MARKER",&marker)
        .output().expect("axp");
    assert!(!denied.status.success());
    assert!(err(&denied).contains("Git identity environment override"),"{}",err(&denied));
    assert!(!marker.exists());
    assert!(!f.root.join("guest/counter.current").exists());
}
#[test]
fn nested_checkout_path_cannot_claim_parent_git_toplevel() {
    let f=fixture();
    let nested=f.root.join("nested/apps/counter");
    write(&nested.join("main.atto"), b"pub fnc x(): int { return 0; }\n");
    let denied=Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("plan").arg("--target").arg("android")
        .arg("--app").arg(&nested).output().expect("axp");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("Git toplevel differs"),"{}",err(&denied));
}
#[test]
fn committed_executable_bit_is_not_a_regular_git_source_blob() {
    let f=fixture(); compile(&f); commit(&f);
    let status=Command::new("git").arg("-C").arg(&f.root)
        .args(["update-index","--chmod=+x"])
        .arg(active_file(&f,"counter.ll").strip_prefix(&f.root).unwrap())
        .status().expect("update-index");
    assert!(status.success());
    let done=Command::new("git").arg("-C").arg(&f.root)
        .args(["commit","-qm","change committed mode only"])
        .status().expect("git commit");
    assert!(done.success());
    let denied=axp(&f,"plan").output().expect("axp");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("not ordinary committed 100644 blob"),"{}",err(&denied));
}
#[test]
fn existing_publication_barrier_denies_plan_and_recompilation() {
    let f=fixture(); compile(&f); commit(&f);
    let ir=active_file(&f,"counter.ll");
    let original=fs::read(&ir).expect("original");
    write(&f.root.join("guest/counter.incomplete"),b"interrupted\n");
    let denied=axp(&f,"plan").output().expect("axp");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("incomplete artifact publication"),"{}",err(&denied));
    let compile_denied=axp(&f,"compile").output().expect("axp");
    assert!(!compile_denied.status.success());
    assert!(fs::read(ir).expect("old ir remains").eq(&original));
}
#[test]
fn compiler_failure_does_not_publish_partial_artifacts() {
    let f=fixture();
    let denied=axp(&f,"compile").env("AXP_FAIL_COMPILER","1")
        .output().expect("axp");
    assert!(!denied.status.success());
    assert!(!f.root.join("guest/counter.current").exists());
    assert!(!f.root.join("guest/counter.current").exists());
    assert!(!f.root.join("guest/counter.current").exists());
    assert!(!f.root.join("guest/counter.incomplete").exists());
}
#[test]
fn symlinked_guest_ir_destination_cannot_overwrite_external_sentinel() {
    let f=fixture();
    let sentinel=f.root.join("outside-ir");
    write(&sentinel,b"UNCHANGED");
    compile(&f);
    let ir=active_file(&f,"counter.ll");
    fs::remove_file(&ir).expect("remove generated IR");
    symlink(&sentinel,&ir).expect("symlink immutable IR");
    let denied=axp(&f,"compile").output().expect("axp");
    assert!(!denied.status.success());
    assert!(err(&denied).contains("unsafe generation file mode"),"{}",err(&denied));
    assert_eq!(fs::read(sentinel).expect("sentinel"),b"UNCHANGED");
    assert!(!f.root.join("guest/counter.incomplete").exists());
}

#[test]
fn compiler_modifying_itself_during_execution_cannot_mint_provenance() {
    let f=fixture();
    let denied=axp(&f,"compile").env("AXP_MUTATE_COMPILER","1")
        .output().expect("axp");
    assert!(!denied.status.success());
    assert!(err(&denied).contains("compiler binary or source HEAD changed"),"{}",err(&denied));
    assert!(!f.root.join("guest/counter.current").exists());
    assert!(!f.root.join("guest/counter.current").exists());
    assert!(!f.root.join("guest/counter.current").exists());
}
#[test]
fn symlinked_output_root_is_rejected_before_artifact_publication() {
    let f=fixture();
    let target=f.root.join("foreign");
    fs::create_dir_all(&target).expect("mkdir foreign");
    symlink(&target,f.root.join("guest")).expect("symlink guest");
    let denied=axp(&f,"compile").output().expect("axp");
    assert!(!denied.status.success());
    assert!(err(&denied).contains("output root must not be a symlink"),"{}",err(&denied));
    assert!(!target.join("counter.ll").exists());
    assert!(!target.join("counter.provenance.json").exists());
    assert!(!target.join("counter.input-closure.json").exists());
}


#[test]
fn in_flight_compile_lease_blocks_second_compiler_and_build_plan() {
    use std::thread;
    use std::time::{Duration, Instant};
    let f=fixture();
    compile(&f);
    commit(&f);
    let ready=f.root.join("first-compiler-ready");
    let release=f.root.join("allow-first-compiler-to-complete");
    let marker=f.root.join("second-compiler-invoked");
    let mut first=axp(&f,"compile")
        .env("AXP_READY_FILE",&ready).env("AXP_RELEASE_FILE",&release)
        .spawn().expect("first axp");
    let deadline=Instant::now()+Duration::from_secs(10);
    while !ready.exists() && Instant::now() < deadline {
        if let Some(code)=first.try_wait().expect("try wait") {
            panic!("first compiler exited unexpectedly: {code}");
        }
        thread::sleep(Duration::from_millis(25));
    }
    if !ready.exists() {
        let _=first.kill();
        let _=first.wait();
        panic!("first fake compiler never entered its hold point");
    }
    assert!(f.root.join("guest/counter.incomplete").exists());
    let pending_plan=axp(&f,"plan").output().expect("axp plan while compiling");
    assert!(!pending_plan.status.success());
    assert!(pending_plan.stdout.is_empty());
    assert!(err(&pending_plan).contains("incomplete artifact publication"),
        "{}",err(&pending_plan));
    let contender=axp(&f,"compile").env("AXP_CALLED_MARKER",&marker)
        .output().expect("second axp");
    assert!(!contender.status.success());
    assert!(!marker.exists(),"second compiler started despite active lease");
    assert!(err(&contender).contains("incomplete artifact publication")
        || err(&contender).contains("active or incomplete compilation"));
    write(&release,b"resume");
    let finished=first.wait().expect("first axp wait");
    assert!(finished.success(),"first compilation failed: {finished}");
    assert!(!f.root.join("guest/counter.incomplete").exists());
    let after=axp(&f,"plan").output().expect("plan after first compiler");
    assert!(after.status.success(),"{}",err(&after));
}


#[test]
fn killed_parent_compiler_process_leaves_crash_gate_for_manual_recovery() {
    use std::thread;
    use std::time::{Duration, Instant};
    let f=fixture();
    compile(&f);
    commit(&f);
    let ready=f.root.join("killed-compiler-ready");
    let release=f.root.join("release-orphaned-fake-compiler");
    let mut first=axp(&f,"compile")
        .env("AXP_READY_FILE",&ready).env("AXP_RELEASE_FILE",&release)
        .spawn().expect("axp process");
    let deadline=Instant::now()+Duration::from_secs(10);
    while !ready.exists() && Instant::now()<deadline {
        if let Some(code)=first.try_wait().expect("try wait") {
            panic!("compiler died before kill point: {code}");
        }
        thread::sleep(Duration::from_millis(25));
    }
    if !ready.exists() {
        let _=first.kill();
        let _=first.wait();
        panic!("fake compiler did not signal ready");
    }
    assert!(f.root.join("guest/counter.incomplete").exists());
    first.kill().expect("kill axp parent");
    let status=first.wait().expect("reap killed axp parent");
    assert!(!status.success());
    // Let the fake shell process finish even though its axp parent was killed.
    write(&release,b"resume");
    assert!(f.root.join("guest/counter.incomplete").exists(),
        "crashed build lease was incorrectly cleaned");
    let denied=axp(&f,"plan").output().expect("plan");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("incomplete artifact publication"),"{}",err(&denied));
    let retry=axp(&f,"compile").output().expect("retry");
    assert!(!retry.status.success());
    assert!(err(&retry).contains("incomplete artifact publication")
        || err(&retry).contains("active or incomplete compilation"),"{}",err(&retry));
}

#[test]
fn compiler_failure_before_publication_releases_lease_and_retains_old_generation() {
    let f=fixture(); compile(&f); commit(&f);
    let ir=active_file(&f,"counter.ll");
    let before=fs::read(&ir).expect("previous committed IR");
    let denied=axp(&f,"compile").env("AXP_FAIL_COMPILER","1")
        .output().expect("failing compiler");
    assert!(!denied.status.success());
    assert!(!f.root.join("guest/counter.incomplete").exists(),
        "ordinary compiler error should release prepublication lease");
    assert_eq!(fs::read(&ir).unwrap(),before);
    let plan=axp(&f,"plan").output().expect("plan");
    assert!(plan.status.success(),"{}",err(&plan));
}


#[test]
fn immutable_generation_manifest_and_pointer_are_committed_before_plan() {
    let f=fixture(); compile(&f);
    let pointer=fs::read_to_string(f.root.join("guest/counter.current")).expect("pointer");
    assert!(pointer.starts_with("atto-xp-generation-v1\n"));
    let manifest=fs::read_to_string(active_file(&f,"manifest.json")).expect("manifest");
    assert!(manifest.contains("attolang.atto-xp.immutable-generation/1"));
    assert!(manifest.contains("generationSha256"));
    assert!(manifest.contains("irSha256"));
    commit(&f);
    let plan=axp(&f,"plan").output().expect("axp plan");
    assert!(plan.status.success(),"{}",err(&plan));
    assert!(String::from_utf8_lossy(&plan.stdout).contains("attolang.atto-xp.build-plan/1"));
}

#[test]
fn successive_builds_switch_one_pointer_and_preserve_old_generation() {
    let f=fixture();
    compile(&f);
    let original=active_file(&f,"counter.ll");
    let original_bytes=fs::read(&original).unwrap();
    let original_meta=active_file(&f,"counter.provenance.json");
    let original_manifest=active_file(&f,"manifest.json");
    write(&f.root.join("vendor/attoxp/helper.atto"),
        b"define module helper as\n// changed vendor dependency\nend\n");
    compile(&f);
    let current=active_file(&f,"counter.ll");
    assert_ne!(current,original,"transitive source change must change generation");
    assert_eq!(fs::read(&original).unwrap(),original_bytes);
    assert!(original_meta.exists());
    assert!(original_manifest.exists());
    assert!(current.exists());
    commit(&f);
    let accepted=axp(&f,"plan").output().unwrap();
    assert!(accepted.status.success(),"{}",err(&accepted));
}

#[test]
fn missing_pointer_after_migration_cannot_reopen_legacy_build_plan() {
    let f=fixture(); compile(&f); commit(&f);
    let pointer=f.root.join("guest/counter.current");
    let original=fs::read(&pointer).unwrap();
    fs::remove_file(&pointer).unwrap();
    let denied=axp(&f,"plan").output().unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("legacy downgrade denied"),"{}",err(&denied));
    write(&pointer,&original);
    let recovered=axp(&f,"plan").output().unwrap();
    assert!(recovered.status.success(),"{}",err(&recovered));
}
#[test]
fn modified_generation_manifest_or_pointer_never_mints_plan() {
    let f=fixture(); compile(&f); commit(&f);
    let pointer=f.root.join("guest/counter.current");
    let original=fs::read(&pointer).unwrap();
    write(&pointer,b"atto-xp-generation-v1\n0000000000000000000000000000000000000000000000000000000000000000\n");
    let denied=axp(&f,"plan").output().unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    write(&pointer,&original);
    let manifest=active_file(&f,"manifest.json");
    write(&manifest,b"{}\n");
    let denied=axp(&f,"plan").output().unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(err(&denied).contains("digest or manifest mismatch"),"{}",err(&denied));
}
#[test]
fn platform_build_receives_selected_generation_not_stale_flat_ll() {
    let f=fixture(); compile(&f); commit(&f);
    let script=f.root.join("atto-xp-desktop/scripts/build-unix.sh");
    write(&script, b"#!/bin/sh\nset -eu\nprintf '%s' \"$AXP_GUEST_LL\" > \"$AXP_TEST_CAPTURE\"\ntest -s \"$AXP_GUEST_LL\"\n");
    let capture=f.root.join("platform-selected-guest");
    let output=Command::new(env!("CARGO_BIN_EXE_axp"))
        .args(["build","--target","linux","--app"])
        .arg(f.root.join("apps/counter"))
        .args(["--workspace"]).arg(&f.root)
        .env_remove("ATTOXP_COMPILER").env("AXP_TEST_CAPTURE",&capture)
        .output().expect("axp platform smoke");
    assert!(output.status.success(),"{}",err(&output));
    let resolved=fs::read_to_string(capture).unwrap();
    assert_eq!(resolved,active_file(&f,"counter.ll").to_string_lossy());
}


#[test]
fn uncommitted_generation_pointer_cannot_claim_git_head_in_plan() {
    let f=fixture(); compile(&f);
    let uncommitted=axp(&f,"plan").output().expect("plan");
    assert!(!uncommitted.status.success());
    assert!(uncommitted.stdout.is_empty());
    commit(&f);
    let committed=axp(&f,"plan").output().expect("plan after commit");
    assert!(committed.status.success(),"{}",err(&committed));
}

#[test]
fn legacy_platform_handoff_rejects_ir_symlink_to_external_file() {
    let f=fixture();
    let sentinel=f.root.join("external-ir");
    write(&sentinel,b"define i64 @axp_guest_init() { ret i64 0 }\n");
    let old=f.root.join("guest/counter.ll");
    fs::create_dir_all(old.parent().unwrap()).unwrap();
    symlink(&sentinel,&old).unwrap();
    let script=f.root.join("atto-xp-desktop/scripts/build-unix.sh");
    let invoked=f.root.join("script-was-invoked");
    write(&script,b"#!/bin/sh\nprintf invoked > \"$AXP_TEST_CAPTURE\"\n");
    let result=Command::new(env!("CARGO_BIN_EXE_axp"))
        .args(["build","--target","linux","--app"])
        .arg(f.root.join("apps/counter"))
        .arg("--workspace").arg(&f.root)
        .env_remove("ATTOXP_COMPILER").env("AXP_TEST_CAPTURE",&invoked)
        .output().expect("platform attempt");
    assert!(!result.status.success());
    assert!(err(&result).contains("ordinary, non-symlink file"),"{}",err(&result));
    assert!(!invoked.exists(),"platform script received unverified symlinked IR");
}
