//! Fail-closed *local* publication of a set of compiler artifacts.
//!
//! Each file is fsynced into an exclusive same-directory temporary file,
//! then renamed into place. A durable ".incomplete" marker is installed
//! before the first rename and removed only after all three renames.
//! axp plan refuses any pending marker. This is NOT an atomic transaction
//! across three filenames, a concurrent-read snapshot, a hostile-directory
//! race guarantee, or a release signature.
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

type Res<T = ()> = Result<T, String>;

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 &&
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn check_regular_or_missing(path: &Path) -> Res {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(format!("unsafe artifact destination (not regular file): {}", path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot inspect artifact destination {}: {err}", path.display())),
    }
}

fn ensure_output_dir(root: &Path) -> Res<PathBuf> {
    match fs::symlink_metadata(root) {
        Ok(meta) if !meta.file_type().is_dir() =>
            return Err(format!("output root must not be a symlink or non-directory: {}", root.display())),
        Ok(_) => {},
        Err(err) if err.kind() == ErrorKind::NotFound =>
            fs::create_dir_all(root).map_err(|e| format!("create artifact root: {e}"))?,
        Err(err) => return Err(format!("inspect artifact root: {err}")),
    }
    // Canonical output path pins the destination selected at admission time.
    // An attacker who can swap ancestor paths concurrently is out of scope.
    fs::canonicalize(root).map_err(|e| format!("canonical artifact root: {e}"))
}

fn sync_dir(root: &Path) -> Res {
    #[cfg(unix)]
    {
        File::open(root).and_then(|f| f.sync_all())
            .map_err(|e| format!("sync artifact directory: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

struct Staging {
    names: Vec<PathBuf>,
}
impl Drop for Staging {
    fn drop(&mut self) {
        for path in &self.names {
            let _ = fs::remove_file(path);
        }
    }
}
fn stage(root: &Path, name: &str, suffix: &str, bytes: &[u8],
         nonce: u128, stage_index: usize, files: &mut Staging) -> Res<PathBuf> {
    let path = root.join(format!(
        ".{name}.axp-stage-{}-{nonce}-{stage_index}", process::id()
    ));
    let mut out = OpenOptions::new().write(true).create_new(true).open(&path)
        .map_err(|e| format!("reserve exclusive artifact stage: {e}"))?;
    files.names.push(path.clone());
    out.write_all(bytes).and_then(|_| out.sync_all())
        .map_err(|e| format!("write/sync {suffix} staged artifact: {e}"))?;
    Ok(path)
}

pub fn require_complete(root: &Path, name: &str) -> Res {
    if !valid_name(name) {
        return Err("invalid artifact name".into());
    }
    let pending = root.join(format!("{name}.incomplete"));
    match fs::symlink_metadata(&pending) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(format!("incomplete artifact publication; plan denied: {}", pending.display())),
        Err(e) => Err(format!("cannot inspect artifact publication marker: {e}")),
    }
}

/// Durable, exclusive build-attempt claim acquired BEFORE invoking the compiler.
/// A contender fails at begin(), not after spending time compiling the same app.
/// In-process errors before any final-file rename release the claim; a crash
/// leaves a marker that requires manual inspection/recovery.
pub struct BuildLease {
    root: PathBuf,
    name: String,
    publishing: bool,
    completed: bool,
}

impl BuildLease {
    pub fn begin(root: &Path, name: &str) -> Res<Self> {
        if !valid_name(name) {
            return Err("invalid artifact name".into());
        }
        let root = ensure_output_dir(root)?;
        require_complete(&root, name)?;
        let barrier = root.join(format!("{name}.incomplete"));
        // Atomic create_new serializes cooperating compilers per app.
        // Do NOT delete another process's pre-existing marker.
        let mut marker = OpenOptions::new().write(true).create_new(true).open(&barrier)
            .map_err(|e| format!("active or incomplete compilation; build lease denied: {e}"))?;
        marker.write_all(b"ATTOXP_COMPILATION_INCOMPLETE\n")
            .and_then(|_| marker.sync_all())
            .map_err(|e| format!("durable compilation marker failed: {e}"))?;
        drop(marker);
        // A sync error leaves the marker behind, conservatively denying plan.
        sync_dir(&root)?;
        Ok(Self {
            root,
            name: name.to_string(),
            publishing: false,
            completed: false,
        })
    }

    #[cfg(test)]
    pub fn publish(&mut self, ir: &[u8], provenance: &[u8], closure: &[u8]) -> Res {
        self.publish_with_fault(ir, provenance, closure, None)
    }

    /// Publish one complete immutable artifact generation. The selector is
    /// switched once, after all four files are fsynced and validated.
    pub fn publish_generation(&mut self, ir: &[u8], provenance: &[u8],
                              closure: &[u8]) -> Res<crate::generation_store::Selected> {
        if self.completed || self.publishing {
            return Err("build lease cannot publish another artifact generation".into());
        }
        // Keep the incomplete marker on ANY publishing failure. Previous
        // immutable generations stay untouched and their selector may remain
        // unchanged, but plan admission stays closed until manual inspection.
        self.publishing = true;
        let selected = crate::generation_store::publish(
            &self.root, &self.name, ir, provenance, closure)?;
        let barrier = self.root.join(format!("{}.incomplete", self.name));
        fs::remove_file(&barrier)
            .map_err(|e| format!("finalize immutable generation lease: {e}"))?;
        sync_dir(&self.root)?;
        self.completed = true;
        Ok(selected)
    }

    // Fault phase 0: after durable marker; 1..=3: after each rename;
    // 4: after directory sync before marker removal. None: ordinary use.
    // Production always passes None; fault phases are only used in tests.
    #[cfg(test)]
    fn publish_with_fault(&mut self, ir: &[u8], provenance: &[u8],
                          closure: &[u8], fault_phase: Option<usize>) -> Res {
        if self.completed || self.publishing {
            return Err("build lease has already entered artifact publication".into());
        }
        if ir.is_empty() || ir.len() > 64 * 1024 * 1024 ||
           provenance.is_empty() || provenance.len() > 4096 ||
           closure.is_empty() || closure.len() > 4 * 1024 * 1024 {
            return Err("empty or oversized artifact payload".into());
        }

        let name = &self.name;
        let root = &self.root;
        let destination = [
            root.join(format!("{name}.ll")),
            root.join(format!("{name}.provenance.json")),
            root.join(format!("{name}.input-closure.json")),
        ];
        for path in &destination {
            check_regular_or_missing(path)?;
        }

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|e| format!("artifact clock: {e}"))?.as_nanos();
        let mut stages = Staging { names: Vec::new() };
        let pending = [
            stage(root, name, "ir", ir, nonce, 0, &mut stages)?,
            stage(root, name, "provenance", provenance, nonce, 1, &mut stages)?,
            stage(root, name, "closure", closure, nonce, 2, &mut stages)?,
        ];

        // After this point, any error must retain .incomplete, even if the
        // first final-file rename never happened: recovery is explicit.
        self.publishing = true;
        if fault_phase == Some(0) {
            return Err("simulated interruption after durable lease".into());
        }
        for (index, (src, dst)) in pending.iter().zip(&destination).enumerate() {
            check_regular_or_missing(dst)?;
            fs::rename(src, dst).map_err(|e|
                format!("artifact rename failed; incomplete marker retained: {e}"))?;
            if fault_phase == Some(index + 1) {
                return Err(format!("simulated interruption after rename {}", index + 1));
            }
        }
        sync_dir(root)?;
        if fault_phase == Some(4) {
            return Err("simulated interruption after artifact directory sync".into());
        }
        let barrier = root.join(format!("{name}.incomplete"));
        fs::remove_file(&barrier)
            .map_err(|e| format!("cannot finalize artifact publication: {e}"))?;
        // The absence of the marker must be durable before returning success.
        sync_dir(root)?;
        self.completed = true;
        Ok(())
    }
}
impl Drop for BuildLease {
    fn drop(&mut self) {
        if !self.completed && !self.publishing {
            // Only early, in-process failures can safely revert a lease. A
            // crash always retains the marker; never clean it on a retry.
            let marker = self.root.join(format!("{}.incomplete", self.name));
            let _ = fs::remove_file(marker);
            let _ = sync_dir(&self.root);
        }
    }
}

#[cfg(test)]
pub fn publish(root: &Path, name: &str, ir: &[u8], provenance: &[u8],
               closure: &[u8]) -> Res {
    let mut lease = BuildLease::begin(root, name)?;
    lease.publish(ir, provenance, closure)
}
#[cfg(test)]
fn publish_with_fault(root: &Path, name: &str, ir: &[u8],
                      provenance: &[u8], closure: &[u8], phase: usize) -> Res {
    let mut lease = BuildLease::begin(root, name)?;
    lease.publish_with_fault(ir, provenance, closure, Some(phase))
}

/// Write a single generated source through a same-directory create_new+rename
/// instead of truncating a path that could be a symlink.
pub fn replace_generated(path: &Path, bytes: &[u8]) -> Res {
    let root = path.parent().ok_or("generated path has no parent")?;
    let file_name = path.file_name().and_then(|n| n.to_str())
        .ok_or("non-UTF8 generated filename")?;
    if file_name != "strings.atto" {
        return Err("generated writer only supports strings.atto".into());
    }
    check_regular_or_missing(path)?;
    let root = fs::canonicalize(root).map_err(|e| format!("generator root: {e}"))?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|e| format!("generator clock: {e}"))?.as_nanos();
    let mut stages = Staging { names: Vec::new() };
    let staged = stage(&root, "strings", "generated", bytes, nonce, 0, &mut stages)?;
    let target = root.join(file_name);
    check_regular_or_missing(&target)?;
    fs::rename(&staged, &target).map_err(|e| format!("replace generated source: {e}"))?;
    sync_dir(&root)
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    fn fixture() -> Fixture {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "axp-artifact-stage-{}-{stamp}-{}", process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Fixture(dir)
    }
    #[test]
    fn successful_publication_clears_barrier_and_is_byte_exact() {
        let f=fixture();
        publish(&f.0,"counter",b"ir",b"provenance",b"closure").unwrap();
        require_complete(&f.0,"counter").unwrap();
        assert_eq!(fs::read(f.0.join("counter.ll")).unwrap(), b"ir");
        assert_eq!(fs::read(f.0.join("counter.provenance.json")).unwrap(), b"provenance");
        assert_eq!(fs::read(f.0.join("counter.input-closure.json")).unwrap(), b"closure");
    }
    #[test]
    fn interrupted_partial_rename_leaves_durable_plan_denial() {
        let f=fixture();
        publish(&f.0,"counter",b"old",b"old-metadata",b"old-closure").unwrap();
        let failed=publish_with_fault(&f.0,"counter",b"new",b"new-metadata",b"new-closure",1);
        assert!(failed.unwrap_err().contains("simulated interruption"));
        assert!(require_complete(&f.0,"counter").is_err());
        assert_eq!(fs::read(f.0.join("counter.ll")).unwrap(), b"new");
        assert_eq!(fs::read(f.0.join("counter.provenance.json")).unwrap(), b"old-metadata");
        assert_eq!(fs::read(f.0.join("counter.input-closure.json")).unwrap(), b"old-closure");
        assert!(publish(&f.0,"counter",b"repeat",b"meta",b"closure").is_err());
    }
    #[test]
    fn existing_symlink_destination_cannot_mutate_external_sentinel() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let f=fixture();
            let sentinel=f.0.join("sentinel");
            fs::write(&sentinel,b"unchanged").unwrap();
            symlink(&sentinel,f.0.join("counter.ll")).unwrap();
            assert!(publish(&f.0,"counter",b"attacker",b"meta",b"closure").is_err());
            assert_eq!(fs::read(sentinel).unwrap(),b"unchanged");
            assert!(fs::symlink_metadata(f.0.join("counter.incomplete")).is_err());
        }
    }
    #[test]
    fn stale_incomplete_marker_denies_restart() {
        let f=fixture();
        fs::write(f.0.join("counter.incomplete"),b"old attempt").unwrap();
        assert!(require_complete(&f.0,"counter").is_err());
        assert!(publish(&f.0,"counter",b"x",b"y",b"z").is_err());
    }
    #[test]
    fn two_compilers_cannot_hold_the_same_application_lease() {
        let f=fixture();
        let first=BuildLease::begin(&f.0,"counter").unwrap();
        assert!(require_complete(&f.0,"counter").is_err());
        let denied=BuildLease::begin(&f.0,"counter");
        assert!(denied.err().unwrap().contains("incomplete artifact publication"));
        // A failed second begin must never remove a first builder's marker.
        assert!(f.0.join("counter.incomplete").exists());
        drop(first);
        assert!(require_complete(&f.0,"counter").is_ok());
        let mut retry=BuildLease::begin(&f.0,"counter").unwrap();
        retry.publish(b"ir",b"meta",b"closure").unwrap();
        assert!(require_complete(&f.0,"counter").is_ok());
        assert_eq!(fs::read(f.0.join("counter.ll")).unwrap(),b"ir");
    }

    #[test]
    fn prepublication_error_releases_lease_without_touching_previous_generation() {
        let f=fixture();
        publish(&f.0,"counter",b"old-ir",b"old-meta",b"old-closure").unwrap();
        let mut lease=BuildLease::begin(&f.0,"counter").unwrap();
        assert!(lease.publish(b"",b"metadata",b"closure").is_err());
        drop(lease);
        assert!(require_complete(&f.0,"counter").is_ok());
        assert_eq!(fs::read(f.0.join("counter.ll")).unwrap(),b"old-ir");
        assert_eq!(fs::read(f.0.join("counter.provenance.json")).unwrap(),b"old-meta");
        assert_eq!(fs::read(f.0.join("counter.input-closure.json")).unwrap(),b"old-closure");
    }

    #[test]
    fn interruption_at_every_publication_boundary_denies_plan() {
        for phase in 0..=4 {
            let f=fixture();
            publish(&f.0,"counter",b"old-ir",b"old-meta",b"old-closure").unwrap();
            let interrupted=publish_with_fault(&f.0,"counter",
                b"new-ir",b"new-meta",b"new-closure",phase);
            assert!(interrupted.unwrap_err().contains("simulated interruption"),
                    "phase {phase}");
            assert!(require_complete(&f.0,"counter").is_err(),"phase {phase}");
            assert!(f.0.join("counter.incomplete").exists(),"phase {phase}");
            let expected=[
                if phase>=1 {&b"new-ir"[..]} else {&b"old-ir"[..]},
                if phase>=2 {&b"new-meta"[..]} else {&b"old-meta"[..]},
                if phase>=3 {&b"new-closure"[..]} else {&b"old-closure"[..]},
            ];
            for (name,want) in [
                ("counter.ll",expected[0]),
                ("counter.provenance.json",expected[1]),
                ("counter.input-closure.json",expected[2]),
            ] {
                assert_eq!(fs::read(f.0.join(name)).unwrap(),want,"{name} phase {phase}");
            }
            for entry in fs::read_dir(&f.0).unwrap() {
                let name=entry.unwrap().file_name();
                assert!(!name.to_string_lossy().contains(".axp-stage-"),
                    "temporary file leaked after interrupted phase {phase}");
            }
        }
    }

    #[test]
    fn generated_source_destination_symlink_does_not_change_external_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let f=fixture();
            let external=f.0.join("outside");
            fs::write(&external,b"unchanged").unwrap();
            let output=f.0.join("strings.atto");
            symlink(&external,&output).unwrap();
            assert!(replace_generated(&output,b"attacker").is_err());
            assert_eq!(fs::read(external).unwrap(),b"unchanged");
        }
    }


}
