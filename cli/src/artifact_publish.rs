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

fn publish_with_fault(root: &Path, name: &str, ir: &[u8], provenance: &[u8],
               closure: &[u8], fail_after_first: bool) -> Res {
    if !valid_name(name) {
        return Err("invalid artifact name".into());
    }
    if ir.is_empty() || ir.len() > 64 * 1024 * 1024 ||
       provenance.is_empty() || provenance.len() > 4096 ||
       closure.is_empty() || closure.len() > 4 * 1024 * 1024 {
        return Err("empty or oversized artifact payload".into());
    }
    let root = ensure_output_dir(root)?;
    require_complete(&root, name)?;

    let destination = [
        root.join(format!("{name}.ll")),
        root.join(format!("{name}.provenance.json")),
        root.join(format!("{name}.input-closure.json")),
    ];
    for path in &destination { check_regular_or_missing(path)?; }

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|e| format!("artifact clock: {e}"))?.as_nanos();
    let mut stages = Staging { names: Vec::new() };
    let pending = [
        stage(&root, name, "ir", ir, nonce, 0, &mut stages)?,
        stage(&root, name, "provenance", provenance, nonce, 1, &mut stages)?,
        stage(&root, name, "closure", closure, nonce, 2, &mut stages)?,
    ];
    let barrier = root.join(format!("{name}.incomplete"));
    let mut marker = OpenOptions::new().write(true).create_new(true).open(&barrier)
        .map_err(|e| format!("artifact publication lock exists or cannot be created: {e}"))?;
    marker.write_all(b"ATTOXP_PUBLICATION_INCOMPLETE\n")
        .and_then(|_| marker.sync_all())
        .map_err(|e| format!("durable publication marker failed: {e}"))?;
    marker.sync_all().map_err(|e| format!("durable publication marker failed: {e}"))?;
    drop(marker);
    sync_dir(&root)?;

    // Once the marker exists, NEVER erase it on an error. A failed rename,
    // crash, or power loss must fail the subsequent plan until manual audit.
    for (index, (src, dst)) in pending.iter().zip(&destination).enumerate() {
        check_regular_or_missing(dst)?;
        fs::rename(src, dst).map_err(|e|
            format!("artifact rename failed; incomplete marker retained: {e}"))?;
        if fail_after_first && index == 0 {
            return Err("simulated interruption after first file rename".into());
        }
    }
    sync_dir(&root)?;
    fs::remove_file(&barrier)
        .map_err(|e| format!("cannot finalize artifact publication: {e}"))?;
    sync_dir(&root)?;
    Ok(())
}

pub fn publish(root: &Path, name: &str, ir: &[u8], provenance: &[u8],
               closure: &[u8]) -> Res {
    publish_with_fault(root, name, ir, provenance, closure, false)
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
        let failed=publish_with_fault(&f.0,"counter",b"new",b"new-metadata",b"new-closure",true);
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
}
