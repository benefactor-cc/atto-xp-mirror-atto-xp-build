//! Immutable content-addressed artifact generations with a single atomic selector.
//! Local integrity only: no compiler attestation, signing, hostile-root safety,
//! or cross-platform power-loss durability guarantee.
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};
use crate::sha256;

type Res<T> = Result<T, String>;
const PREFIX: &str = "atto-xp-generation-v1\n";
const MAX_IR: usize = 64 * 1024 * 1024;
const MAX_META: usize = 4096;
const MAX_CLOSURE: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Selected {
    pub id: String,
    pub pointer: PathBuf,
    pub ir: PathBuf,
    pub provenance: PathBuf,
    pub closure: PathBuf,
    pub manifest: PathBuf,
}
fn valid_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 &&
        value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64 &&
        value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn regular_or_absent(path: &Path) -> Res<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(format!("unsafe generation file mode: {}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect generation file {}: {e}", path.display())),
    }
}
fn ordinary_dir(path: &Path, create: bool) -> Res {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) => Err(format!("non-directory or symlink in generation path: {}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound && create =>
            fs::create_dir(path).map_err(|e| format!("create generation directory: {e}")),
        Err(e) => Err(format!("missing generation directory {}: {e}", path.display())),
    }
}
fn sync_dir(path: &Path) -> Res {
    #[cfg(unix)]
    File::open(path).and_then(|f| f.sync_all())
        .map_err(|e| format!("sync generation directory: {e}"))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
fn digest(app: &str, ir: &[u8], provenance: &[u8], closure: &[u8]) -> String {
    let mut framed = b"atto-xp-immutable-generation-v1\0".to_vec();
    for bytes in [app.as_bytes(), ir, provenance, closure] {
        framed.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        framed.extend_from_slice(bytes);
    }
    sha256::hex(&framed)
}
fn manifest(app: &str, id: &str, ir: &[u8], provenance: &[u8],
            closure: &[u8]) -> String {
    format!(
        "{{\n  \"schema\": \"attolang.atto-xp.immutable-generation/1\",\n  \"app\": \"{app}\",\n  \"generationSha256\": \"{id}\",\n  \"irSha256\": \"{}\",\n  \"provenanceSha256\": \"{}\",\n  \"closureSha256\": \"{}\"\n}}\n",
        sha256::hex(ir), sha256::hex(provenance), sha256::hex(closure))
}
fn paths(root: &Path, app: &str, id: &str) -> Selected {
    let dir = root.join("generations").join(app).join(id);
    Selected {
        id: id.to_owned(),
        pointer: root.join(format!("{app}.current")),
        ir: dir.join(format!("{app}.ll")),
        provenance: dir.join(format!("{app}.provenance.json")),
        closure: dir.join(format!("{app}.input-closure.json")),
        manifest: dir.join("manifest.json"),
    }
}
fn bounded(path: &Path, cap: usize) -> Res<Vec<u8>> {
    if !regular_or_absent(path)? {
        return Err(format!("missing generation input: {}", path.display()));
    }
    let bytes = fs::read(path).map_err(|e| format!("read generation input: {e}"))?;
    if bytes.is_empty() || bytes.len() > cap {
        return Err(format!("invalid generation input size: {}", path.display()));
    }
    Ok(bytes)
}
fn validate(root: &Path, app: &str, id: &str) -> Res<Selected> {
    if !valid_name(app) || !valid_digest(id) {
        return Err("invalid generation app or digest".into());
    }
    let gens = root.join("generations");
    ordinary_dir(&gens, false)?;
    ordinary_dir(&gens.join(app), false)?;
    ordinary_dir(&gens.join(app).join(id), false)?;
    let result = paths(root, app, id);
    let ir = bounded(&result.ir, MAX_IR)?;
    let provenance = bounded(&result.provenance, MAX_META)?;
    let closure = bounded(&result.closure, MAX_CLOSURE)?;
    let actual_manifest = bounded(&result.manifest, MAX_META)?;
    if digest(app, &ir, &provenance, &closure) != id ||
       manifest(app, id, &ir, &provenance, &closure).as_bytes() != actual_manifest.as_slice() {
        return Err("immutable generation digest or manifest mismatch".into());
    }
    Ok(result)
}
fn exclusive(path: &Path, data: &[u8]) -> Res {
    let mut out = OpenOptions::new().write(true).create_new(true).open(path)
        .map_err(|e| format!("reserve generation file {}: {e}", path.display()))?;
    out.write_all(data).and_then(|_| out.sync_all())
        .map_err(|e| format!("write/sync generation file: {e}"))
}

/// Never downgrade an app that has a generations directory but lost its pointer.
pub fn selected(root: &Path, app: &str) -> Res<Option<Selected>> {
    if !valid_name(app) { return Err("invalid generation app".into()); }
    ordinary_dir(root, false)?;
    let pointer = root.join(format!("{app}.current"));
    if !regular_or_absent(&pointer)? {
        let generations = root.join("generations");
        if fs::symlink_metadata(&generations).is_ok() {
            // A symlinked generation root is never a reason to admit legacy.
            ordinary_dir(&generations, false)?;
            if fs::symlink_metadata(generations.join(app)).is_ok() {
                return Err("missing generation pointer: legacy downgrade denied".into());
            }
        }
        return Ok(None);
    }
    let bytes = bounded(&pointer, 128)?;
    let text = std::str::from_utf8(&bytes).map_err(|e| format!("pointer UTF-8: {e}"))?;
    let Some(id) = text.strip_prefix(PREFIX).and_then(|x| x.strip_suffix('\n')) else {
        return Err("noncanonical generation pointer".into());
    };
    if !valid_digest(id) || text.len() != PREFIX.len() + 65 {
        return Err("unsafe generation selector".into());
    }
    validate(root, app, id).map(Some)
}

/// Called only while holding the per-app BuildLease. Creates an immutable
/// directory, syncs all four files, then switches one pointer via rename.
pub fn publish(root: &Path, app: &str, ir: &[u8], provenance: &[u8],
               closure: &[u8]) -> Res<Selected> {
    if !valid_name(app) || ir.is_empty() || ir.len() > MAX_IR ||
       provenance.is_empty() || provenance.len() > MAX_META ||
       closure.is_empty() || closure.len() > MAX_CLOSURE {
        return Err("invalid immutable generation payload".into());
    }
    ordinary_dir(root, false)?;
    let generations = root.join("generations");
    ordinary_dir(&generations, true)?;
    let app_root = generations.join(app);
    ordinary_dir(&app_root, true)?;
    let id = digest(app, ir, provenance, closure);
    let result = paths(root, app, &id);
    let destination = app_root.join(&id);
    let metadata = manifest(app, &id, ir, provenance, closure);
    match fs::symlink_metadata(&destination) {
        Ok(_) => { validate(root, app, &id)?; }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)
                .map_err(|e| format!("generation clock: {e}"))?.as_nanos();
            let temp = app_root.join(format!(".stage-{}-{now}", process::id()));
            fs::create_dir(&temp).map_err(|e| format!("reserve generation directory: {e}"))?;
            let written = (|| {
                for (name, bytes) in [
                    (format!("{app}.ll"), ir),
                    (format!("{app}.provenance.json"), provenance),
                    (format!("{app}.input-closure.json"), closure),
                    ("manifest.json".to_string(), metadata.as_bytes()),
                ] {
                    exclusive(&temp.join(name), bytes)?;
                }
                sync_dir(&temp)?;
                fs::rename(&temp, &destination)
                    .map_err(|e| format!("finalize immutable generation: {e}"))?;
                sync_dir(&app_root)
            })();
            if written.is_err() { let _ = fs::remove_dir_all(&temp); }
            written?;
        }
        Err(e) => return Err(format!("inspect generation ID: {e}")),
    }
    validate(root, app, &id)?;
    regular_or_absent(&result.pointer)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|e| format!("selector clock: {e}"))?.as_nanos();
    let temp = root.join(format!(".{app}.selector-{}-{now}", process::id()));
    exclusive(&temp, format!("{PREFIX}{id}\n").as_bytes())?;
    let moved = fs::rename(&temp, &result.pointer)
        .map_err(|e| format!("atomically select generation: {e}"));
    if moved.is_err() { let _ = fs::remove_file(&temp); }
    moved?;
    sync_dir(root)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Tmp(PathBuf);
    impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn sandbox() -> Tmp {
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("axp-generation-{}-{time}-{}",
            process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&root).unwrap(); Tmp(root)
    }
    #[test]
    fn pointer_flip_keeps_old_generation_intact() {
        let f = sandbox();
        let old = publish(&f.0, "counter", b"old", b"p", b"c").unwrap();
        let new = publish(&f.0, "counter", b"new", b"p", b"c").unwrap();
        assert_ne!(old.id, new.id);
        assert_eq!(fs::read(&old.ir).unwrap(), b"old");
        assert_eq!(fs::read(&new.ir).unwrap(), b"new");
        assert_eq!(selected(&f.0, "counter").unwrap().unwrap().id, new.id);
    }
    #[test]
    fn repeated_identical_build_reuses_content_addressed_generation() {
        let f = sandbox();
        let a = publish(&f.0, "counter", b"i", b"p", b"c").unwrap();
        let b = publish(&f.0, "counter", b"i", b"p", b"c").unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(fs::read(a.manifest).unwrap(), fs::read(b.manifest).unwrap());
    }
    #[test]
    fn pointer_delete_or_corruption_never_downgrades() {
        let f = sandbox();
        let a = publish(&f.0, "counter", b"i", b"p", b"c").unwrap();
        fs::write(&a.pointer, b"../evil").unwrap();
        assert!(selected(&f.0, "counter").is_err());
        fs::remove_file(&a.pointer).unwrap();
        assert!(selected(&f.0, "counter").is_err());
    }
    #[test]
    fn tampered_generation_and_manifest_are_denied() {
        let f = sandbox();
        let a = publish(&f.0, "counter", b"i", b"p", b"c").unwrap();
        fs::write(&a.ir, b"changed").unwrap();
        assert!(selected(&f.0, "counter").is_err());
        let b = publish(&f.0, "counter", b"i2", b"p", b"c").unwrap();
        fs::write(&b.manifest, b"{}\n").unwrap();
        assert!(selected(&f.0, "counter").is_err());
    }
    #[cfg(unix)]
    #[test]
    fn symlinked_pointer_and_generation_dir_fail_closed() {
        use std::os::unix::fs::symlink;
        let f = sandbox();
        let a = publish(&f.0, "counter", b"i", b"p", b"c").unwrap();
        let pointer = fs::read(&a.pointer).unwrap();
        fs::remove_file(&a.pointer).unwrap();
        let external = f.0.join("external");
        fs::write(&external, &pointer).unwrap();
        symlink(&external, &a.pointer).unwrap();
        assert!(selected(&f.0, "counter").is_err());
        fs::remove_file(&a.pointer).unwrap();
        fs::write(&a.pointer, pointer).unwrap();
        let dir = a.ir.parent().unwrap();
        let elsewhere = f.0.join("elsewhere");
        fs::rename(dir, &elsewhere).unwrap();
        symlink(&elsewhere, dir).unwrap();
        assert!(selected(&f.0, "counter").is_err());
    }
    #[test]
    fn abandoned_unselected_stage_never_changes_active_generation() {
        let f = sandbox();
        let a = publish(&f.0, "counter", b"old", b"meta", b"closure").unwrap();
        let previous_pointer = fs::read(&a.pointer).unwrap();
        let stage = f.0.join("generations/counter/.stage-abandoned");
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("counter.ll"), b"unvalidated-new-ir").unwrap();
        let active = selected(&f.0, "counter").unwrap().unwrap();
        assert_eq!(active.id, a.id);
        assert_eq!(fs::read(a.pointer).unwrap(), previous_pointer);
        assert_eq!(fs::read(active.ir).unwrap(), b"old");
    }
    #[cfg(unix)]
    #[test]
    fn symlinked_generation_root_cannot_enable_legacy_downgrade() {
        use std::os::unix::fs::symlink;
        let f = sandbox();
        let outside = f.0.join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, f.0.join("generations")).unwrap();
        assert!(selected(&f.0, "counter").is_err());
    }

}
