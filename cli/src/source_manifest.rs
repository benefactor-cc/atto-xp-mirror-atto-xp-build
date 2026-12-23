//! Versioned, unambiguous AttoLang source manifest hashing.
//! Hashes filenames AND explicit file/byte boundaries; rejects symlink sources.
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::collections::BTreeSet;

use crate::sha256;

pub const SOURCE_SET_V2_TAG: &[u8] = b"atto-xp-source-set-v2\0";
pub const SOURCE_GRAPH_V3_TAG: &[u8] = b"atto-xp-source-graph-v3\0";

pub fn digest_entries(entries: &[(String, Vec<u8>)]) -> Result<String, String> {
    digest_entries_tagged(entries, SOURCE_GRAPH_V3_TAG)
}

pub fn digest_entries_tagged(entries: &[(String, Vec<u8>)], tag: &[u8]) -> Result<String, String> {
    if entries.is_empty() { return Err("empty AttoLang source manifest".into()); }
    // Sort borrowed entries; do not duplicate the complete source byte set
    // into another Vec just to compute a deterministic manifest digest.
    let mut ordered: Vec<_> = entries.iter().collect();
    ordered.sort_by(|left, right| left.0.cmp(&right.0));
    let mut payload = tag.to_vec();
    payload.extend_from_slice(&(ordered.len() as u64).to_le_bytes());
    let mut prev: Option<&str> = None;
    for (path, content) in &ordered {
        if !crate::vendor_policy::safe_relative_file(path) ||
            prev == Some(path.as_str()) {
            return Err(format!("invalid or duplicate AttoLang source: {path}"));
        }
        prev = Some(path);
        payload.extend_from_slice(&(path.len() as u64).to_le_bytes());
        payload.extend_from_slice(path.as_bytes());
        payload.extend_from_slice(&(content.len() as u64).to_le_bytes());
        payload.extend_from_slice(content);
    }
    Ok(sha256::hex(&payload))
}

pub fn digest_files(root: &Path, sources: &[PathBuf]) -> Result<String, String> {
    // source_closure returns canonical paths. macOS, for example, maps /var
    // to /private/var; compare against the same canonical workspace identity.
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for source in sources {
        let meta = fs::symlink_metadata(source).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(format!("source is not an ordinary file: {}", source.display()));
        }
        let rel = source.strip_prefix(&root).map_err(|e| e.to_string())?;
        let mut parts = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(c) =>
                    parts.push(c.to_str().ok_or("non-UTF8 source filename")?.to_string()),
                _ => return Err(format!("invalid source component: {}", rel.display()))
            }
        }
        let data = fs::read(source).map_err(|e| e.to_string())?;
        entries.push((parts.join("/"), data));
    }
    digest_entries(&entries)
}


/* Follow every static module import that can influence the compiler.
 * Files outside apps/<name>, including vendored UI modules, are part of the
 * source fingerprint. Unknown/dynamic import syntax fails closed.
 */
fn import_literal(line: &str) -> Result<Option<&str>, String> {
    let trimmed = line.split("//").next().unwrap_or("").trim();
    // A tokenizer can accept tabs or other spacing as an import delimiter.
    // Reject such near-misses instead of silently omitting an imported module
    // from the compiler source-graph fingerprint.
    let starts_import = trimmed.strip_prefix("import")
        .is_some_and(|tail| tail.chars().next().is_some_and(char::is_whitespace));
    if !starts_import {
        if trimmed.contains(" import module ") || trimmed.contains(";import module ") {
            return Err("embedded import must be on its own canonical line".into());
        }
        return Ok(None);
    }
    let rest = trimmed.strip_prefix("import module ")
        .ok_or("unsupported import declaration")?;
    let (alias, suffix) = rest.split_once(" from ")
        .ok_or("import lacks static from clause")?;
    if alias.is_empty() || !alias.bytes().all(|b|
        b.is_ascii_alphanumeric() || b == b'_') {
        return Err("invalid import module identifier".into());
    }
    let quoted = suffix.strip_prefix('"').ok_or("import path must be quoted")?;
    let (raw, tail) = quoted.split_once('"').ok_or("unterminated import path")?;
    if raw.is_empty() || tail.trim() != ";" || raw.contains('\\') {
        return Err("noncanonical import path".into());
    }
    Ok(Some(raw))
}

fn resolve_import(root: &Path, source: &Path, raw: &str) -> Result<PathBuf, String> {
    let (mut target, rel) = if let Some(s) = raw.strip_prefix('+') {
        (root.to_path_buf(), s.trim_start_matches('/'))
    } else if raw.starts_with("./") || raw.starts_with("../") {
        (source.parent().ok_or("source has no parent")?.to_path_buf(), raw)
    } else {
        return Err(format!("import must be relative or root-prefixed: {raw}"));
    };
    for component in Path::new(rel).components() {
        match component {
            Component::CurDir => {},
            Component::ParentDir => {
                if !target.pop() || !target.starts_with(root) {
                    return Err("import escapes source workspace".into());
                }
            },
            Component::Normal(name) => target.push(name),
            _ => return Err("noncanonical import component".into())
        }
    }
    if target.extension().is_none() { target.set_extension("atto"); }
    if target.extension().is_none_or(|x| x != "atto") || !target.starts_with(root) {
        return Err("import must resolve to an in-workspace .atto file".into());
    }
    let rel = target.strip_prefix(root).map_err(|e| e.to_string())?;
    let relative = rel.to_str().ok_or("non-UTF8 imported filename")?
        .replace(std::path::MAIN_SEPARATOR, "/");
    crate::vendor_policy::reject_symlink_components(root, &relative)?;
    if fs::canonicalize(&target).map_err(|e| e.to_string())? != target {
        return Err("import changes identity during path resolution".into());
    }
    let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("import is not an ordinary source file".into());
    }
    Ok(target)
}

pub fn source_closure(root: &Path, initial: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    if initial.is_empty() { return Err("no guest source files".into()); }
    let mut pending = initial.to_vec();
    let mut visited = BTreeSet::new();
    while let Some(candidate) = pending.pop() {
        if visited.len() >= 256 { return Err("guest source graph quota".into()); }
        let source = fs::canonicalize(&candidate).map_err(|e| e.to_string())?;
        if !source.starts_with(&root) { return Err("source escapes workspace".into()); }
        let rel = source.strip_prefix(&root).map_err(|e| e.to_string())?;
        let relative = rel.to_str().ok_or("non-UTF8 source path")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        crate::vendor_policy::reject_symlink_components(&root, &relative)?;
        if !visited.insert(source.clone()) { continue; }
        let body = fs::read_to_string(&source).map_err(|e| e.to_string())?;
        for line in body.lines() {
            if let Some(raw) = import_literal(line)? {
                pending.push(resolve_import(&root, &source, raw)?);
            }
        }
    }
    Ok(visited.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::digest_entries;

    #[test]
    fn imported_ui_module_changes_source_graph_digest_and_escape_is_rejected() {
        use super::{digest_files, source_closure};
        use std::time::{SystemTime, UNIX_EPOCH};
        let id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("attoxp-source-v3-{}-{id}",
            std::process::id()));
        let app = root.join("apps/counter");
        let ui = root.join("vendor/ui");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&ui).unwrap();
        let main = app.join("main.atto");
        let shared = ui.join("ui.atto");
        std::fs::write(&main,
            "import module ui from \"../../vendor/ui/ui\";\npub fnc main(): int { return 42; }\n").unwrap();
        std::fs::write(&shared, "pub fnc column(): int { return 1; }\n").unwrap();
        let sources = source_closure(&root, std::slice::from_ref(&main)).unwrap();
        assert_eq!(sources.len(), 2);
        let before = digest_files(&root, &sources).unwrap();
        std::fs::write(&shared, "pub fnc column(): int { return 2; }\n").unwrap();
        let after = digest_files(&root, &sources).unwrap();
        assert_ne!(before, after);
        std::fs::write(&main, "import module evil from \"../../../outside\";\n").unwrap();
        assert!(source_closure(&root, &[main.clone()]).is_err());
        std::fs::write(&main, "import module ui from \"../../vendor/ui/ui\";\n").unwrap();
        std::fs::remove_file(&shared).unwrap();
        assert!(source_closure(&root, &[main]).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn workspace_symlink_alias_has_same_canonical_source_digest() {
        use super::{digest_files, source_closure};
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};
        let tick = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let temp = std::env::temp_dir().join(format!("attoxp-canonical-root-{}-{tick}", std::process::id()));
        let real = temp.join("workspace");
        let app = real.join("apps/counter");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("main.atto"), b"pub fnc answer(): int { return 42; }\n").unwrap();
        let alias = temp.join("alias");
        symlink(&real, &alias).unwrap();
        let initial = [alias.join("apps/counter/main.atto")];
        let closed = source_closure(&alias, &initial).unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(digest_files(&alias, &closed).unwrap(),
                   digest_files(&real, &closed).unwrap());
        std::fs::remove_file(alias).unwrap();
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn unusual_import_delimiters_and_embedded_imports_fail_closed() {
        use super::import_literal;
        assert!(import_literal("import\tmodule ui from \"./ui\";").is_err());
        assert!(import_literal("import \tmodule ui from \"./ui\";").is_err());
        assert!(import_literal("pub fnc m(): int { return 1; } import module ui from \"./ui\";").is_err());
        assert!(import_literal("pub fnc m(): int { return 1; };import module ui from \"./ui\";").is_err());
        assert!(import_literal("// import module ignored from \"./ui\";").unwrap().is_none());
        assert_eq!(import_literal("import module ui from \"./ui\";").unwrap(), Some("./ui"));
    }

    #[test]
    fn old_unframed_concatenation_collision_is_now_distinguished() {
        // Both formerly hashed the raw concatenation "abc".
        let a = vec![("a.atto".into(), b"ab".to_vec()),("b.atto".into(), b"c".to_vec())];
        let b = vec![("a.atto".into(), b"a".to_vec()),("b.atto".into(), b"bc".to_vec())];
        assert_ne!(digest_entries(&a).unwrap(),digest_entries(&b).unwrap());
    }
    #[test]
    fn renames_alter_digest_even_if_source_bytes_are_identical() {
        let a = vec![("a.atto".into(), b"same".to_vec())];
        let b = vec![("b.atto".into(), b"same".to_vec())];
        assert_ne!(digest_entries(&a).unwrap(),digest_entries(&b).unwrap());
    }
    #[test]
    fn canonical_order_is_independent_of_enumeration_order() {
        let a = vec![("a.atto".into(), b"1".to_vec()),("z.atto".into(), b"2".to_vec())];
        let b = vec![a[1].clone(),a[0].clone()];
        assert_eq!(digest_entries(&a).unwrap(),digest_entries(&b).unwrap());
    }
    #[test]
    fn duplicate_and_empty_sources_fail_closed() {
        assert!(digest_entries(&[]).is_err());
        assert!(digest_entries(&[("a.atto".into(),b"1".to_vec()),
            ("a.atto".into(),b"2".to_vec())]).is_err());
        assert!(digest_entries(&[("../evil.atto".into(),b"1".to_vec())]).is_err());
    }
}
