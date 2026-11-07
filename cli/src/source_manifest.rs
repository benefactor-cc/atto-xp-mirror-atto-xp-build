//! Versioned, unambiguous AttoLang source manifest hashing.
//! Hashes filenames AND explicit file/byte boundaries; rejects symlink sources.
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::sha256;

pub fn digest_entries(entries: &[(String, Vec<u8>)]) -> Result<String, String> {
    if entries.is_empty() { return Err("empty AttoLang source manifest".into()); }
    // Sort borrowed entries; do not duplicate the complete source byte set
    // into another Vec just to compute a deterministic manifest digest.
    let mut ordered: Vec<_> = entries.iter().collect();
    ordered.sort_by(|left, right| left.0.cmp(&right.0));
    let mut payload = b"atto-xp-source-set-v2\0".to_vec();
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
    let mut entries = Vec::new();
    for source in sources {
        let meta = fs::symlink_metadata(source).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(format!("source is not an ordinary file: {}", source.display()));
        }
        let rel = source.strip_prefix(root).map_err(|e| e.to_string())?;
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

#[cfg(test)]
mod tests {
    use super::digest_entries;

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
