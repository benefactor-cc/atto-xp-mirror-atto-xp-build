//! Fail-closed validation of the canonical provenance /2 emitted by `axp compile`.
//! Not a compiler artifact attestation or a signature verification.
//! Keep this parser dependency-free and reject any unrecognized formatting/fields.
#[derive(Debug)]
pub struct ProvenanceV2 {
    pub source_sha256: String,
    pub compiler_source_commit: String,
    pub compiler_binary_sha256: String,
}

fn field<'a>(line: &'a str, key: &str, comma: bool) -> Result<&'a str, String> {
    let prefix = format!("  \"{key}\": \"");
    let suffix = if comma { "\"," } else { "\"" };
    if !line.starts_with(&prefix) || !line.ends_with(suffix) {
        return Err(format!("noncanonical provenance field {key}"));
    }
    let value = &line[prefix.len()..line.len() - suffix.len()];
    if value.is_empty() || !value.is_ascii() ||
       value.bytes().any(|byte| byte < 0x21 || byte == b'\"' || byte == b'\\') {
        return Err(format!("invalid provenance value for {key}"));
    }
    Ok(value)
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Bind local immutable source-set and linked IR digests to provenance /2.
/// Strict wire formatting is deliberate: this only accepts `axp compile`'s
/// canonical eight-field JSON, never legacy /1, duplicate keys or hidden fields.
pub fn inspect(
    raw: &str,
    expected_app: &str,
    computed_source_sha256: &str,
    computed_ir_sha256: &str,
) -> Result<ProvenanceV2, String> {
    if raw.is_empty() || raw.len() > 4096 || raw.bytes().any(|b| b == b'\r' || b == 0) {
        return Err("invalid provenance bytes".into());
    }
    let lines: Vec<_> = raw.split_terminator('\n').collect();
    if lines.len() != 10 || lines[0] != "{" || lines[9] != "}" {
        return Err("provenance is not canonical /2 JSON".into());
    }
    let schema = field(lines[1], "schema", true)?;
    let app = field(lines[2], "app", true)?;
    let backend = field(lines[3], "compilerBackend", true)?;
    let commit = field(lines[4], "compilerSourceCommit", true)?;
    let binary = field(lines[5], "compilerBinarySha256", true)?;
    let hash_format = field(lines[6], "sourceHashFormat", true)?;
    let source = field(lines[7], "sourceSha256", true)?;
    let ir = field(lines[8], "irSha256", false)?;
    if schema != "attolang.atto-xp.guest-provenance/2" ||
       hash_format != "atto-xp-source-set-v2" || backend != "llvm" {
        return Err("legacy, unreviewed or ambiguous provenance version".into());
    }
    if app.len() > 128 || !app.bytes().all(|b|
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') ||
       app != expected_app {
        return Err("provenance app identity mismatch".into());
    }
    if !hex(commit, 40) || !hex(binary, 64) ||
       !hex(source, 64) || !hex(ir, 64) {
        return Err("invalid provenance digest identity".into());
    }
    if source != computed_source_sha256 || ir != computed_ir_sha256 {
        return Err("provenance does not match local source-set and IR bytes".into());
    }
    Ok(ProvenanceV2 {
        source_sha256: source.into(),
        compiler_source_commit: commit.into(),
        compiler_binary_sha256: binary.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const IR: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn valid() -> String {
        format!("{{\n  \"schema\": \"attolang.atto-xp.guest-provenance/2\",\n  \"app\": \"counter\",\n  \"compilerBackend\": \"llvm\",\n  \"compilerSourceCommit\": \"{COMMIT}\",\n  \"compilerBinarySha256\": \"{HASH}\",\n  \"sourceHashFormat\": \"atto-xp-source-set-v2\",\n  \"sourceSha256\": \"{HASH}\",\n  \"irSha256\": \"{IR}\"\n}}\n")
    }

    #[test]
    fn canonical_v2_plan_inputs_remain_review_required() {
        let result = inspect(&valid(), "counter", HASH, IR).unwrap();
        assert_eq!(result.source_sha256, HASH);
        assert_eq!(result.compiler_source_commit, COMMIT);
        assert_eq!(result.compiler_binary_sha256, HASH);
    }

    #[test]
    fn legacy_v1_and_ambiguous_source_hashes_are_denied() {
        for old in [
            valid().replace("guest-provenance/2", "guest-provenance/1"),
            valid().replace("atto-xp-source-set-v2", "raw-concatenation"),
            valid().replace("sourceHashFormat", "sourceSha256"),
            valid().replace("sourceSha256", "unexpectedField"),
        ] {
            assert!(inspect(&old, "counter", HASH, IR).is_err());
        }
    }

    #[test]
    fn forged_fields_and_noncanonical_json_are_denied() {
        let original = valid();
        for forged in [
            original.replace("\"app\": \"counter\"", "\"app\": \"navigation\""),
            original.replace("\"app\": \"counter\"", "\"app\": \"counter\\nother\""),
            original.replace("  \"schema\":", "  \"extra\": \"fake\",\n  \"schema\":"),
            original.replace("  \"schema\":", "  \"schema\": \"fake\",\n  \"schema\":"),
            original.replace("\"app\": \"counter\",", "\"app\": \"counter\", \"schema\": \"fake\","),
            original.replace("\"compilerBackend\": \"llvm\"", "\"compilerBackend\": \"fake\""),
            original.replace("\"irSha256\"", "\"sourceSha256\""),
            original.replace("\n", "\r\n"),
            original.replace("aaaaaaaa", "AAAAAAAA"),
            original.replace("bbbbbbbb", "BBBBBBBB"),
        ] {
            assert!(inspect(&forged, "counter", HASH, IR).is_err(), "forgery was admitted: {forged}");
        }
    }

    #[test]
    fn mismatched_local_source_and_ir_digests_are_denied() {
        assert!(inspect(&valid(), "counter", IR, IR).is_err());
        assert!(inspect(&valid(), "counter", HASH, HASH).is_err());
        assert!(inspect(&valid(), "navigation", HASH, IR).is_err());
    }
}
