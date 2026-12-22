//! Export and verify Git blob manifests for private, token-free CI mirrors.
//!
//! Rust port of `tools/mirror_guard.py` (Rust-over-Python test policy).
//! Dependency-free: `rustc --edition=2021 tools/mirror_guard.rs -o mirror_guard`
//!
//! Examples:
//!   mirror_guard export --path native/attoxp_app.c > source-blobs.json
//!   mirror_guard verify source-blobs.json --expected-sha256 HEX
//!   mirror_guard self-test
//!
//! The trusted operator must supply the manifest SHA-256 out of band. A
//! manifest copied from the untrusted carrier without a trusted hash proves
//! nothing. Verification covers the listed files only, not CI execution,
//! releases, or devices. Descriptor-relative no-symlink file reads require
//! POSIX openat-style support; unsupported platforms fail closed. A hostile
//! process may still mutate files after verification, so the test/build step
//! must use an immutable tree or repeat checks.
use std::collections::BTreeMap;
use std::env;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

type Res<T> = Result<T, String>;

fn fail<T>(msg: impl Into<String>) -> Res<T> {
    Err(msg.into())
}

// ---------------------------------------------------------------- SHA-256
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
impl Sha256 {
    fn new() -> Self {
        Self {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; 64], buflen: 0, total: 0,
        }
    }
    fn block(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        self.state = [
            self.state[0].wrapping_add(a), self.state[1].wrapping_add(b), self.state[2].wrapping_add(c),
            self.state[3].wrapping_add(d), self.state[4].wrapping_add(e), self.state[5].wrapping_add(f),
            self.state[6].wrapping_add(g), self.state[7].wrapping_add(h),
        ];
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let need = 64 - self.buflen;
            let take = need.min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let block = self.buf;
                self.block(&block);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.block(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finalize(mut self) -> [u8; 32] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 {
            self.update(&[0]);
        }
        // update() above advanced total; restore length field from bitlen.
        let mut lenbuf = [0u8; 8];
        lenbuf.copy_from_slice(&bitlen.to_be_bytes());
        // Feed length bytes directly without touching total.
        let mut i = 0;
        while i < 8 {
            if self.buflen == 64 {
                let block = self.buf;
                self.block(&block);
                self.buflen = 0;
            }
            self.buf[self.buflen] = lenbuf[i];
            self.buflen += 1;
            i += 1;
        }
        let block = self.buf;
        self.block(&block);
        let mut out = [0u8; 32];
        for (j, word) in self.state.iter().enumerate() {
            out[j * 4..j * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[allow(dead_code)]
fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

// ------------------------------------------------------------------- SHA-1
struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}
impl Sha1 {
    fn new() -> Self {
        Self { state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], buf: [0; 64], buflen: 0, total: 0 }
    }
    fn block(&mut self, block: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d; d = c; c = b.rotate_left(30); b = a; a = tmp;
        }
        self.state = [
            self.state[0].wrapping_add(a), self.state[1].wrapping_add(b), self.state[2].wrapping_add(c),
            self.state[3].wrapping_add(d), self.state[4].wrapping_add(e),
        ];
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let need = 64 - self.buflen;
            let take = need.min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let block = self.buf;
                self.block(&block);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.block(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finalize(mut self) -> [u8; 20] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 {
            self.update(&[0]);
        }
        let mut lenbuf = [0u8; 8];
        lenbuf.copy_from_slice(&bitlen.to_be_bytes());
        let mut i = 0;
        while i < 8 {
            if self.buflen == 64 {
                let block = self.buf;
                self.block(&block);
                self.buflen = 0;
            }
            self.buf[self.buflen] = lenbuf[i];
            self.buflen += 1;
            i += 1;
        }
        let block = self.buf;
        self.block(&block);
        let mut out = [0u8; 20];
        for (j, word) in self.state.iter().enumerate() {
            out[j * 4..j * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}
#[allow(dead_code)]
fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    hex(&h.finalize())
}

// -------------------------------------------------------------------- JSON
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}
impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn keys(&self) -> Option<Vec<&str>> {
        match self {
            Json::Obj(pairs) => Some(pairs.iter().map(|(k, _)| k.as_str()).collect()),
            _ => None,
        }
    }
}
struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn parse_value(&mut self) -> Res<Json> {
        self.ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => {
                self.lit("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.lit("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.lit("null")?;
                Ok(Json::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => fail("invalid JSON value"),
        }
    }
    fn lit(&mut self, s: &str) -> Res<()> {
        if self.bytes[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            Ok(())
        } else {
            fail("invalid JSON literal")
        }
    }
    fn parse_number(&mut self) -> Res<Json> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid JSON number")?;
        if is_float {
            text.parse::<f64>().map(Json::Float).map_err(|_| "invalid JSON number".to_string())
        } else {
            text.parse::<i64>().map(Json::Int).map_err(|_| "invalid JSON number".to_string())
        }
    }
    fn parse_string(&mut self) -> Res<String> {
        if self.peek() != Some(b'"') {
            return fail("expected JSON string");
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return fail("unterminated JSON string"),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"') => { out.push('"'); self.pos += 1; }
                        Some(b'\\') => { out.push('\\'); self.pos += 1; }
                        Some(b'/') => { out.push('/'); self.pos += 1; }
                        Some(b'b') => { out.push('\u{8}'); self.pos += 1; }
                        Some(b'f') => { out.push('\u{c}'); self.pos += 1; }
                        Some(b'n') => { out.push('\n'); self.pos += 1; }
                        Some(b'r') => { out.push('\r'); self.pos += 1; }
                        Some(b't') => { out.push('\t'); self.pos += 1; }
                        Some(b'u') => {
                            self.pos += 1;
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: expect \uXXXX low surrogate.
                                if self.peek() == Some(b'\\') && self.bytes.get(self.pos + 1) == Some(&b'u') {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let combined = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(combined).ok_or("invalid surrogate pair")?);
                                    } else {
                                        return fail("invalid surrogate pair");
                                    }
                                } else {
                                    return fail("unpaired surrogate");
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return fail("unpaired surrogate");
                            } else {
                                out.push(char::from_u32(cp).ok_or("invalid unicode escape")?);
                            }
                        }
                        _ => return fail("invalid JSON escape"),
                    }
                }
                Some(b) if b < 0x20 => return fail("control character in JSON string"),
                Some(_) => {
                    // Copy one UTF-8 sequence.
                    let start = self.pos;
                    let b = self.bytes[self.pos];
                    let len = if b < 0x80 { 1 } else if b >= 0xF0 { 4 } else if b >= 0xE0 { 3 } else { 2 };
                    self.pos += len;
                    out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid UTF-8 in JSON")?);
                }
            }
        }
    }
    fn parse_hex4(&mut self) -> Res<u32> {
        if self.pos + 4 > self.bytes.len() {
            return fail("truncated unicode escape");
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| "invalid unicode escape")?;
        let v = u32::from_str_radix(text, 16).map_err(|_| "invalid unicode escape")?;
        self.pos += 4;
        Ok(v)
    }
    fn parse_arr(&mut self) -> Res<Json> {
        self.pos += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return fail("expected ',' or ']' in array"),
            }
        }
    }
    fn parse_obj(&mut self) -> Res<Json> {
        self.pos += 1;
        let mut pairs: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.ws();
            let key = self.parse_string()?;
            if pairs.iter().any(|(k, _)| *k == key) {
                return fail(format!("duplicate JSON member: {key}"));
            }
            self.ws();
            if self.peek() != Some(b':') {
                return fail("expected ':' in object");
            }
            self.pos += 1;
            let value = self.parse_value()?;
            pairs.push((key, value));
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return fail("expected ',' or '}' in object"),
            }
        }
    }
}
fn parse_json(data: &[u8]) -> Res<Json> {
    let mut p = Parser { bytes: data, pos: 0 };
    let v = p.parse_value()?;
    p.ws();
    if p.pos != p.bytes.len() {
        return fail("trailing data after JSON value");
    }
    Ok(v)
}
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// -------------------------------------------------------------------- git
fn git(root: &Path, args: &[&str]) -> Res<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("git failed: {e}"))?;
    if !output.status.success() {
        return fail(format!("git {} failed", args.join(" ")));
    }
    Ok(output.stdout)
}
fn root_dir() -> Res<PathBuf> {
    let out = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    let text = String::from_utf8(out).map_err(|_| "git rev-parse returned non-UTF-8".to_string())?;
    Ok(PathBuf::from(text.trim()))
}
fn validate_path(value: &str) -> Res<&str> {
    if value.is_empty() || value.contains('\\') || value.contains('\0') {
        return fail("invalid path");
    }
    if value.starts_with('/') || value.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
        return fail("unsafe relative path");
    }
    Ok(value)
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    path: String,
    mode: String,
    oid: String,
}
fn tracked_files(root: &Path) -> Res<BTreeMap<String, Entry>> {
    let records = git(root, &["ls-tree", "-rz", "HEAD"])?;
    let mut result = BTreeMap::new();
    for record in records.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let tab = record.iter().position(|b| *b == b'\t').ok_or("malformed ls-tree record")?;
        let header = std::str::from_utf8(&record[..tab]).map_err(|_| "malformed ls-tree header")?;
        let mut parts = header.split(' ');
        let mode = parts.next().ok_or("malformed ls-tree header")?;
        let kind = parts.next().ok_or("malformed ls-tree header")?;
        let oid = parts.next().ok_or("malformed ls-tree header")?;
        let name = String::from_utf8(record[tab + 1..].to_vec()).map_err(|_| "non-UTF-8 tracked path")?;
        validate_path(&name)?;
        if kind != "blob" || !matches!(mode, "100644" | "100755") {
            return fail(format!("symlink/submodule/unsupported entry: {name}"));
        }
        result.insert(name.clone(), Entry { path: name, mode: mode.to_string(), oid: oid.to_string() });
    }
    Ok(result)
}
fn object_format(root: &Path) -> Res<String> {
    let out = git(root, &["rev-parse", "--show-object-format"])?;
    let value = String::from_utf8(out).map_err(|_| "non-UTF-8 object format")?.trim().to_string();
    if !matches!(value.as_str(), "sha1" | "sha256") {
        return fail("unsupported Git object format");
    }
    Ok(value)
}
fn export_manifest(root: &Path, paths: &[String]) -> Res<(String, Vec<Entry>)> {
    let source = tracked_files(root)?;
    if paths.len() != paths.iter().collect::<std::collections::HashSet<_>>().len() {
        return fail("duplicate --path selection");
    }
    let mut names: Vec<String> = if paths.is_empty() {
        source.keys().cloned().collect()
    } else {
        paths.to_vec()
    };
    names.sort();
    if names.is_empty() {
        return fail("no tracked files to export");
    }
    let mut files = Vec::new();
    for name in &names {
        validate_path(name)?;
        let entry = source.get(name).ok_or_else(|| format!("path is not a tracked regular blob: {name}"))?;
        files.push(entry.clone());
    }
    Ok((object_format(root)?, files))
}
fn manifest_json(algo: &str, files: &[Entry]) -> String {
    let mut out = String::from("{\"files\":[");
    for (i, f) in files.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"mode\":{},\"oid\":{},\"path\":{}}}",
            json_escape(&f.mode),
            json_escape(&f.oid),
            json_escape(&f.path)
        ));
    }
    out.push_str(&format!("],\"object_format\":{},\"version\":1}}", json_escape(algo)));
    out
}

// ------------------------------------------------------- no-follow reads
#[cfg(unix)]
const O_RDONLY: i32 = 0;
#[cfg(target_os = "linux")]
const O_DIRECTORY: i32 = 0o200000;
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0o2000000;
#[cfg(target_os = "macos")]
const O_DIRECTORY: i32 = 0o4000000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0o400;
#[cfg(target_os = "macos")]
const O_CLOEXEC: i32 = 0o100000000;
#[cfg(unix)]
const AT_FDCWD: i32 = -100;

#[cfg(unix)]
extern "C" {
    fn openat(dirfd: i32, pathname: *const std::os::raw::c_char, flags: i32, ...) -> i32;
}
#[cfg(unix)]
fn openat_fd(dirfd: i32, path: &CStr, flags: i32) -> Res<File> {
    let fd = unsafe { openat(dirfd, path.as_ptr(), flags, 0o644) };
    if fd < 0 {
        return fail(format!("openat failed: {}", io::Error::last_os_error()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
#[cfg(unix)]
fn open_regular_no_follow(root: &Path, rel: &str) -> Res<File> {
    let dir_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    let file_flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    let root_cstr = CString::new(root.as_os_str().as_bytes()).map_err(|_| "invalid root path")?;
    let mut dir = openat_fd(AT_FDCWD, &root_cstr, dir_flags)?;
    let parts: Vec<&str> = rel.split('/').collect();
    for component in &parts[..parts.len().saturating_sub(1)] {
        let cstr = CString::new(*component).map_err(|_| "invalid path component")?;
        let next = openat_fd(dir.as_raw_fd(), &cstr, dir_flags)?;
        dir = next;
    }
    let leaf = CString::new(parts[parts.len() - 1]).map_err(|_| "invalid path component")?;
    let opened = openat_fd(dir.as_raw_fd(), &leaf, file_flags)?;
    drop(dir);
    let meta = opened.metadata().map_err(|e| format!("cannot stat {rel}: {e}"))?;
    if !meta.is_file() {
        return fail(format!("not an ordinary regular file: {rel}"));
    }
    Ok(opened)
}
#[cfg(not(unix))]
fn open_regular_no_follow(_root: &Path, _rel: &str) -> Res<File> {
    fail("atomic no-symlink admission unsupported on this OS")
}

fn disk_blob_oid(root: &Path, rel: &str, algo: &str) -> Res<String> {
    validate_path(rel)?;
    let mut file = open_regular_no_follow(root, rel)?;
    let before = file.metadata().map_err(|e| format!("cannot stat {rel}: {e}"))?;
    // Hash "blob <size>\0" then contents, streaming.
    let header = format!("blob {}\0", before.len());
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    sha1.update(header.as_bytes());
    sha256.update(header.as_bytes());
    let mut count: u64 = 0;
    let mut buf = [0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("cannot read {rel}: {e}"))?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > before.len() {
            return fail(format!("file grew during hashing: {rel}"));
        }
        sha1.update(&buf[..n]);
        sha256.update(&buf[..n]);
    }
    let after = file.metadata().map_err(|e| format!("cannot stat {rel}: {e}"))?;
    if count != before.len()
        || after.len() != before.len()
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
    {
        return fail(format!("file modified during hashing: {rel}"));
    }
    Ok(if algo == "sha1" { hex(&sha1.finalize()) } else { hex(&sha256.finalize()) })
}

fn verify_manifest(root: &Path, manifest: &Json, require_all: bool) -> Res<usize> {
    let keys = manifest.keys().ok_or("invalid manifest fields")?;
    if keys.len() != 3 || !keys.contains(&"version") || !keys.contains(&"object_format") || !keys.contains(&"files") {
        return fail("invalid manifest fields");
    }
    match manifest.get("version") {
        Some(Json::Int(1)) => {}
        _ => return fail("unsupported manifest version"),
    }
    let algo = object_format(root)?;
    match manifest.get("object_format") {
        Some(Json::Str(v)) if v == &algo => {}
        _ => return fail("Git object format mismatch"),
    }
    let entries = match manifest.get("files") {
        Some(Json::Arr(items)) if !items.is_empty() => items,
        _ => return fail("empty or invalid file list"),
    };
    let current = tracked_files(root)?;
    let mut names: Vec<String> = Vec::new();
    for item in entries {
        let ikeys = item.keys().ok_or("invalid manifest entry")?;
        if ikeys.len() != 3 || !ikeys.contains(&"path") || !ikeys.contains(&"mode") || !ikeys.contains(&"oid") {
            return fail("invalid manifest entry");
        }
        let name = match item.get("path") {
            Some(Json::Str(s)) => validate_path(s)?.to_string(),
            _ => return fail("invalid manifest entry"),
        };
        if names.contains(&name) {
            return fail(format!("duplicate manifest path: {name}"));
        }
        names.push(name.clone());
        let expected = current.get(&name).ok_or_else(|| format!("Git tree mismatch: {name}"))?;
        let mode = match item.get("mode") {
            Some(Json::Str(s)) => s,
            _ => return fail("invalid manifest entry"),
        };
        let oid = match item.get("oid") {
            Some(Json::Str(s)) => s,
            _ => return fail("invalid manifest entry"),
        };
        if mode != &expected.mode || oid != &expected.oid {
            return fail(format!("Git tree mismatch: {name}"));
        }
        if disk_blob_oid(root, &name, &algo)? != *oid {
            return fail(format!("working tree bytes mismatch: {name}"));
        }
    }
    if require_all && names.iter().collect::<std::collections::HashSet<_>>().len() != current.len() {
        return fail("not a complete source tree manifest");
    }
    Ok(names.len())
}

// ---------------------------------------------------------------- self-test
fn git_ok(root: &Path, args: &[&str]) -> Res<()> {
    git(root, args).map(|_| ())
}
fn self_test() -> Res<()> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let root = env::temp_dir().join(format!("mirror_guard_selftest_{}_{}", std::process::id(), nanos));
    let result = self_test_inner(&root);
    let _ = fs::remove_dir_all(&root);
    result
}
fn self_test_inner(root: &Path) -> Res<()> {
    fs::create_dir_all(root).map_err(|e| format!("cannot create temp dir: {e}"))?;
    git_ok(root, &["init", "-q"])?;
    git_ok(root, &["config", "user.name", "Mirror Guard Test"])?;
    git_ok(root, &["config", "user.email", "test@example.invalid"])?;
    fs::create_dir_all(root.join("src")).map_err(|e| e.to_string())?;
    fs::write(root.join("src/fixture.txt"), b"hello\n").map_err(|e| e.to_string())?;
    git_ok(root, &["add", "."])?;
    git_ok(root, &["commit", "-qm", "fixture"])?;
    let (algo, files) = export_manifest(root, &["src/fixture.txt".to_string()])?;
    let doc = parse_json(manifest_json(&algo, &files).as_bytes())?;
    if verify_manifest(root, &doc, true)? != 1 {
        return fail("positive self-test failed");
    }
    fs::write(root.join("src/fixture.txt"), b"tampered\n").map_err(|e| e.to_string())?;
    if verify_manifest(root, &doc, false).is_ok() {
        return fail("mutation was not detected");
    }
    fs::write(root.join("src/fixture.txt"), b"hello\n").map_err(|e| e.to_string())?;
    // Duplicate path.
    let mut dup_files = files.clone();
    dup_files.push(files[0].clone());
    let dup_doc = parse_json(manifest_json(&algo, &dup_files).as_bytes())?;
    if verify_manifest(root, &dup_doc, false).is_ok() {
        return fail("duplicate path was not detected");
    }
    if validate_path("../escape").is_ok() {
        return fail("path escape was not detected");
    }
    // Leaf symlink.
    fs::remove_file(root.join("src/fixture.txt")).map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink(root.join("nonexistent"), root.join("src/fixture.txt")).map_err(|e| e.to_string())?;
    if verify_manifest(root, &doc, false).is_ok() {
        return fail("symlink was not detected");
    }
    fs::remove_file(root.join("src/fixture.txt")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("outside")).map_err(|e| e.to_string())?;
    fs::write(root.join("outside/fixture.txt"), b"hello\n").map_err(|e| e.to_string())?;
    fs::rename(root.join("src"), root.join("src-original")).map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink(root.join("outside"), root.join("src")).map_err(|e| e.to_string())?;
    if verify_manifest(root, &doc, false).is_ok() {
        return fail("parent directory symlink was not detected");
    }
    println!("mirror_guard self-test PASS");
    Ok(())
}

// --------------------------------------------------------------------- main
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mirror_guard FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}
fn run() -> Res<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let command = args.first().ok_or("usage: mirror_guard export|verify|self-test")?;
    if command == "self-test" {
        return self_test();
    }
    if command != "export" && command != "verify" {
        return fail(format!("unknown command: {command}"));
    }
    let mut paths: Vec<String> = Vec::new();
    let mut manifest: Option<String> = None;
    let mut expected_sha256: Option<String> = None;
    let mut require_all = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                let v = args.get(i + 1).ok_or("--path requires a value")?;
                paths.push(v.clone());
                i += 2;
            }
            "--expected-sha256" => {
                expected_sha256 = Some(args.get(i + 1).ok_or("--expected-sha256 requires a value")?.clone());
                i += 2;
            }
            "--require-all" => {
                require_all = true;
                i += 1;
            }
            other if !other.starts_with("--") => {
                if manifest.is_some() {
                    return fail("unexpected extra positional argument");
                }
                manifest = Some(other.to_string());
                i += 1;
            }
            other => return fail(format!("unknown option: {other}")),
        }
    }
    let root = root_dir()?;
    if command == "export" {
        if manifest.is_some() || expected_sha256.is_some() || require_all {
            return fail("export accepts only --path");
        }
        let (algo, files) = export_manifest(&root, &paths)?;
        println!("{}", manifest_json(&algo, &files));
        return Ok(());
    }
    let manifest_path = manifest.ok_or("verify requires manifest filename")?;
    if !paths.is_empty() {
        return fail("verify requires manifest filename, without --path");
    }
    let raw = fs::read(&manifest_path).map_err(|e| format!("cannot read manifest: {e}"))?;
    let wanted = expected_sha256.ok_or("verify requires trusted --expected-sha256")?;
    if wanted.len() != 64 || !wanted.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return fail("invalid trusted SHA-256");
    }
    if sha256_hex(&raw) != wanted {
        return fail("manifest SHA-256 mismatch");
    }
    let doc = parse_json(&raw)?;
    let count = verify_manifest(&root, &doc, require_all)?;
    println!("mirror_guard PASS: {count} exact tracked blob(s)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha256_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }
    #[test]
    fn sha1_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    }
    #[test]
    fn validate_path_rejects_escapes() {
        for p in ["", "../foo", "src/../a.txt", "src//a.txt", "./b.txt", "/etc/passwd", "src\\a.txt", "src/./a.txt"] {
            assert!(validate_path(p).is_err(), "{p}");
        }
        assert!(validate_path("src/a.txt").is_ok());
    }
    #[test]
    fn json_duplicate_members_rejected() {
        assert!(parse_json(br#"{"version":1,"version":1}"#).is_err());
        assert!(parse_json(br#"{"a":[1,2.5,true,null,"x"]}"#).is_ok());
    }
}
