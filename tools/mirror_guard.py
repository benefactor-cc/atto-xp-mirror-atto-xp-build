#!/usr/bin/env python3
"""Export and verify Git blob manifests for private, token-free CI mirrors.

Examples:
  python3 tools/mirror_guard.py export --path native/attoxp_app.c > source-blobs.json
  python3 tools/mirror_guard.py verify source-blobs.json --expected-sha256 HEX
  python3 tools/mirror_guard.py self-test

The trusted operator must supply the manifest SHA-256 out of band. A manifest
copied from the untrusted carrier without a trusted hash proves nothing.
Verification covers the listed files only, not CI execution, releases, or devices.
Descriptor-relative no-symlink file reads require POSIX openat-style support;
unsupported platforms fail closed. A hostile process may still mutate files after
verification, so the test/build step must use an immutable tree or repeat checks.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def fail(message):
    raise ValueError(message)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.PIPE)


def root_dir():
    return Path(git(Path.cwd(), "rev-parse", "--show-toplevel").decode().strip())


def validate_path(value):
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        fail("invalid path")
    if value.startswith("/") or any(part in ("", ".", "..") for part in value.split("/")):
        fail("unsafe relative path")
    return value


def tracked_files(root):
    records = git(root, "ls-tree", "-rz", "HEAD")
    result = {}
    for record in records.split(b"\0"):
        if not record:
            continue
        header, path = record.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split(" ")
        name = validate_path(path.decode("utf-8", errors="strict"))
        if kind != "blob" or mode not in ("100644", "100755"):
            fail("symlink/submodule/unsupported entry: " + name)
        result[name] = {"path": name, "mode": mode, "oid": oid}
    return result


def object_format(root):
    value = git(root, "rev-parse", "--show-object-format").decode().strip()
    if value not in ("sha1", "sha256"):
        fail("unsupported Git object format")
    return value


def export_manifest(root, paths):
    source = tracked_files(root)
    if len(paths) != len(set(paths)):
        fail("duplicate --path selection")
    names = sorted(paths) if paths else sorted(source)
    if not names:
        fail("no tracked files to export")
    for name in names:
        validate_path(name)
        if name not in source:
            fail("path is not a tracked regular blob: " + name)
    return {"version": 1, "object_format": object_format(root), "files": [source[p] for p in names]}


def open_regular_no_follow(root, rel):
    """Open a regular file without traversing symlinks in any component.

    POSIX uses descriptor-relative O_NOFOLLOW/O_DIRECTORY at every level;
    unsupported platforms fail closed rather than claiming race-safe reads.
    """
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        fail("atomic no-symlink admission unsupported on this OS")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        directory_flags |= os.O_CLOEXEC
        file_flags |= os.O_CLOEXEC
    fd = os.open(root, directory_flags)
    try:
        parts = rel.split("/")
        for component in parts[:-1]:
            following = os.open(component, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = following
        opened = os.open(parts[-1], file_flags, dir_fd=fd)
        try:
            info = os.fstat(opened)
            if not stat.S_ISREG(info.st_mode):
                fail("not an ordinary regular file: " + rel)
        except BaseException:
            os.close(opened)
            raise
        return opened
    finally:
        os.close(fd)


def disk_blob_oid(root, rel, algo):
    validate_path(rel)
    fd = open_regular_no_follow(root, rel)
    try:
        before = os.fstat(fd)
        h = hashlib.sha1() if algo == "sha1" else hashlib.sha256()
        h.update(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        count = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            if count > before.st_size:
                fail("file grew during hashing: " + rel)
            h.update(chunk)
        after = os.fstat(fd)
        if (count != before.st_size or after.st_size != before.st_size or
                after.st_mtime_ns != before.st_mtime_ns or
                after.st_ctime_ns != before.st_ctime_ns):
            fail("file modified during hashing: " + rel)
        return h.hexdigest()
    finally:
        os.close(fd)


def verify_manifest(root, manifest, require_all=False):
    if not isinstance(manifest, dict) or set(manifest) != {"version", "object_format", "files"}:
        fail("invalid manifest fields")
    if type(manifest["version"]) is not int or manifest["version"] != 1:
        fail("unsupported manifest version")
    algo = object_format(root)
    if manifest["object_format"] != algo:
        fail("Git object format mismatch")
    entries = manifest["files"]
    if not isinstance(entries, list) or not entries:
        fail("empty or invalid file list")
    current = tracked_files(root)
    names = set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"path", "mode", "oid"}:
            fail("invalid manifest entry")
        name = validate_path(item["path"])
        if name in names:
            fail("duplicate manifest path: " + name)
        names.add(name)
        expected = current.get(name)
        if expected is None or expected != item:
            fail("Git tree mismatch: " + name)
        if disk_blob_oid(root, name, algo) != item["oid"]:
            fail("working tree bytes mismatch: " + name)
    if require_all and names != set(current):
        fail("not a complete source tree manifest")
    return len(names)


def self_test():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        git(root, "init", "-q")
        git(root, "config", "user.name", "Mirror Guard Test")
        git(root, "config", "user.email", "test@example.invalid")
        (root / "src").mkdir()
        target = root / "src" / "fixture.txt"
        target.write_bytes(b"hello\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "fixture")
        doc = export_manifest(root, ["src/fixture.txt"])
        if verify_manifest(root, doc, require_all=True) != 1:
            fail("positive self-test failed")
        target.write_bytes(b"tampered\n")
        try:
            verify_manifest(root, doc)
        except ValueError:
            pass
        else:
            fail("mutation was not detected")
        target.write_bytes(b"hello\n")
        bad = json.loads(json.dumps(doc))
        bad["files"].append(dict(bad["files"][0]))
        try:
            verify_manifest(root, bad)
        except ValueError:
            pass
        else:
            fail("duplicate path was not detected")
        try:
            validate_path("../escape")
        except ValueError:
            pass
        else:
            fail("path escape was not detected")
        target.unlink()
        target.symlink_to(root / "nonexistent")
        try:
            verify_manifest(root, doc)
        except (ValueError, OSError):
            pass
        else:
            fail("symlink was not detected")
        target.unlink()
        (root / "outside").mkdir()
        (root / "outside" / "fixture.txt").write_bytes(b"hello\n")
        (root / "src").rename(root / "src-original")
        (root / "src").symlink_to(root / "outside", target_is_directory=True)
        try:
            verify_manifest(root, doc)
        except (ValueError, OSError):
            pass
        else:
            fail("parent directory symlink was not detected")
    print("mirror_guard self-test PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("export", "verify", "self-test"))
    parser.add_argument("manifest", nargs="?")
    parser.add_argument("--path", action="append", default=[], help="tracked file (repeatable); export defaults to all")
    parser.add_argument("--expected-sha256", help="trusted out-of-band SHA256 of the raw manifest file")
    parser.add_argument("--require-all", action="store_true", help="reject subset manifests")
    args = parser.parse_args()
    if args.command == "self-test":
        self_test()
        return
    root = root_dir()
    if args.command == "export":
        if args.manifest or args.expected_sha256 or args.require_all:
            fail("export accepts only --path")
        print(json.dumps(export_manifest(root, args.path), sort_keys=True, separators=(",", ":")))
        return
    if not args.manifest or args.path:
        fail("verify requires manifest filename, without --path")
    raw = Path(args.manifest).read_bytes()
    if args.expected_sha256:
        wanted = args.expected_sha256
        if len(wanted) != 64 or any(c not in "0123456789abcdef" for c in wanted):
            fail("invalid trusted SHA-256")
        if hashlib.sha256(raw).hexdigest() != wanted:
            fail("manifest SHA-256 mismatch")
    else:
        fail("verify requires trusted --expected-sha256")
    def unique_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                fail("duplicate JSON member: " + key)
            obj[key] = value
        return obj
    doc = json.loads(raw, object_pairs_hook=unique_keys)
    print("mirror_guard PASS: %d exact tracked blob(s)" % verify_manifest(root, doc, args.require_all))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, UnicodeError, json.JSONDecodeError) as exc:
        print("mirror_guard FAIL: " + str(exc), file=sys.stderr)
        sys.exit(1)
