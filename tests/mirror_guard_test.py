#!/usr/bin/env python3
"""Adversarial tests for the POSIX exact Git blob mirror verifier."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "mirror_guard.py"
spec = importlib.util.spec_from_file_location("mirror_guard", TOOL)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def run(*args, cwd=None, check=True):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=check)


@unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"),
                     "POSIX no-follow descriptor-relative opens required")
class MirrorGuardSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        run("git", "init", "-q", str(self.root))
        run("git", "config", "user.name", "Test", cwd=self.root)
        run("git", "config", "user.email", "test@example.invalid", cwd=self.root)
        (self.root / "src").mkdir()
        (self.root / "src" / "a.txt").write_bytes(b"hello\n")
        (self.root / "b.txt").write_bytes(b"goodbye\n")
        run("git", "add", ".", cwd=self.root)
        run("git", "commit", "-qm", "test", cwd=self.root)
        self.manifest = guard.export_manifest(self.root, ["src/a.txt"])

    def verify(self, manifest=None, all_files=False):
        return guard.verify_manifest(self.root, self.manifest if manifest is None else manifest, all_files)

    def test_selected_file_pass_and_all_files_required(self):
        self.assertEqual(self.verify(), 1)
        with self.assertRaisesRegex(ValueError, "not a complete"):
            self.verify(all_files=True)
        self.assertEqual(guard.verify_manifest(self.root, guard.export_manifest(self.root, []), True), 2)

    def test_mutation_fail_closed(self):
        (self.root / "src" / "a.txt").write_bytes(b"hello!\n")
        with self.assertRaisesRegex(ValueError, "working tree bytes"):
            self.verify()

    def test_manifest_mode_and_oid_tampering_rejected(self):
        for key, value in [("mode", "100755"), ("oid", "0" * 40)]:
            bad = json.loads(json.dumps(self.manifest))
            bad["files"][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "Git tree mismatch"):
                self.verify(bad)

    def test_schema_and_duplicate_paths_rejected(self):
        for bad in [dict(self.manifest, extra=1),
                    dict(self.manifest, version=True),
                    dict(self.manifest, files=[]),
                    dict(self.manifest, object_format="sha256")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.verify(bad)
        bad = json.loads(json.dumps(self.manifest))
        bad["files"].append(dict(bad["files"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify(bad)
        with self.assertRaisesRegex(ValueError, "duplicate --path"):
            guard.export_manifest(self.root, ["b.txt", "b.txt"])

    def test_leaf_symlink_rejected_even_when_same_bytes(self):
        target = self.root / "src" / "a.txt"
        (self.root / "outside").write_bytes(b"hello\n")
        target.unlink()
        target.symlink_to(self.root / "outside")
        with self.assertRaises(OSError):
            self.verify()

    def test_directory_symlink_rejected_even_when_same_bytes(self):
        (self.root / "other").mkdir()
        (self.root / "other" / "a.txt").write_bytes(b"hello\n")
        (self.root / "src").rename(self.root / "orig")
        (self.root / "src").symlink_to(self.root / "other", target_is_directory=True)
        with self.assertRaises(OSError):
            self.verify()

    def test_untracked_symlink_in_git_index_fails_closed(self):
        target = self.root / "tracked-link"
        target.symlink_to("src/a.txt")
        run("git", "add", "tracked-link", cwd=self.root)
        run("git", "commit", "-qm", "symlink", cwd=self.root)
        with self.assertRaisesRegex(ValueError, "symlink/submodule"):
            self.verify()

    def test_escape_and_backslash_rejected(self):
        for path in ("", "../foo", "src/../a.txt", "src//a.txt", "./b.txt", "/etc/passwd", "src\\a.txt", "src/./a.txt"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                guard.validate_path(path)

    def test_cli_rejects_invalid_manifest_digest_and_duplicate_json_members(self):
        raw = json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode()
        doc = self.root / "source-blobs.json"
        doc.write_bytes(raw)
        good_sha = hashlib.sha256(raw).hexdigest()
        cli = lambda h: run(sys.executable, str(TOOL), "verify", str(doc), "--expected-sha256", h,
                            cwd=self.root, check=False)
        self.assertEqual(cli(good_sha).returncode, 0)
        self.assertNotEqual(cli("0" * 64).returncode, 0)
        duplicate = raw.replace(b'"version":1', b'"version":1,"version":1')
        doc.write_bytes(duplicate)
        self.assertIn("duplicate JSON member", cli(hashlib.sha256(duplicate).hexdigest()).stderr)

    def test_optimized_python_still_rejects_tampering(self):
        target = self.root / "src" / "a.txt"
        target.write_bytes(b"evil")
        manifest = self.root / "source.json"
        raw = json.dumps(self.manifest).encode()
        manifest.write_bytes(raw)
        result = run(sys.executable, "-O", str(TOOL), "verify", str(manifest),
                     "--expected-sha256", hashlib.sha256(raw).hexdigest(), cwd=self.root, check=False)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
