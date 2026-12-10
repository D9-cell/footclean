from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "src"


# Exercise file scanning, Git cleanup, and rollback through the command-line entry points.
class FootcleanTests(unittest.TestCase):
    # Isolate test files and Git configuration from the developer's checkout.
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = {
            **os.environ,
            "PYTHONPATH": str(SOURCE),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }

    # Run a Footclean entry point and check its process status.
    def command(self, module: str, *arguments: str, expected: int = 0) -> str:
        result = subprocess.run(
            [sys.executable, "-m", module, *arguments],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout

    # Read a test repository without using global Git configuration.
    def git(self, repo: Path, *arguments: str) -> bytes:
        return subprocess.run(
            ["git", "-C", str(repo), *arguments],
            env=self.env,
            capture_output=True,
            check=True,
            timeout=20,
        ).stdout

    # Keep archive scanning usable independently of cleanup.
    def test_scan_office_archive(self) -> None:
        path = self.root / "sample.docx"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("docProps/core.xml", "<creator>Claude Code</creator>")

        result = json.loads(self.command("footclean.scanner", str(path), "--json", expected=1))
        self.assertEqual(result["findings"][0]["location"], "sample.docx!/docProps/core.xml")
        self.assertEqual(result["incomplete"], [])

    # Preview without replacement, then apply cleanup and restore the original file.
    def test_preview_cleanup_and_rollback(self) -> None:
        path = self.root / "notes.txt"
        original = b"Generated with Claude Code\nKeep this.\n"
        path.write_bytes(original)

        preview = self.command("footclean", str(path), "--dry-run", "--color", "always", expected=1)
        self.assertIn("\x1b[1;94mFile contents", preview)
        self.assertIn("Action", preview)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(path.with_name("notes.txt.previous").exists())

        output = self.command("footclean", str(path), "--color", "never")
        self.assertIn("Result  Cleanup complete", output)
        self.assertEqual(path.read_bytes(), b"Keep this.\n")
        self.assertEqual(path.with_name("notes.txt.previous").read_bytes(), original)

        self.command("footclean", str(path), "--rollback")
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(path.with_name("notes.txt.cleaned").read_bytes(), b"Keep this.\n")

    # Report unsupported content for review without replacing its file.
    def test_preserve_unsupported_file(self) -> None:
        path = self.root / "unsupported.bin"
        original = b"\0claude[bot]\0"
        path.write_bytes(original)
        output = self.command("footclean", str(path), expected=2)
        self.assertIn("Manual review", output)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(path.with_name("unsupported.bin.previous").exists())

    # Rewrite explicit Git attribution while preserving file content and the original checkout.
    @unittest.skipUnless(shutil.which("git"), "Git is required")
    def test_rewrite_git_messages_and_keep_working_changes(self) -> None:
        repo = self.root / "project"
        repo.mkdir()
        self.git(repo, "init", "-q")
        self.git(repo, "config", "user.name", "Fixture")
        self.git(repo, "config", "user.email", "fixture@example.com")
        source = repo / "example.py"
        source.write_text("value = 1\n", encoding="utf-8")
        self.git(repo, "add", "example.py")
        self.git(
            repo, "commit", "-qm",
            "Example\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n"
            "Claude-Session: https://claude.ai/code/session_example",
        )
        old_head = self.git(repo, "rev-parse", "HEAD")
        old_tree = self.git(repo, "rev-parse", "HEAD^{tree}")
        source.write_text("value = 2\n", encoding="utf-8")
        self.git(repo, "add", "example.py")
        source.write_text("value = 3\n", encoding="utf-8")

        self.command("footclean", str(repo))
        self.assertNotEqual(self.git(repo, "rev-parse", "HEAD"), old_head)
        self.assertEqual(self.git(repo, "rev-parse", "HEAD^{tree}"), old_tree)
        self.assertNotIn(b"Claude", self.git(repo, "log", "HEAD", "--format=%B"))
        self.assertEqual(self.git(repo, "show", ":example.py"), b"value = 2\n")
        self.assertEqual(source.read_bytes(), b"value = 3\n")
        self.assertEqual(self.git(self.root / "project.previous", "rev-parse", "HEAD"), old_head)


if __name__ == "__main__":
    unittest.main()
