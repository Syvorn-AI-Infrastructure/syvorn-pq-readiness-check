import builtins
import io
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from textwrap import dedent
from unittest.mock import patch

from test_hardening import CLASSIC, ROOT
from syvorn_pq_check import _fileio, cli


class PartTwoAuditTests(unittest.TestCase):
    def test_cli_incomplete_scan_returns_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "input.zip"
            with zipfile.ZipFile(archive, "w") as output:
                output.writestr("A.sol", "contract A {}")
            with patch("syvorn_pq_check.scanner.MAX_ZIP_ENTRIES", 0):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main([str(archive), "--format", "json"]), 2)

    def test_cli_does_not_leave_empty_output_if_target_disappears(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            target, output = Path(tmp) / "target.sol", Path(tmp) / "results.sarif"
            target.write_text("contract A {}", encoding="utf-8")
            real_scan_path = cli.scan_path

            def scan_then_remove(path):
                report = real_scan_path(path)
                path.unlink()
                return report

            with patch.object(cli, "scan_path", side_effect=scan_then_remove):
                self.assertEqual(cli.main([
                    str(target), "--format", "sarif", "--output", str(output)
                ]), 2)
            self.assertFalse(target.exists())
            self.assertFalse(output.exists())

    def test_cli_removes_its_partial_output_and_preserves_write_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, output = Path(tmp) / "target.sol", Path(tmp) / "results.sarif"
            target.write_text("contract A {}", encoding="utf-8")
            real_open = builtins.open

            def fail_write(file, *args, **kwargs):
                if isinstance(file, int):
                    raise OSError("simulated write failure")
                return real_open(file, *args, **kwargs)

            with patch("builtins.open", side_effect=fail_write), \
                    redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(cli.main([
                    str(target), "--format", "sarif", "--output", str(output)
                ]), 2)
            self.assertIn("simulated write failure", stderr.getvalue())
            self.assertFalse(output.exists())

    def test_cli_cleanup_does_not_remove_replacement_inode(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, output = Path(tmp) / "target.sol", Path(tmp) / "results.sarif"
            target.write_text("contract A {}", encoding="utf-8")
            real_open = builtins.open

            def replace_then_fail(file, *args, **kwargs):
                if isinstance(file, int):
                    output.unlink()
                    with real_open(output, "w", encoding="utf-8") as successor:
                        successor.write("successor report")
                    raise OSError("simulated write failure")
                return real_open(file, *args, **kwargs)

            with patch("builtins.open", side_effect=replace_then_fail), \
                    redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(cli.main([
                    str(target), "--format", "sarif", "--output", str(output)
                ]), 2)
            self.assertIn("simulated write failure", stderr.getvalue())
            self.assertEqual(output.read_text(encoding="utf-8"), "successor report")

    def test_cli_errors_before_scanning_when_secure_access_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "A.sol"
            source.write_text(CLASSIC, encoding="utf-8")
            empty = root / "empty"
            empty.mkdir()
            output = root / "report.json"
            for target in (source, empty):
                for flags in ([], ["--fail-on-unknown"], ["--output", str(output)]):
                    for unavailable in (
                        patch.object(_fileio, "_SUPPORTS_DIR_FD", False),
                        patch.object(_fileio.os, "O_NOFOLLOW", new=None),
                    ):
                        with self.subTest(target=target.name, flags=flags), unavailable, \
                                redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr, \
                                patch.object(cli, "scan_path", side_effect=AssertionError("scan started")):
                            self.assertEqual(cli.main([str(target), *flags]), 2)
                            self.assertIn("safe file access is unavailable", stderr.getvalue())
                            self.assertEqual(stdout.getvalue(), "")
                            self.assertFalse(output.exists())

    @unittest.skipUnless(shutil.which("bash") and shutil.which("python3"), "requires bash and python3")
    def test_composite_action_scans_checked_out_workspace_file(self):
        action = (ROOT / "action.yml").read_text(encoding="utf-8")
        script = dedent(action.split("    run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / "Known.sol").write_text(CLASSIC, encoding="utf-8")
            result = subprocess.run(["bash", "-c", script], cwd=workspace, env={
                **os.environ, "PQ_CHECK_PATH": ".", "PQ_CHECK_FAIL_ON_UNKNOWN": "false",
                "PQ_CHECK_ACTION_PATH": str(ROOT),
            }, capture_output=True, text=True, check=False, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Scope: 1 files (1 Solidity)", result.stdout)
            self.assertIn("Known.sol:1", result.stdout)
