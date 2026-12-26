import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from textwrap import dedent
from unittest.mock import patch

from test_hardening import CLASSIC, ROOT
from syvorn_pq_check import _fileio, cli


class PartTwoAuditTests(unittest.TestCase):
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
