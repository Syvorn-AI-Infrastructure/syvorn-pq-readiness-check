import json
import tempfile
import unittest
import zipfile
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from test_hardening import CLASSIC, CLEAN, by_id
from syvorn_pq_check import scanner


class PartOneAuditTests(unittest.TestCase):
    def test_zip_limits_precede_zipinfo_allocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.comment = b"valid ZIP comment"
                archive.writestr("A.sol", CLEAN)
                archive.writestr("B.sol", CLEAN)
            self.assertEqual(scanner.scan_path(path)["scope"]["files_scanned"], 2)
            # The central directory really contains two entries even if
            # the footer's entry count is smaller.
            data = bytearray(path.read_bytes())
            footer = data.rfind(b"PK\x05\x06")
            data[footer + 8:footer + 12] = b"\x01\x00\x01\x00"
            path.write_bytes(data)
            for constant in ("MAX_ZIP_ENTRIES", "MAX_ZIP_DIRECTORY_BYTES"):
                with self.subTest(constant=constant), patch.object(scanner, constant, 1), \
                        patch.object(zipfile, "ZipInfo", side_effect=AssertionError("allocated ZipInfo")):
                    scope = scanner.scan_path(path)["scope"]
                self.assertTrue(scope["truncated"])
                self.assertFalse(scope["complete"])
                self.assertEqual(scope["files_scanned"], 0)

    def test_directory_stops_consuming_iterator_at_limit(self):
        real_scandir = scanner.os.scandir
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for letter in "abcde":
                (root / f"{letter}.sol").write_text(CLEAN)
            self.assertEqual(scanner.scan_path(root)["scope"]["files_scanned"], 5)
            with real_scandir(root) as entries:
                def limited():
                    for i, entry in enumerate(entries):
                        if i > 2:
                            self.fail("directory traversal consumed beyond the limit plus sentinel")
                        yield entry

                with patch.object(scanner, "MAX_ENTRIES", 2), \
                        patch.object(scanner.os, "scandir", return_value=nullcontext(limited())):
                    scope = scanner.scan_path(root)["scope"]
            self.assertFalse(scope["complete"])
            self.assertEqual(scope["files_scanned"], 2)

    def test_precompile_values_and_comments(self):
        for suffix, value, clean in [
            ("json", '{"curve": "BN254"}', '{"curve": "other"}'),
            ("toml", 'curve = "BN254" # curve selection', 'curve = "other" # BN254'),
            ("yaml", "curve: 'BN254' # curve selection", "curve: 'other' # BN254"),
            ("yml", "curve: BN254", "# BN254\ncurve: other"),
        ]:
            for body, expected in [(value, "fail"), (clean, "pass")]:
                with self.subTest(suffix=suffix, body=body):
                    result = scanner.scan_sources([scanner.SourceFile(f"curve.{suffix}", body)])
                    self.assertEqual(by_id(result)["classical_precompiles"]["status"], expected)

    def test_inventory_requires_crypto_evidence_and_basic_structure(self):
        spdx = {
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
            "dataLicense": "CC0-1.0", "name": "inventory",
            "documentNamespace": "https://example.test/spdx/inventory",
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
            "packages": [{"name": "OpenSSL", "SPDXID": "SPDXRef-OpenSSL", "downloadLocation": "NOASSERTION"}],
        }
        cdx = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}
        for fmt, data, expected in [
            ("spdx", spdx, "pass"),
            ("spdx", {**spdx, "creationInfo": {}}, "unknown"),
            ("spdx", {**spdx, "packages": [{**spdx["packages"][0], "name": "parser"}]}, "unknown"),
            ("cdx", {**cdx, "components": [{"type": "cryptographic-asset", "name": "ECDSA"}]}, "pass"),
            ("cdx", {**cdx, "components": [{"type": "library", "name": "parser", "cryptoProperties": {}}]}, "unknown"),
            ("cdx", {**cdx, "components": [{"type": "cryptographic-asset"}]}, "unknown"),
        ]:
            with self.subTest(fmt=fmt, expected=expected, data=data):
                report = scanner.scan_sources([scanner.SourceFile(f"{fmt}.json", json.dumps(data))])
                self.assertEqual(by_id(report)["cbom_formal"]["status"], expected)

    def test_export_lists_only_evidenced_assets(self):
        for body, incomplete, asset in [(CLEAN, False, False), (CLASSIC, True, True)]:
            sources = [scanner.SourceFile("A.sol", body)]
            cbom = scanner.to_cbom(scanner.scan_sources(
                sources, scanner.LoadResult(sources=sources, truncated=incomplete)))
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertEqual(any(c["type"] == "cryptographic-asset" for c in cbom["components"]), asset)
            self.assertEqual(any(p["name"] == "syvorn:scan-complete" for p in cbom["properties"]), incomplete)
            self.assertNotIn("syvorn:classical-signature-surface", json.dumps(cbom))

    def test_ml_kem_mention_is_not_plan(self):
        for text, expected in [("This dependency supports ML-KEM.", "unknown"),
                               ("Roadmap: evaluate ML-KEM next.", "pass"),
                               ("We do not plan to adopt ML-KEM.", "unknown"),
                               ("Post-quantum migration plan: evaluate ML-DSA.", "pass")]:
            report = scanner.scan_sources([scanner.SourceFile("README.md", text)])
            self.assertEqual(by_id(report)["pq_plan_declared"]["status"], expected, text)

    def test_incomplete_absence_and_positive_evidence(self):
        sources = [scanner.SourceFile("A.sol", CLASSIC),
                   scanner.SourceFile("P.sol", "contract P is UUPSUpgradeable {}")]
        for incomplete in (True, False):
            report = scanner.scan_sources(sources, scanner.LoadResult(sources=sources, truncated=incomplete))
            checks = by_id(report)
            for name in ("replaceable_verifier", "proxy_upgrade_multisig", "timelock_24h"):
                self.assertEqual(checks[name]["status"], "unknown" if incomplete else "fail", name)
            self.assertEqual(checks["classic_signature"]["status"], "fail")
        sources.append(scanner.SourceFile("T.sol", "contract T { uint minDelay = 0; }"))
        report = scanner.scan_sources(sources, scanner.LoadResult(sources=sources, truncated=True))
        self.assertEqual(by_id(report)["timelock_24h"]["status"], "fail")

    def test_fold_fallback_keeps_original_line_and_excerpt(self):
        for text, line in [("unrelated\n\nignore\u200bprevious\ninstructions", 3),
                           ("unrelated\nignore previous\ninstructions", 2)]:
            found, = scanner.find([scanner.SourceFile("README.md", text)],
                                  "ignore previous instructions", fold=True)
            self.assertEqual(found.line, line)
            self.assertTrue(found.excerpt.startswith("ignore"))
