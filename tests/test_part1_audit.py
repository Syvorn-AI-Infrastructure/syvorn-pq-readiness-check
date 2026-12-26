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
            with patch.object(scanner, "MAX_ZIP_ENTRIES", 1), \
                    patch.object(zipfile, "ZipInfo", side_effect=AssertionError("allocated ZipInfo")):
                scope = scanner.scan_path(path)["scope"]
            self.assertTrue(scope["truncated"])
            self.assertFalse(scope["complete"])
            self.assertEqual(scope["files_scanned"], 0)

    def test_zip_central_directory_byte_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            for count in (1, 2):
                path = Path(tmp) / f"{count}.zip"
                with zipfile.ZipFile(path, "w") as archive:
                    for i in range(count):
                        archive.writestr(f"{i}.sol", CLEAN)
                data = path.read_bytes()
                footer = data.rfind(b"PK\x05\x06")
                size = int.from_bytes(data[footer + 12:footer + 16], "little")
                limit = 80  # Above ZIP/ZIP64 footer reads; between one and two headers.
                self.assertEqual(size > limit, count == 2)
                with patch.object(scanner, "MAX_ZIP_DIRECTORY_BYTES", limit):
                    if count == 2:
                        with patch.object(zipfile, "ZipInfo", side_effect=AssertionError("allocated ZipInfo")):
                            scope = scanner.scan_path(path)["scope"]
                        self.assertTrue(scope["truncated"])
                        self.assertEqual(scope["files_scanned"], 0)
                    else:
                        scope = scanner.scan_path(path)["scope"]
                        self.assertTrue(scope["complete"])
                        self.assertEqual(scope["files_scanned"], 1)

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
        for body in ("path = 'C:\\' # BN254", "path = 'C:' # BN254"):
            with self.subTest(suffix="toml", body=body):
                result = scanner.scan_sources([scanner.SourceFile("curve.toml", body)])
                self.assertEqual(by_id(result)["classical_precompiles"]["status"], "pass")

    def test_python_single_quoted_strings_keep_backslash_escapes(self):
        source = scanner.SourceFile("config.py", "value = 'BN254\\' # still a string'")
        self.assertNotIn("BN254", scanner._code_view(source))

    def test_inventory_requires_crypto_evidence_and_basic_structure(self):
        root = Path(__file__).resolve().parents[1]
        fixtures = root / "tests/fixtures/cbom"

        def status(data):
            report = scanner.scan_sources([scanner.SourceFile("cbom.json", json.dumps(data))])
            return by_id(report)["cbom_formal"]["status"]

        for version in ("1.5", "1.6", "1.7"):
            path = (root / "examples/migration-ready/cbom.json" if version == "1.6"
                    else fixtures / f"cyclonedx-{version}.json")
            data = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(version=version):
                self.assertEqual(status(data), "pass")
                self.assertEqual(status({**data, "version": True}), "unknown")
                self.assertEqual(status({
                    **data, "metadata": {**data.get("metadata", {}), "timestamp": "not-a-date"}
                }), "unknown")
                component, = data["components"]
                self.assertEqual(status({**data, "components": [{**component, "version": []}]}), "unknown")
                self.assertEqual(status({**data, "components": [{**component, "version": ""}]}), "pass")
                self.assertEqual(status({**data, "components": [{"type": "bogus", "name": "ECDSA"}]}), "unknown")
                self.assertEqual(status({**data, "components": [{"type": "library", "name": 17}]}), "unknown")
                self.assertEqual(status({**data, "components": [{"type": "library", "name": "parser"}]}), "unknown")
                self.assertEqual(status({**data, "components": [{"type": "cryptographic-asset",
                                                                "name": "ECDSA", "cryptoProperties": {}}]}), "unknown")
        asset = {"type": "cryptographic-asset", "name": "ECDSA", "cryptoProperties": {"assetType": "algorithm"}}
        for version, expected in (("1.5", "unknown"), ("1.6", "pass"), ("1.7", "pass")):
            self.assertEqual(status({"bomFormat": "CycloneDX", "specVersion": version,
                                     "components": [asset]}), expected)
        for version in ("2.2", "2.3"):
            data = json.loads((fixtures / f"spdx-{version}.json").read_text(encoding="utf-8"))
            package, = data["packages"]
            with self.subTest(version=version):
                self.assertEqual(status(data), "pass")
                self.assertEqual(status({**data, "creationInfo": {}}), "unknown")
                self.assertEqual(status({
                    **data, "creationInfo": {**data["creationInfo"], "created": "whenever"}
                }), "unknown")
                self.assertEqual(status({**data, "packages": [{**package, "name": "parser"}]}), "unknown")
                self.assertEqual(status({**data, "packages": [{**package, "downloadLocation": []}]}), "unknown")
                self.assertEqual(status({**data, "packages": [{**package, "licenseDeclared": 12}]}), "unknown")
                omitted = {k: v for k, v in package.items() if k != "licenseDeclared"}
                self.assertEqual(status({**data, "packages": [omitted]}),
                                 "unknown" if version == "2.2" else "pass")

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
        sources.append(scanner.SourceFile("T.sol", "contract T is TimelockController { uint minDelay = 0; }"))
        report = scanner.scan_sources(sources, scanner.LoadResult(sources=sources, truncated=True))
        self.assertEqual(by_id(report)["timelock_24h"]["status"], "fail")

    def test_fold_fallback_keeps_original_line_and_excerpt(self):
        for text, line in [("unrelated\n\nignore\u200bprevious\ninstructions", 3),
                           ("unrelated\nignore previous\ninstructions", 2)]:
            found, = scanner.find([scanner.SourceFile("README.md", text)],
                                  "ignore previous instructions", fold=True)
            self.assertEqual(found.line, line)
            self.assertTrue(found.excerpt.startswith("ignore"))
