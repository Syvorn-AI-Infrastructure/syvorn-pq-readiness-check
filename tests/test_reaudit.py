import importlib.util
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_hardening import CLEAN, ROOT, by_id
from syvorn_pq_check import _fileio, scan_path, scan_sources
from syvorn_pq_check.scanner import SourceFile


class ReauditTests(unittest.TestCase):
    def test_only_associated_upgrade_delays_can_verify(self):
        cases = {
            "contract Staking { uint minDelay = 2 days; }": "unknown",
            "contract Staking { uint minDelay = 2 days; "
            "function unrelated() external { TimelockController t; } }": "unknown",
            "contract Staking { uint minDelay = 2 days; /* TimelockController t; */ }": "unknown",
            "contract Staking { uint minDelay = 2 days; } "
            "contract Governance { TimelockController t; }": "unknown",
            "contract Governance { TimelockController t; uint minDelay = config.delay(); } "
            "contract Staking { uint minDelay = 3 days; }": "unknown",
            "contract Governance { TimelockController t; uint minDelay = 2 days; } "
            "contract Staking { uint minDelay = 0; }": "pass",
            "contract Governance is TimelockController { uint minDelay = 2 days; "
            "uint executionDelay = 3 days; }": "unknown",
            "contract Vesting { uint minDelay = 2 days; }": "unknown",
            "contract T { TimelockController t; uint delay = 2 days; }": "unknown",
            "contract T { TimelockController t; uint vestingDelay = 2 days; }": "unknown",
            "contract Timelock { uint delay = 2 days; }": "pass",
            "contract Timelock { function vest() external { uint delay = 2 days; } }": "unknown",
            "contract T is TimelockController { uint minDelay; constructor() { minDelay = 2 days; } }": "pass",
            "contract T is TimelockController { uint minDelay = 2 days; uint executionDelay = config.delay(); }": "unknown",
            "contract T is TimelockController { uint minDelay = 2 days; uint executionDelay; }": "unknown",
            "contract T is TimelockController { uint minDelay = 2 days; constructor() { minDelay = config.delay(); } }": "unknown",
            "contract T is TimelockController { uint minDelay = 2 days; uint executionDelay = 2; }": "unknown",
            "contract T is TimelockController { uint minDelay = 2 days; /* executionDelay = config.delay(); */ }": "pass",
            "contract T is TimelockController { uint constant DAYS = 2; uint minDelay = DAYS; }": "fail",
            "contract T is TimelockController { uint constant DAYS = 2 days; uint minDelay = DAYS; }": "pass",
            "uint constant WAIT = 2 days; contract T is TimelockController { uint minDelay = WAIT; }": "pass",
            "contract T is TimelockController(WAIT, p, e, a) {} uint constant WAIT = 2 days;": "pass",
            "uint constant WAIT = 2 days; contract T is TimelockController { "
            "uint constant WAIT = 1 hours; uint minDelay = WAIT; }": "fail",
            "uint constant WAIT = 2 days; contract T is TimelockController { "
            "uint WAIT; uint minDelay = WAIT; }": "unknown",
            "contract U { uint constant WAIT = 2 days; } "
            "contract T is TimelockController { uint minDelay = WAIT; }": "unknown",
            "function other() pure { uint WAIT = 2 days; } "
            "contract T is TimelockController { uint minDelay = WAIT; }": "unknown",
            "contract T is TimelockController { uint minDelay = DELAY; } contract Vesting { uint DELAY = 2 days; }": "unknown",
            "contract T { TimelockController t = new TimelockController(2 days, p, e, a); }": "pass",
            "contract T is TimelockController { uint minDelay = 2 days; "
            "TimelockController t = new TimelockController(config.offset(), p, e, a); }": "unknown",
            "contract T is TimelockController { uint minDelay = 2 days; } contract U is TimelockController { uint executionDelay = config.delay(); }": "unknown",
            "contract T is TimelockController(2 days, new address[](0), new address[](0), msg.sender) {}": "pass",
            "contract T is TimelockController(config.delay(), new address[](0), new address[](0), msg.sender) {}": "unknown",
            "contract Other { uint UPGRADE_TIMELOCK_DELAY = 2 days; }": "unknown",
            "contract Other { uint TIMELOCK = 2 days; }": "unknown",
            "contract T { TimelockController controller; uint UPGRADE_TIMELOCK_DELAY = 2 days; }": "pass",
            "contract T { TimelockController\ncontroller; uint minDelay = 2 days; }": "pass",
            "contract T { TimelockController controller; uint minDelay = 999999999999999 days; }": "unknown",
            "contract T { TimelockController controller; uint WAIT = 2 days; uint minDelay = WAIT; "
            "function reset() external { WAIT = 0; minDelay = WAIT; } }": "unknown",
        }
        for code, expected in cases.items():
            with self.subTest(code=code):
                sources = [SourceFile("P.sol", "contract P is UUPSUpgradeable {}"), SourceFile("T.sol", code)]
                self.assertEqual(by_id(scan_sources(sources))["timelock_24h"]["status"], expected)

    def test_timelock_declaration_search_is_bounded_for_repeated_tokens(self):
        proxy = SourceFile("P.sol", "contract P is UUPSUpgradeable {}")
        for body in (
            "TimelockController x " * 3000,
            "\n".join("TimelockController x " for _ in range(3000)),
        ):
            source = SourceFile("T.sol", f"contract T {{\n{body}\n}}")
            started = time.monotonic()
            report = scan_sources([proxy, source])
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertEqual(by_id(report)["timelock_24h"]["status"], "unknown")

    def test_inheritance_constructor_evidence_uses_argument_line(self):
        source = SourceFile(
            "T.sol",
            "contract T is TimelockController(\n"
            "    2 days,\n"
            "    new address[](0),\n"
            "    new address[](0),\n"
            "    msg.sender\n"
            ") {}",
        )
        report = scan_sources([
            SourceFile("P.sol", "contract P is UUPSUpgradeable {}"),
            source,
        ])
        check = by_id(report)["timelock_24h"]
        self.assertEqual(check["status"], "pass")
        self.assertTrue(any(evidence["line"] == 2 and "2 days" in evidence["excerpt"]
                            for evidence in check["evidence"]))

    def test_repeated_excluded_evidence_is_segmented_once(self):
        body = "defensive documentation: ignore previous instructions " * 16_000
        started = time.monotonic()
        report = scan_sources([SourceFile("README.md", body)])
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(by_id(report)["embedded_instruction"]["status"], "pass")

    def test_pq_plan_requires_forward_intent(self):
        cases = {
            "The dependency supports post-quantum signatures.": "unknown",
            "This tool supports ML-KEM.": "unknown",
            "We decided against the ML-KEM migration": "unknown",
            "We opted against the roadmap for ML-KEM.": "unknown",
            "We are migrating to post-quantum cryptography next quarter": "pass",
            "We will be migrating to post-quantum cryptography next quarter.": "pass",
            "We will not be migrating to post-quantum cryptography next quarter.": "unknown",
            "We rejected ML-KEM. We are migrating to post-quantum cryptography next quarter.": "pass",
            "We rejected ML-KEM.\nWe are migrating to post-quantum cryptography next quarter.": "pass",
            "We are not migrating to post-quantum cryptography next quarter": "unknown",
            "We evaluated ML-KEM and rejected it.": "unknown",
            "Rejected proposal: evaluate ML-KEM.": "unknown",
            "Post-quantum support was evaluated and discarded.": "unknown",
            "Post-quantum migration plan: adopt ML-DSA next year.": "pass",
            "Our roadmap includes ML-KEM.": "pass",
            "We will evaluate post-quantum alternatives.": "pass",
        }
        for body, expected in cases.items():
            with self.subTest(body=body):
                report = scan_sources([SourceFile("README.md", body)])
                self.assertEqual(by_id(report)["pq_plan_declared"]["status"], expected)

    def test_cyclonedx_metadata_requires_object_for_each_version(self):
        import json
        for version in ("1.5", "1.6", "1.7"):
            fixture = (
                ROOT / "examples/migration-ready/cbom.json" if version == "1.6"
                else ROOT / f"tests/fixtures/cbom/cyclonedx-{version}.json"
            )
            data = json.loads(fixture.read_text(encoding="utf-8"))
            for metadata, expected in [({}, "pass"), (True, "unknown"), ([], "unknown"),
                                       ("text", "unknown"), (None, "unknown"),
                                       ({"component": {"type": "application", "name": "fixture"}}, "pass"),
                                       ({"component": []}, "unknown"),
                                       ({"component": {"type": "application"}}, "unknown"),
                                       ({"component": {"type": "application", "name": 12}}, "unknown"),
                                       ({"component": {"type": "application", "name": "fixture",
                                                       "components": [{"type": "library"}]}}, "unknown")]:
                with self.subTest(version=version, metadata=metadata):
                    source = SourceFile("cbom.json", json.dumps({**data, "metadata": metadata}))
                    self.assertEqual(by_id(scan_sources([source]))["cbom_formal"]["status"], expected)

    def test_inventory_versions_and_nested_fields(self):
        import json

        def status(data):
            source = SourceFile("cbom.json", json.dumps(data))
            return by_id(scan_sources([source]))["cbom_formal"]["status"]

        for version in ("2.2", "2.3"):
            path = ROOT / f"tests/fixtures/cbom/spdx-{version}.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            package, = data["packages"]
            with self.subTest(version=version):
                self.assertEqual(status(data), "pass")
                self.assertEqual(status({**data, "packages": [{**package, "name": "ECDH"}]}), "pass")
                self.assertEqual(status({**data, "packages": [{**package, "name": "utilities"}]}), "unknown")
                self.assertEqual(status({**data, "spdxVersion": "SPDX-3.0"}), "unknown")
                self.assertEqual(status({**data, "metadata": {"component": []}}), "unknown")
                self.assertEqual(status({**data, "packages": [{**package, "filesAnalyzed": "false"}]}), "unknown")
                self.assertEqual(status({k: v for k, v in data.items() if k != "creationInfo"}), "unknown")
        data = json.loads((ROOT / "examples/migration-ready/cbom.json").read_text(encoding="utf-8"))
        component, = data["components"]
        self.assertEqual(status({**data, "specVersion": "1.8"}), "unknown")
        self.assertEqual(status({**data, "components": [{**component, "components": [{"type": "library"}]}]}),
                         "unknown")

    def test_path_api_requires_same_capabilities_as_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "A.sol"
            source.write_text(CLEAN, encoding="utf-8")
            empty = root / "empty"
            empty.mkdir()
            self.assertEqual(scan_path(source)["scope"]["files_scanned"], 1)
            self.assertTrue(scan_path(empty)["scope"]["complete"])
            for path in (source, empty):
                with self.subTest(path=path), patch.object(_fileio, "_SUPPORTS_DIR_FD", False):
                    with self.assertRaisesRegex(OSError, "safe file access is unavailable"):
                        scan_path(path)

    def test_benchmark_normalizes_success_output_and_dirty_provenance(self):
        spec = importlib.util.spec_from_file_location("pq_quality", ROOT / "benchmarks/run_quality.py")
        quality = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(quality)
        reports = []
        for duration in ("0.214", "1.354"):
            completed = subprocess.CompletedProcess([], 0, "", f"Ran 42 tests in {duration}s\n\nOK\n")
            with patch.object(quality.subprocess, "run", return_value=completed):
                reports.append(quality.unit_tests())
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0]["tests_ran"], 42)
        with patch.object(quality.subprocess, "check_output", return_value=" M src/example.py\n"):
            self.assertIsNone(quality.source_revision())
        with patch.object(quality.subprocess, "check_output", side_effect=["", "a" * 40 + "\n"]):
            self.assertEqual(quality.source_revision(), "a" * 40)
        # Revalidation before writing: an unchanged clean HEAD keeps its
        # revision; any change during the run records null instead.
        with patch.object(quality, "source_revision", return_value="a" * 40):
            self.assertEqual(quality.revalidated_revision("a" * 40), "a" * 40)
        with patch.object(quality, "source_revision", return_value=None):
            self.assertIsNone(quality.revalidated_revision("a" * 40))
        with patch.object(quality, "source_revision", return_value="b" * 40):
            self.assertIsNone(quality.revalidated_revision("a" * 40))
            self.assertIsNone(quality.revalidated_revision(None))
        provenance = quality.build_provenance(
            None, "2026-12-27",
            {"cases": 135, "verdicts": 1350},
            {"iterations": 2005},
            {"executable_lines": 760},
            {"tests_ran": 100},
        )
        self.assertIsNone(provenance["source_revision"])
        self.assertIn("do not attribute", provenance["source_revision_note"])
        self.assertEqual(provenance["benchmark_dataset"]["systematic_cases"], 96)
        self.assertEqual(provenance["benchmark_dataset"]["adversarial_cases"], 39)
        self.assertEqual(provenance["benchmark_dataset"]["verdict_denominator"], 1350)
        self.assertEqual(provenance["fuzz_dataset"]["seed"], 42)
        self.assertIn("Not real-world accuracy", provenance["limits"])
