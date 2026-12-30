import copy
import json
import time
import unittest
from pathlib import Path
from syvorn_pq_check.scanner import SourceFile, _valid_cyclonedx, _valid_spdx, scan_sources, to_sarif

def by_id(report):
    return {c["id"]: c for c in report["checks"]}

def status(name, text, check):
    return by_id(scan_sources([SourceFile(name, text)]))[check]["status"]

class Reaudit2Tests(unittest.TestCase):
    def test_yaml_apostrophe_comment_is_ignored(self):
        self.assertNotEqual(status("c.yaml", "description: don't # BN254" + chr(10), "classical_precompiles"), "fail")
    def test_yaml_quoted_curve_still_detected(self):
        self.assertEqual(status("c.yaml", "curve: 'BN254'" + chr(10), "classical_precompiles"), "fail")
    def test_local_shadow_does_not_hide_global_wait(self):
        code = "contract P { function upgradeTo(address a) external {} } uint constant WAIT = 2 days; contract T is TimelockController { function f() external { uint WAIT; } uint minDelay = WAIT; }"
        self.assertEqual(status("T.sol", code, "timelock_24h"), "pass")
    def test_local_wait_value_is_used(self):
        code = chr(10).join(["contract P { function upgradeTo(address a) external {} }", "contract T is TimelockController {", "function f() external {", "uint WAIT = 2 days;", "new TimelockController(WAIT, p, e, a);", "}", "}"])
        self.assertEqual(status("T.sol", code, "timelock_24h"), "pass")
    def test_parameter_wait_is_unknown(self):
        code = "contract P { function upgradeTo(address a) external {} } contract T is TimelockController { function f(uint WAIT) external { uint minDelay = WAIT; } }"
        self.assertEqual(status("T.sol", code, "timelock_24h"), "unknown")
    def test_reassigned_wait_is_unknown(self):
        code = "contract P { function upgradeTo(address a) external {} } contract T is TimelockController { uint WAIT = 2 days; function f() external { WAIT = 0; } uint minDelay = WAIT; }"
        self.assertEqual(status("T.sol", code, "timelock_24h"), "unknown")
    def test_constructor_local_shadow_same_line_is_not_state_delay(self):
        proxy = "contract P { function upgradeTo(address a) external {} } "
        cases = {
            # State assigned in the constructor on the declaration line: pass.
            "contract T is TimelockController { uint minDelay; constructor() { minDelay = 2 days; } }": "pass",
            # Local shadow in the constructor: state stays uninitialized.
            "contract T is TimelockController { uint minDelay; constructor() { uint minDelay = 2 days; } }": "unknown",
            # Parameter shadow assigned in the constructor: not state evidence.
            "contract T is TimelockController { uint minDelay; constructor(uint minDelay) { minDelay = 2 days; } }": "unknown",
            # Local shadow does not override a verified state delay.
            "contract T is TimelockController { uint minDelay = 2 days; constructor() { uint minDelay = 1 hours; } }": "pass",
        }
        for code, expected in cases.items():
            with self.subTest(code=code):
                self.assertEqual(status("T.sol", proxy + code, "timelock_24h"), expected)
    def test_many_constructors_stay_fast(self):
        lines = ["contract P { function upgradeTo(address a) external {} }",
                 "contract T is TimelockController {",
                 "uint constant WAIT = 2 days;"]
        lines += ["new TimelockController(WAIT, p, e, a);"] * 4000
        lines.append("}")
        self.assertTrue(all(len(line) < 20000 for line in lines))
        start = time.monotonic()
        result = status("T.sol", chr(10).join(lines), "timelock_24h")
        self.assertLess(time.monotonic() - start, 5)
        # The delay is resolved, not merely fast: 4000 verified 2-day calls.
        self.assertEqual(result, "pass")
    def test_sarif_unknown_is_warning(self):
        report = scan_sources([SourceFile("T.sol", "contract P { function upgradeTo(address a) external {} } contract T is TimelockController { uint minDelay; }")])
        levels = {r["ruleId"]: r["level"] for r in to_sarif(report)["runs"][0]["results"]}
        self.assertEqual(levels.get("timelock_24h"), "warning")
    def test_cyclonedx_rejects_bad_serial_and_types(self):
        base = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [{"type": "cryptographic-asset", "name": "OpenSSL", "cryptoProperties": {"assetType": "algorithm"}}]}
        self.assertTrue(_valid_cyclonedx(copy.deepcopy(base)))
        for mutate in (lambda d: d.update(serialNumber=7), lambda d: d.update(serialNumber="urn:uuid:nope"), lambda d: d.update(metadata={"component": True}), lambda d: d.update(extra=1), lambda d: d["components"][0].update(type="bogus"), lambda d: d["components"][0].update(cryptoProperties={"assetType": "bogus"})):
            data = copy.deepcopy(base)
            mutate(data)
            self.assertFalse(_valid_cyclonedx(data))
    def test_spdx_rejects_bad_types(self):
        base = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "doc", "documentNamespace": "https://example.invalid/doc", "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: x"]}, "packages": [{"name": "OpenSSL", "SPDXID": "SPDXRef-Package-OpenSSL", "downloadLocation": "NOASSERTION", "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}]}]}
        self.assertTrue(_valid_spdx(copy.deepcopy(base)))
        for mutate in (lambda d: d["packages"][0].update(name=7), lambda d: d["packages"][0]["checksums"][0].update(checksumValue="zz"), lambda d: d.update(relationships=[{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "BOGUS", "relatedSpdxElement": "SPDXRef-Package-OpenSSL"}])):
            data = copy.deepcopy(base)
            mutate(data)
            self.assertFalse(_valid_spdx(data))

    def test_parameter_shadow_same_line_call_and_close_brace(self):
        proxy = "contract P { function upgradeTo(address a) external {} } "
        wait = "uint constant WAIT = 2 days; "
        cases = {
            # Parameter WAIT shadows the file constant; call and the closing
            # brace share a line, so the shadow is still active at the call.
            "contract T is TimelockController { function f(uint WAIT) external { new TimelockController(WAIT, p, e, a); } }": "unknown",
            "contract T is TimelockController { constructor(uint WAIT) { new TimelockController(WAIT, p, e, a); } }": "unknown",
            # Clean twin: no shadow, the constant delay verifies.
            "contract T is TimelockController { function f() external { new TimelockController(WAIT, p, e, a); } }": "pass",
        }
        for code, expected in cases.items():
            with self.subTest(code=code):
                self.assertEqual(status("T.sol", proxy + wait + code, "timelock_24h"), expected)
    def test_block_shadow_scope_stack(self):
        proxy = "contract P { function upgradeTo(address a) external {} } "
        cases = {
            # Shadow inside a block ends with the block: the later write is
            # a state write conflicting with the declared 2-day delay.
            "contract T is TimelockController { uint minDelay = 2 days; function f() external { { uint minDelay = 2 days; } minDelay = 0; } }": "unknown",
            # Write while the shadow is active stays discarded, including a
            # declaration and write in the same segment.
            "contract T is TimelockController { uint minDelay = 2 days; function f() external { { uint minDelay; minDelay = 0; } } }": "pass",
            "contract T is TimelockController { uint minDelay = 2 days; function f() external { uint minDelay; minDelay = 0; } }": "pass",
            # Clean twin: no shadow, no later write.
            "contract T is TimelockController { uint minDelay = 2 days; function f() external { } }": "pass",
            # An outer local is restored, count and values, after an inner
            # block shadowed it.
            "contract T is TimelockController { function f() external { uint WAIT = 2 days; { uint WAIT = 0; } new TimelockController(WAIT, p, e, a); } }": "pass",
        }
        for code, expected in cases.items():
            with self.subTest(code=code):
                self.assertEqual(status("T.sol", proxy + code, "timelock_24h"), expected)
    def test_inventory_enum_types_do_not_crash(self):
        cdx = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "components": [{"type": "cryptographic-asset", "name": "OpenSSL",
                               "cryptoProperties": {"assetType": "algorithm"}}]}
        self.assertTrue(_valid_cyclonedx(copy.deepcopy(cdx)))
        cdx_mutations = [
            lambda d: d.update(specVersion=["1.6"]),
            lambda d: d.update(specVersion={"version": "1.6"}),
            lambda d: d.update(**{"$schema": ["http://cyclonedx.org/schema/bom-1.6.schema.json"]}),
            lambda d: d["components"][0].update(type=[]),
            lambda d: d["components"][0].update(scope={}),
            lambda d: d["components"][0].update(hashes=[{"alg": [], "content": "aa"}]),
            lambda d: d["components"][0].update(cryptoProperties={"assetType": []}),
            lambda d: d["components"][0].update(licenses=[{"expression": "MIT", "acknowledgement": []}]),
            lambda d: d["components"][0].update(externalReferences=[{"type": {}, "url": "https://example.invalid"}]),
            lambda d: d.update(metadata={"lifecycles": [{"phase": []}]}),
            lambda d: d.update(compositions=[{"aggregate": []}]),
        ]
        for mutate in cdx_mutations:
            data = copy.deepcopy(cdx)
            mutate(data)
            self.assertFalse(_valid_cyclonedx(data), data)
        # Through the scanner the verdict is an honest unknown, not a crash.
        bad = dict(cdx, specVersion=["1.6"])
        self.assertEqual(status("cbom.json", json.dumps(bad), "cbom_formal"), "unknown")
        spdx = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "doc", "documentNamespace": "https://example.invalid/doc", "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: x"]}, "packages": [{"name": "OpenSSL", "SPDXID": "SPDXRef-Package-OpenSSL", "downloadLocation": "NOASSERTION", "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}]}]}
        self.assertTrue(_valid_spdx(copy.deepcopy(spdx)))
        spdx_mutations = [
            lambda d: d.update(spdxVersion=["SPDX-2.3"]),
            lambda d: d.update(spdxVersion={"version": "SPDX-2.3"}),
            lambda d: d["packages"][0]["checksums"][0].update(algorithm=[]),
            lambda d: d["packages"][0].update(primaryPackagePurpose=[]),
            lambda d: d["packages"][0].update(externalRefs=[{"referenceCategory": {}, "referenceType": "cpe23Type", "referenceLocator": "x"}]),
            lambda d: d.update(files=[{"fileName": "./a.c", "SPDXID": "SPDXRef-File-a", "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}], "fileTypes": [[]]}]),
            lambda d: d.update(relationships=[{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": {}, "relatedSpdxElement": "SPDXRef-Package-OpenSSL"}]),
            lambda d: d.update(annotations=[{"annotationType": [], "annotator": "Tool: x", "annotationDate": "2026-01-01T00:00:00Z", "comment": "x"}]),
        ]
        for mutate in spdx_mutations:
            data = copy.deepcopy(spdx)
            mutate(data)
            self.assertFalse(_valid_spdx(data), data)
        bad = dict(spdx, spdxVersion=["SPDX-2.3"])
        self.assertEqual(status("sbom.spdx.json", json.dumps(bad), "cbom_formal"), "unknown")
    def test_cyclonedx_schema_property(self):
        def doc(version, schema=None):
            data = {"bomFormat": "CycloneDX", "specVersion": version,
                    "components": [{"type": "library", "name": "OpenSSL"}]}
            if schema is not None:
                data["$schema"] = schema
            return data
        for version in ("1.5", "1.6", "1.7"):
            # Absence of $schema is fine in every version.
            self.assertTrue(_valid_cyclonedx(doc(version)), version)
            self.assertTrue(_valid_cyclonedx(
                doc(version, f"http://cyclonedx.org/schema/bom-{version}.schema.json")), version)
        # In 1.5 only the exact official URL is accepted.
        self.assertFalse(_valid_cyclonedx(doc("1.5", "https://example.invalid/bom.json")))
        self.assertFalse(_valid_cyclonedx(
            doc("1.5", "http://cyclonedx.org/schema/bom-1.6.schema.json")))
    def test_spdx_official_package_fields(self):
        fixture = Path(__file__).parent / "fixtures/cbom/spdx-2.3.json"
        data = json.loads(fixture.read_text(encoding="utf-8"))
        data["packages"][0].update(
            packageFileName="openssl.tar.gz",
            packageVerificationCode={"packageVerificationCodeValue": "a" * 40,
                                     "packageVerificationCodeExcludedFiles": ["./x"]},
            primaryPackagePurpose="OPERATING_SYSTEM")
        self.assertTrue(_valid_spdx(copy.deepcopy(data)))
        self.assertEqual(status("sbom.spdx.json", json.dumps(data), "cbom_formal"), "pass")
        for purpose in ("PLATFORM", "OPERATING-SYSTEM"):
            bad = copy.deepcopy(data)
            bad["packages"][0]["primaryPackagePurpose"] = purpose
            self.assertFalse(_valid_spdx(bad), purpose)
        bad = copy.deepcopy(data)
        bad["packages"][0]["packageFileName"] = []
        self.assertFalse(_valid_spdx(bad))
        bad = copy.deepcopy(data)
        bad["packages"][0]["packageVerificationCode"] = {"packageVerificationCodeValue": "zz"}
        self.assertFalse(_valid_spdx(bad))

if __name__ == "__main__":
    unittest.main()
