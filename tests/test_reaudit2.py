import copy
import time
import unittest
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
        code = "contract P { function upgradeTo(address a) external {} } contract T is TimelockController { " + (chr(10).join(["TimelockController(WAIT, p, e, a);"] * 4000)) + "uint minDelay = 2 days; }"
        start = time.monotonic()
        status("T.sol", code, "timelock_24h")
        self.assertLess(time.monotonic() - start, 5)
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

if __name__ == "__main__":
    unittest.main()
