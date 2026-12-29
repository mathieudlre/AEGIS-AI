import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

spec = importlib.util.spec_from_file_location("audit", Path(__file__).parents[1] / "audit_python.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.vuln = {"id": "CVE-2026-137940", "fix_versions": []}
        self.dep = {"name": "pillow", "version": "13.0.0", "vulns": [self.vuln]}
        self.register = "CVE-2026-137940\tpip-audit\tpillow==13.0.0\t2026-12-29\t2027-01-05"

    def check(self, code=1, today="2026-12-29", expected=None):
        with redirect_stdout(io.StringIO()):
            audit.evaluate(code, json.dumps({"dependencies": [self.dep]}), self.register,
                           today, expected or {"pillow==13.0.0"})

    def test_exact_finding_within_window(self):
        self.check()
        self.check(today="2027-01-04")

    def test_dates(self):
        for day in ("2026-12-28", "2027-01-05", "2027-03-01"):
            with self.subTest(day=day), self.assertRaises(ValueError):
                self.check(today=day)

    def test_no_extension_or_missing_approval(self):
        for self.register in (self.register.replace("01-05", "01-06"), ""):
            with self.assertRaises(ValueError):
                self.check()

    def test_other_package_or_version(self):
        for name, version in (("other", "13.0.0"), ("pillow", "12.0.0")):
            self.dep.update(name=name, version=version)
            with self.assertRaises(ValueError):
                self.check(expected={name + "==" + version})

    def test_new_finding(self):
        self.dep["vulns"].append({"id": "OTHER", "fix_versions": []})
        with self.assertRaises(ValueError):
            self.check()

    def test_fix_available(self):
        self.vuln["fix_versions"] = ["13.1.0"]
        with self.assertRaises(ValueError):
            self.check()

    def test_incomplete_or_failed_audit(self):
        with self.assertRaises(ValueError):
            self.check(code=2)
        with self.assertRaises(ValueError):
            self.check(expected={"pillow==13.0.0", "missing==1"})
        self.dep["skip_reason"] = "offline"
        with self.assertRaises(ValueError):
            self.check()

    def test_clean_audit_without_exception(self):
        self.register = ""
        self.dep["vulns"] = []
        self.check(code=0, today="2027-01-05")
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
