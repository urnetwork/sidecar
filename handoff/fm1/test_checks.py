"""Private roster and evidence comparisons without execution or job control."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Checks(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.before, self.after, self.run_dir = (Path(sandbox.name, n) for n in ("old", "new", "run"))
        for d in (self.before, self.after, self.run_dir):
            d.mkdir()
        self.cases = {"sidecar": ["TestOne", "TestTwo"]}
        self.job = {"kind": "cases", "folder": "sidecar", "packages": self.cases,
                    "verify": ["TestOne"], "env": {"MODE": "a"},
                    "args": ["%lowgo", "test", "-tags", "hooks", "-run", "^(TestOne|TestTwo)$|^TestAlways", "."]}
        for d in (self.before, self.after):
            self.write(d, "go-jobs", {"hooks": self.job, "later": self.job})
            self.write(d, "selected", {"hooks": self.cases})
            self.write(d, "by-member", {"member": {"hooks": self.cases}})

    def write(self, directory, file, value):
        (directory / (file + ".json")).write_text(json.dumps(value))

    def compare(self, *args, error=False):
        p = subprocess.run([sys.executable, "-I", "-B", Path(__file__).with_name("review_checks.py"),
                            self.before, self.after, *args], text=True, capture_output=True)
        self.assertEqual(p.returncode, int(error), p.stderr or p.stdout)
        return json.loads(p.stdout)

    def test_superset_calls_out_overlays_and_manual_proof(self):
        job = json.loads(json.dumps(self.job))
        job["args"][5] = "^(TestTwo|TestOne|TestExtra)$|^TestAlways"
        job["args"][2:2] = ["-overlay", "%fixtures/inputs.json"]
        job["env"]["EXTRA"] = "x"
        job["packages"]["sidecar"].append("TestExtra")
        self.write(self.after, "go-jobs", {"hooks": job, "later": self.job, "extra": self.job})
        report = self.compare()
        self.assertEqual(report["added"], ["extra"])
        self.assertEqual(report["changed"], ["hooks"])
        self.assertEqual(report["added_inputs"], ["hooks"])
        self.assertIn("fixtures", report["manual"])
        self.assertFalse(report["authorized"])

    def test_lost_commands_and_profiles(self):
        for key, value in (("verify", []), ("folder", "sdk"), ("kind", "command"),
                           ("packages", {"sdk": ["TestOne", "TestTwo"]}), ("env", {"MODE": "b"})):
            self.write(self.after, "go-jobs", {"hooks": dict(self.job, **{key: value}), "later": self.job})
            self.compare(error=True)
        self.write(self.after, "go-jobs", {"hooks": self.job})
        self.compare(error=True)

    def test_discarded_selector_with_unchanged_inventory(self):
        for index, value in ((5, "^(TestOne)$|^TestAlways"), (5, "^(TestOne|TestTwo)$"),
                             (5, "^(TestOne|TestTwo).*"), (3, ""), (0, "go")):
            args = list(self.job["args"])
            args[index] = value
            self.write(self.after, "go-jobs", {"hooks": dict(self.job, args=args), "later": self.job})
            self.compare(error=True)

    def test_member_or_profile_loss(self):
        self.write(self.after, "by-member", {"member": {"plain": self.cases}})
        self.compare(error=True)
        self.write(self.after, "by-member", {"member": {"hooks": self.cases}})
        self.write(self.after, "selected", {"plain": self.cases})
        self.compare(error=True)

    def attempt(self, name, text="", code=None, passed=None):
        def append(file, value):
            with (self.run_dir / file).open("a") as stream:
                print(value, file=stream)
        append("commands", json.dumps({"name": name, "argv": ["never-execute"]}))
        data = text.encode()
        (self.run_dir / (name + ".log")).write_bytes(data)
        if code is not None:
            digest = hashlib.sha256(data).hexdigest()
            append("exits", f"time {name} exit={code} took=1s bytes={len(data)} sha256={digest}")
        if passed is not None:
            append("summary", f"time {name} passed={passed}")

    def test_independent_evidence_and_distinct_nonresults(self):
        self.attempt("fixtures", code=0, passed=0)
        self.attempt("hooks", "--- FAIL: TestOne\n--- FAIL: TestTwo\n--- SKIP: TestThree\n", 1)
        self.attempt("compile", "FAIL pkg [build failed]\n", 1)
        self.attempt("setup", "FAIL pkg [setup failed]\n", 1)
        self.attempt("cached", "ok pkg (cached)\n", 0, 0)
        self.attempt("pending", code=143)
        self.attempt("missing")
        report = self.compare("--run", self.run_dir)["observed"]
        self.assertEqual(report["failures"], {"hooks": ["TestOne", "TestTwo"]})
        self.assertEqual(report["skips"], {"hooks": ["TestThree"]})
        self.assertEqual(report["build"], ["compile"])
        self.assertEqual(report["setup"], ["setup"])
        self.assertEqual(report["exits"]["pending"], 143)
        self.assertEqual(report["cached_or_empty"], ["cached"])
        self.assertEqual(report["missing_exit"], ["missing"])
        self.assertEqual(report["unstarted"], ["later"])
        self.assertIn("fixtures", report["outside"])
        self.assertFalse((self.run_dir / "result.json").exists())

    def test_changed_evidence_and_duplicate_commands(self):
        self.attempt("hooks", "--- PASS: TestOne\n", 0, 1)
        self.compare("--run", self.run_dir)
        log = self.run_dir / "hooks.log"
        original = log.read_bytes()
        log.write_bytes(b"x" * len(original))
        self.compare("--run", self.run_dir, error=True)
        log.write_bytes(original)
        (self.run_dir / "summary").write_text("time hooks passed=2\n")
        self.compare("--run", self.run_dir, error=True)
        (self.run_dir / "summary").write_text("time hooks passed=1\n")
        self.attempt("hooks")
        self.compare("--run", self.run_dir, error=True)


if __name__ == "__main__":
    unittest.main()
