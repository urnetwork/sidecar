"""Verify check evidence across lost output pipes and interrupted observers."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


class CheckRunTest(unittest.TestCase):
    """A completed command, a running process and a missing result are distinct."""

    def setUp(self):
        """Use a fresh evidence root away from the live queue."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / "job"
        self.runner = [sys.executable, "-I", Path(__file__).with_name("check-run")]

    def status(self):
        """Query the saved result or check the still-live child process."""
        raw = subprocess.check_output(self.runner + ["--status", self.out], text=True)
        return json.loads(raw)

    def test_closed_output_keeps_log_and_exit(self):
        """Dropping the parent terminal cannot break a check's pipeline or erase later steps."""
        script = 'set -eo pipefail; echo first | tee first.txt; echo "$1" >&2; exit 6'
        with subprocess.Popen(self.runner + [self.out, "/bin/bash", "-c", script, "fixture", "two words"],
                              cwd=self.out.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as job:
            job.stdout.close()
            self.assertEqual(job.wait(timeout=15), 6)
        report = self.status()
        self.assertEqual(report["state"], "finished")
        self.assertEqual(report["exit"], 6)
        self.assertEqual(report["argv"][-1], "two words")
        self.assertEqual((self.out / "output.log").read_text(), "first\ntwo words\n")
        self.assertEqual((self.out.parent / "first.txt").read_text(), "first\n")

    def test_live_process_and_competing_observer(self):
        """A second caller cannot launch the same job or overwrite the first receipt."""
        release = self.out.parent / "release"
        command = self.runner + [self.out, "/bin/bash", "-c", 'while [ ! -f "$1" ]; do sleep 0.05; done',
                                 "fixture", release]
        with subprocess.Popen(command) as job:
            try:
                stop = time.monotonic() + 10
                while not (self.out / "running.json").exists():
                    self.assertLess(time.monotonic(), stop)
                    self.assertIsNone(job.poll())
                    time.sleep(0.025)
                report = self.status()
                self.assertEqual(report["state"], "running")
                self.assertGreater(report["pid"], 0)
                self.assertNotIn("exit", report)
                other = subprocess.run(self.runner + [self.out, "/usr/bin/false"], capture_output=True)
                self.assertNotEqual(other.returncode, 0)
                self.assertEqual(self.status(), report)
            finally:
                release.touch()
            self.assertEqual(job.wait(timeout=10), 0)
        self.assertEqual(self.status()["exit"], 0)

    def test_missing_evidence_and_reused_pid(self):
        """A closed console and a stale PID cannot be mistaken for an exit."""
        self.out.mkdir()
        (self.out / "output.log").write_text("PASS\n")
        self.assertEqual(self.status()["state"], "incomplete")
        (self.out / "running.json").write_text(json.dumps({"pid": 1, "started": "stale"}))
        self.assertEqual(self.status()["state"], "incomplete")
        self.assertNotIn("exit", self.status())

    def test_launch_failure(self):
        """A missing command cannot be accepted as a test result."""
        result = subprocess.run(self.runner + [self.out, self.out / "missing"], capture_output=True)
        self.assertEqual(result.returncode, 127)
        self.assertEqual(self.status()["state"], "launch-failed")
        self.assertIn("missing", (self.out / "output.log").read_text())


if __name__ == "__main__":
    unittest.main()
