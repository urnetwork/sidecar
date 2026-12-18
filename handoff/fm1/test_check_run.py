"""Verify check evidence across lost output pipes and interrupted observers."""
import json
import os
from pathlib import Path
import shutil
import signal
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


class ShardTest(unittest.TestCase):
    """All log readers, child processes and directory locks belong to this fixture."""

    def setUp(self):
        """Use the real check command against a tiny direct tip-shard replacement."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root / "job"
        self.runner = [sys.executable, "-I", Path(__file__).with_name("check-run")]
        self.profile = "root-hooks"
        self.logs = self.root / ".stack/scratch/tip-shards" / self.profile
        self.logs.mkdir(parents=True)
        self.log = self.logs / ("1" * 40 + ".log")
        self.log.write_text("prior evidence\n")
        self.shard = self.root / ".stack/tools/tip-shard"
        self.shard.parent.mkdir()
        self.shard.write_text('#!/bin/bash\necho launched >> launched\n')
        self.shard.chmod(0o755)
        self.argv = [str(self.shard), self.profile]
        self.next = self.root / "next"

    def stale(self):
        """Model a legacy wrapper whose PID no longer identifies the recorded process."""
        self.out.mkdir()
        (self.out / "running.json").write_text(json.dumps(
            dict(pid=os.getpid(), started="stale", argv=self.argv, cwd=str(self.root))))

    def status(self, env=None):
        """The previous attempt can remain incomplete even when the profile is busy."""
        raw = subprocess.check_output(self.runner + ["--status", self.out], env=env, text=True)
        return json.loads(raw)

    def attempt(self, profile=None, env=None):
        """Use a fresh attempt path so only the shard activity prevents a duplicate."""
        return subprocess.run(self.runner + [self.next, self.shard, profile or self.profile],
                              cwd=self.root, capture_output=True, env=env, text=True, timeout=30)

    def wait_for(self, path):
        """File publication is the readiness barrier. Time bounds a broken fixture."""
        stop = time.monotonic() + 20
        while not path.exists():
            self.assertLess(time.monotonic(), stop, path)
            time.sleep(0.025)

    def test_other_revision_writer_does_not_complete_or_reopen_stale_attempt(self):
        """Block the whole profile without claiming the newer writer belongs to this attempt."""
        self.stale()
        other = self.logs / ("2" * 40 + ".log")
        with other.open("w"):
            report = self.status()
            self.assertEqual(report["state"], "shard-active")
            self.assertEqual(report["attempt"], "incomplete")
            self.assertEqual(report["profile"], self.profile)
            self.assertNotIn("exit", report)
            self.assertEqual([row["log"] for row in report["writers"]], [other.name])
            self.assertEqual(report["writers"][0]["pid"], os.getpid())
            self.assertTrue(report["writers"][0]["started"])
            self.assertNotEqual(self.attempt().returncode, 0)
            self.assertFalse(self.next.exists())
        with other.open("r"):
            self.assertEqual(self.status()["state"], "incomplete")
            self.assertEqual(self.attempt().returncode, 0)
        self.assertEqual(self.log.read_text(), "prior evidence\n")
        self.assertEqual((self.root / "launched").read_text(), "launched\n")
        self.assertFalse((self.out / "result.json").exists())

    def test_profile_isolation(self):
        """A writer in root-hooks cannot block root-plain."""
        with self.log.open("a"):
            self.assertEqual(self.attempt("root-plain").returncode, 0)

    def test_inspection_and_admission_are_serialized(self):
        """Pause before the first spawn. No other launcher may pass an idle writer check."""
        tools = self.root / "bin"
        tools.mkdir()
        os.mkfifo(self.root / "release")
        release = os.open(self.root / "release", os.O_RDWR)
        self.addCleanup(os.close, release)
        monitor = tools / "lsof"
        monitor.write_text(f'''#!/bin/bash
echo inspecting > entered
read -r line < release
exec "{shutil.which("lsof")}" "$@"
''')
        monitor.chmod(0o755)
        env = dict(os.environ, PATH=str(tools) + ":" + os.environ["PATH"])
        with subprocess.Popen(self.runner + [self.out, *self.argv], env=env, cwd=self.root) as job:
            try:
                self.wait_for(self.root / "entered")
                self.assertFalse(self.out.exists())
                duplicate = self.attempt()
                self.assertNotEqual(duplicate.returncode, 0)
                self.assertIn("active", duplicate.stderr)
                self.assertFalse(self.next.exists())
            finally:
                os.write(release, b"release\n")
            self.assertEqual(job.wait(timeout=30), 0)
        self.assertEqual((self.root / "launched").read_text(), "launched\n")

    def test_submission_gap_and_final_receipt_are_distinct(self):
        """A write before PID publication identifies the profile. A result remains exact."""
        self.out.mkdir()
        (self.out / "submission.json").write_text(json.dumps(dict(argv=self.argv, cwd=str(self.root))))
        with self.log.open("a"):
            self.assertEqual(self.status()["state"], "shard-active")
            final = dict(argv=self.argv, cwd=str(self.root), state="finished", exit=17)
            (self.out / "result.json").write_text(json.dumps(final))
            self.assertEqual(self.status(), final)
            self.assertNotEqual(self.attempt().returncode, 0)
            self.assertEqual(self.status(), final)

    def test_unreliable_inspection_never_licenses_a_new_launch(self):
        """Missing lsof, silent failure and malformed output all require reconciliation."""
        self.stale()
        tools = self.root / "bin"
        tools.mkdir()
        (tools / "ps").symlink_to(shutil.which("ps"))
        env = dict(os.environ, PATH=str(tools))
        for body in (None, "exit 1", "exit 0", "echo bad", "echo lost >&2; exit 2"):
            if body:
                (tools / "lsof").write_text("#!/bin/bash\n" + body + "\n")
                (tools / "lsof").chmod(0o755)
            self.assertEqual(self.status(env)["state"], "unknown")
            self.assertNotEqual(self.attempt(env=env).returncode, 0)
            self.assertFalse(self.next.exists())

    def test_lost_reporter_before_first_log_open(self):
        """A child inherits admission through the launch gap and cannot issue a verdict alone."""
        os.mkfifo(self.root / "release")
        release = os.open(self.root / "release", os.O_RDWR)
        self.addCleanup(os.close, release)
        self.shard.write_text('#!/bin/bash\ntest ! -e ready || exit 0\necho $$ > ready\n'
                              'read -r line < release\ntouch ended\n')
        with subprocess.Popen(self.runner + [self.out, *self.argv], cwd=self.root) as job:
            try:
                self.wait_for(self.out / "running.json")
                self.wait_for(self.root / "ready")
                self.assertEqual(self.status()["state"], "running")
                job.kill()
                job.wait(timeout=20)
                self.assertNotEqual(self.attempt().returncode, 0)
                report = self.status()
                self.assertEqual(report["state"], "shard-active")
                self.assertEqual(report["writers"], [])
                self.assertEqual(report["attempt"], "incomplete")
            finally:
                os.write(release, b"release\nrelease\n")
                if (self.root / "ready").exists():
                    self.wait_for(self.root / "ended")
        self.assertFalse((self.out / "result.json").exists())

    def test_reaped_wrapper_leaves_live_writer(self):
        """Kill only these two synthetic reporting processes and leave a writer behind."""
        os.mkfifo(self.root / "release")
        release = os.open(self.root / "release", os.O_RDWR)
        self.addCleanup(os.close, release)
        self.shard.write_text(f'''#!/bin/bash
test ! -e ready || exit 0
(
    echo ready > ready
    read -r line < release
    echo completed
    exec 1>&- 2>&-
    touch ended
) >> "{self.log}" 2>&1 &
echo $! > writer
wait "$!"
''')
        with subprocess.Popen(self.runner + [self.out, *self.argv], cwd=self.root) as job:
            try:
                self.wait_for(self.out / "running.json")
                self.wait_for(self.root / "writer")
                self.wait_for(self.root / "ready")
                wrapper = self.status()["pid"]
                job.kill()
                job.wait(timeout=20)
                os.kill(wrapper, signal.SIGKILL)
                result = self.status()
                self.assertEqual(result["state"], "shard-active")
                self.assertEqual(result["attempt"], "incomplete")
                self.assertEqual([row["pid"] for row in result["writers"]],
                                 [int((self.root / "writer").read_text())])
                self.assertNotIn("exit", result)
                self.assertNotEqual(self.attempt().returncode, 0)
                self.assertFalse(self.next.exists())
            finally:
                os.write(release, b"release\nrelease\n")
                if (self.root / "ready").exists():
                    self.wait_for(self.root / "ended")
        self.assertIn("completed", self.log.read_text())
        self.assertFalse((self.out / "result.json").exists())


if __name__ == "__main__":
    unittest.main()
