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


class DetachedTest(unittest.TestCase):
    """The terminal may disappear after a finite command has been admitted."""

    def setUp(self):
        """Keep all process observations and interruptions inside this fixture."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.runner = [sys.executable, "-I", Path(__file__).with_name("check-run").resolve()]
        self.out = self.root / "one"
        self.start = [*self.runner, "--detach", self.out]
        self.hold = [sys.executable, "-I", "-c", """
import os, sys, time
from pathlib import Path
assert not sys.stdin.isatty() and sys.stdin.read(1) == ""
assert not sys.stdout.isatty() and not sys.stderr.isatty()
with open("ready.tmp", "x") as f:
    print(os.getpid(), file=f)
Path("ready.tmp").replace("ready")
end = time.monotonic() + 30
while not Path("release").exists():
    assert time.monotonic() < end
    time.sleep(0.025)
print(os.environ["CHECK_FIXTURE"], sys.argv[1], flush=True)
print("last line", file=sys.stderr)
Path("ended").touch()
sys.exit(19)
""", "exact argument"]
        self.env = dict(os.environ, CHECK_FIXTURE="retained")
        self.addCleanup(self.release)

    def release(self):
        """On failure release any synthetic command before its files are removed."""
        (self.root / "release").touch()
        if (self.root / "ready").exists():
            self.wait_for(self.root / "ended")

    def wait_for(self, path):
        """Bound missing evidence without assuming a particular scheduler."""
        end = time.monotonic() + 20
        while not path.exists():
            self.assertLess(time.monotonic(), end, path)
            time.sleep(0.025)

    def call(self, argv):
        """The submitter must exit and close both host pipes before work is released."""
        return subprocess.run(argv, cwd=self.root, env=self.env, capture_output=True, text=True, timeout=15)

    def status(self):
        """Use the same durable status query that a later caller would use."""
        return json.loads(self.call([*self.runner, "--status", self.out]).stdout)

    def test_fresh_session_and_exact_receipt(self):
        """A busy child owns no terminal pipes, preserves its inputs and returns its real code."""
        ack = self.call([*self.start, *self.hold])
        self.assertEqual(ack.returncode, 0, ack.stderr)
        accepted = json.loads(ack.stdout)
        self.assertEqual(accepted["state"], "accepted")
        self.assertNotIn("exit", accepted)
        self.wait_for(self.root / "ready")
        report = self.status()
        self.assertEqual(report["state"], "running")
        self.assertTrue(report["detached"])
        self.assertEqual(report["reporter"], accepted["reporter"])
        self.assertEqual(report["pid"], int((self.root / "ready").read_text()))
        supervisor = report["reporter"]["pid"]
        self.assertEqual(os.getsid(report["pid"]), supervisor)
        self.assertEqual(os.getpgid(report["pid"]), supervisor)
        self.assertNotEqual(os.getsid(0), supervisor)
        self.assertEqual(report["argv"], self.hold)
        self.assertEqual(Path(report["cwd"]), self.root)
        for command in (self.start, [*self.runner, self.out]):
            self.assertNotEqual(self.call([*command, "/usr/bin/true"]).returncode, 0)
        self.assertFalse((self.out / "result.json").exists())
        self.release()
        self.wait_for(self.out / "result.json")
        result = self.status()
        self.assertEqual(result["state"], "finished")
        self.assertEqual(result["exit"], 19)
        self.assertEqual(result["pid"], report["pid"])
        self.assertEqual((self.out / "output.log").read_text(), "retained exact argument\nlast line\n")
        self.assertEqual((self.out / "supervisor.log").read_text(), "")

    def test_lost_terminal_and_signal(self):
        """An abandoned acknowledgment must not kill the reporter or hide a signal."""
        with subprocess.Popen([*self.start, *self.hold], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env=self.env, cwd=self.root) as caller:
            caller.stdout.close()
            self.assertEqual(caller.wait(timeout=15), 0)
        self.wait_for(self.root / "ready")
        self.release()
        self.wait_for(self.out / "result.json")
        self.assertEqual(self.status()["exit"], 19)
        other = self.root / "signal"
        self.assertEqual(self.call([*self.runner, "--detach", other, "/bin/bash", "-c",
                                    "kill -TERM $$"]).returncode, 0)
        self.wait_for(other / "result.json")
        result = json.loads((other / "result.json").read_text())
        self.assertEqual((result["state"], result["exit"], result["signal"]), ("finished", 143, 15))

    def test_interrupted_submitter(self):
        """Kill the local client during startup and recover the real result from disk."""
        tools = self.root / "bin"
        tools.mkdir()
        marker = self.root / "inspecting"
        resume = self.root / "resume"
        ps = tools / "ps"
        ps.write_text(f"""#!/bin/bash
if [ ! -f inspecting ]; then
    echo "$PPID" > inspecting.tmp
    mv inspecting.tmp inspecting
    while [ ! -f resume ]; do (( SECONDS < 30 )) || exit 1; sleep .05; done
fi
exec "{shutil.which('ps')}" "$@"
""")
        ps.chmod(0o755)
        env = dict(self.env, PATH=str(tools) + os.pathsep + os.environ["PATH"])
        with subprocess.Popen([*self.start, *self.hold], env=env, cwd=self.root,
                              start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as caller:
            try:
                self.wait_for(marker)
                self.assertIsNone(caller.poll())
                reporter = int(marker.read_text())
                self.assertEqual(os.getsid(reporter), reporter)
                self.assertNotEqual(reporter, os.getsid(caller.pid))
                caller.kill()
                caller.wait(timeout=10)
            finally:
                resume.touch()
        self.wait_for(self.root / "ready")
        self.wait_for(self.out / "running.json")
        self.assertEqual(self.status()["reporter"]["pid"], reporter)
        self.release()
        self.wait_for(self.out / "result.json")
        self.assertEqual(self.status()["exit"], 19)

    def test_simultaneous_admission(self):
        """Two competing callers can accept only one command in an attempt."""
        argv = [*self.start, *self.hold]
        opts = dict(cwd=self.root, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        with subprocess.Popen(argv, **opts) as first, subprocess.Popen(argv, **opts) as second:
            replies = [job.communicate(timeout=15)[0] for job in (first, second)]
            codes = [first.returncode, second.returncode]
            self.assertEqual(codes.count(0), 1, replies)
            self.assertIn(b"already exists", replies[1 - codes.index(0)])
        self.wait_for(self.root / "ready")
        self.release()
        self.wait_for(self.out / "result.json")
        self.assertEqual(self.status()["exit"], 19)

    def test_missing_command_is_not_accepted(self):
        """A command that never started has an explicit failed-launch result."""
        failed = self.call([*self.start, self.root / "missing"])
        self.assertEqual(failed.returncode, 127)
        self.assertNotIn("accepted", failed.stdout)
        self.assertEqual(self.status()["state"], "launch-failed")

    def test_missing_start_time(self):
        """Missing ps data gives an uncertain start and never launches a replacement."""
        unavailable = self.root / "empty"
        unavailable.mkdir()
        self.env["PATH"] = str(unavailable)
        reply = self.call([*self.start, *self.hold])
        self.assertNotEqual(reply.returncode, 0)
        notice = json.loads(reply.stderr)
        self.assertEqual(notice["state"], "unknown")
        self.assertIsNone(notice["started"])
        self.assertIsNone(notice["reporter"]["started"])
        self.assertNotIn("exit", notice)
        self.wait_for(self.root / "ready")
        self.env["PATH"] = os.environ["PATH"]
        self.assertEqual(self.status()["state"], "unknown")
        self.assertNotEqual(self.call([*self.start, *self.hold]).returncode, 0)
        self.assertFalse((self.out / "result.json").exists())
        self.release()
        self.wait_for(self.out / "result.json")
        result = self.status()
        self.assertEqual((result["state"], result["exit"]), ("finished", 19))
        self.assertEqual(result["pid"], int((self.root / "ready").read_text()))

    def test_lost_supervisor(self):
        """A surviving ordinary command without a reporter has no verdict."""
        self.assertEqual(self.call([*self.start, *self.hold]).returncode, 0)
        self.wait_for(self.root / "ready")
        report = self.status()
        self.assertEqual(report["pid"], int((self.root / "ready").read_text()))
        self.assertEqual(os.getsid(report["pid"]), report["reporter"]["pid"])
        os.kill(report["reporter"]["pid"], signal.SIGKILL)
        end = time.monotonic() + 15
        while (lost := self.status())["state"] == "running":
            self.assertLess(time.monotonic(), end)
            time.sleep(0.025)
        self.assertEqual(lost["state"], "incomplete")
        self.assertTrue(lost["command_active"])
        self.assertNotIn("exit", lost)
        self.assertNotEqual(self.call([*self.start, "/usr/bin/true"]).returncode, 0)
        self.release()
        self.assertFalse((self.out / "result.json").exists())

    def test_shard_admission_is_shared(self):
        """Direct shards retain their existing admission lock under either interface."""
        tool = self.root / ".stack/tools/tip-shard"
        tool.parent.mkdir(parents=True)
        tool.write_text("#!/bin/bash\necho $$ > ready\n"
                        "while [ ! -f release ]; do (( SECONDS < 30 )) || exit 1; sleep .05; done\ntouch ended\n")
        tool.chmod(0o755)
        argv = [tool, "root-plain"]
        logs = self.root / ".stack/scratch/tip-shards/root-plain"
        logs.mkdir(parents=True)
        with (logs / ("a" * 40 + ".log")).open("w"):
            self.assertNotEqual(self.call([*self.start, *argv]).returncode, 0)
            self.assertFalse(self.out.exists())
        self.assertEqual(self.call([*self.start, *argv]).returncode, 0)
        self.wait_for(self.root / "ready")
        other = self.root / "other"
        for args in ([], ["--detach"]):
            retry = self.call([*self.runner, *args, other, *argv])
            self.assertNotEqual(retry.returncode, 0)
            self.assertIn("active", retry.stderr)
            self.assertFalse(other.exists())
        self.release()
        self.wait_for(self.out / "result.json")
        self.assertEqual(self.status()["exit"], 0)


if __name__ == "__main__":
    unittest.main()
