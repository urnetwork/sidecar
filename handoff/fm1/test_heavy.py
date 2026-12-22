"""Run the heavy wrapper on private process records and synthetic commands."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest


class AdmissionTest(unittest.TestCase):
    """Verify actual starts, cancellation, exit codes and physical pressure holds."""

    def setUp(self):
        """Keep every record and pressure fixture confined to a fresh directory."""
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.stack = self.root / ".stack"
        for name in ("state", "tools", "scratch"):
            (self.stack / name).mkdir(parents=True)
        self.jobs = []
        self.addCleanup(self.stop)
        # Earlier installations use these settings. They must not gate this wrapper.
        for suffix in ("", "-tip"):
            (self.stack / ("state/heavy-slots" + suffix)).write_text("1\n")
        tools = Path(os.environ.get("FM1_TEST_TOOLS", Path(__file__).parent)).resolve()
        source = (tools / "heavy-slot").read_text()
        self.assertIn("ROOT=/Users/builder/urnetwork-sidecar\n", source)
        self.runner = self.stack / "tools/heavy-slot"
        self.runner.write_text(source.replace("/Users/builder/urnetwork-sidecar", str(self.root))
                               .replace("sleep 30", "sleep 0.05")
                               .replace("sysctl -n kern.memorystatus_vm_pressure_level",
                                        'printf "%s\\n" "$$" >> "$ROOT/pressure-reads"; cat "$ROOT/pressure"'))
        (self.root / "pressure").write_text("1")

    def stop(self):
        """Stop only owned fixture process groups."""
        for job in self.jobs:
            if job.poll() is None:
                os.killpg(job.pid, signal.SIGTERM)
                job.wait(timeout=10)

    def start(self, name, pool="", code=0, collision=False):
        """A started child records its argument and waits on its own release file."""
        env = dict(os.environ, HEAVY_POOL=pool)
        command = ('echo "$1" >> starts\n'
                   'while [ ! -e "release-$1" ]; do sleep 0.05; done\n'
                   'exit "$2"')
        argv = ["/bin/bash", self.runner, "/bin/bash", "-c", command, "test", name, str(code)]
        if collision:
            # exec preserves this shell's PID. Its first numeric record already exists.
            setup = ('record="$1/slot$$"; mkdir -p "$record" || exit 1; '
                     'printf "99999999\\n" > "$record/pid" || exit 1; '
                     'printf "old command\\n" > "$record/cmd" || exit 1; '
                     'shift; exec "$@"')
            argv = ["/bin/bash", "-c", setup, "fixture", self.stack / "locks/heavy", *argv]
        job = subprocess.Popen(argv, env=env, cwd=self.root, start_new_session=True)
        self.jobs.append(job)
        return job

    def starts(self):
        """Return the log of actual command starts, without imposing order."""
        log = self.root / "starts"
        return log.read_text().splitlines() if log.exists() else []

    def pressure_reads(self):
        """Return the actual physical-pressure samples requested by each wrapper."""
        log = self.root / "pressure-reads"
        return log.read_text().splitlines() if log.exists() else []

    def until(self, predicate):
        """Wait for an observable transition with a failure deadline."""
        stop = time.monotonic() + 15
        while not predicate():
            self.assertLess(time.monotonic(), stop, (self.starts(), [j.poll() for j in self.jobs]))
            time.sleep(0.025)

    def record(self, job, pool=""):
        """Find exactly this process's observation in the private pool."""
        directory = self.stack / ("locks/heavy" + ("-" + pool if pool else ""))
        def owned_records():
            return [record for record in directory.glob(f"slot{job.pid}*")
                    if (record / "pid").is_file()
                    and (record / "pid").read_text().strip() == str(job.pid)]

        self.until(lambda: len(owned_records()) == 1)
        records = owned_records()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertRegex(record.name, r"^slot[1-9][0-9]*$")
        self.assertEqual(record.stat().st_mode & 0o777, 0o700)
        self.until(lambda: (record / "cmd").is_file() and bool((record / "cmd").read_text()))
        self.assertEqual((record / "pid").read_text().strip(), str(job.pid))
        self.assertEqual((record / "cmd").read_text().splitlines()[0], str(self.root))
        return record

    def finish(self, name, job, code=0):
        """Release one command and require its exact exit status."""
        (self.root / ("release-" + name)).touch()
        self.assertEqual(job.wait(timeout=10), code)

    def test_independent_commands_start_together(self):
        """Legacy one-slot settings and another pool impose no scheduling quota."""
        names = [("one", "", 0), ("two words", "", 6), ("three", "", 0), ("tip", "tip", 0)]
        jobs = [self.start(name, pool, code) for name, pool, code in names]
        self.until(lambda: set(self.starts()) == {name for name, _, _ in names})
        records = [self.record(job, pool) for job, (_, pool, _) in zip(jobs, names)]
        self.assertTrue(all(job.poll() is None for job in jobs))
        for job, (name, _, code) in zip(jobs, names):
            self.finish(name, job, code)
        self.assertTrue(all(not record.exists() for record in records))
        self.assertFalse((self.stack / "scratch/heavy-order").exists())

    def test_numeric_record_collision_preserves_existing_owner(self):
        """A conflicting numeric name changes only the new observation's name."""
        job = self.start("collision", collision=True)
        old = self.stack / "locks/heavy" / f"slot{job.pid}"
        self.until(lambda: self.starts() == ["collision"])
        record = self.record(job)
        self.assertNotEqual(record, old)
        self.assertEqual((old / "pid").read_text(), "99999999\n")
        self.assertEqual((old / "cmd").read_text(), "old command\n")
        self.finish("collision", job)
        self.assertFalse(record.exists())
        self.assertEqual((old / "pid").read_text(), "99999999\n")
        self.assertEqual((old / "cmd").read_text(), "old command\n")

    def test_finite_submission_starts_without_waiting_for_prior_success(self):
        """A detached independent command starts while another command remains live."""
        one = self.start("one")
        self.until(lambda: self.starts() == ["one"])
        attempt = self.root / "finite"
        runner = Path(__file__).with_name("check-run").resolve()
        command = ('echo two >> starts\n'
                   'while [ ! -e release-two ]; do (( SECONDS < 30 )) || exit 1; sleep 0.05; done\n'
                   'exit 13')
        try:
            client = subprocess.run([runner, "--detach", attempt, "/bin/bash", self.runner,
                                     "/bin/bash", "-c", command], env=dict(os.environ, HEAVY_POOL=""),
                                    cwd=self.root, capture_output=True, text=True, timeout=15)
            self.assertEqual(client.returncode, 0, client.stderr)
            self.assertEqual(json.loads(client.stdout)["state"], "accepted")
            self.until(lambda: set(self.starts()) == {"one", "two"})
            self.assertFalse((attempt / "result.json").exists())
            self.assertIsNone(one.poll())
        finally:
            (self.root / "release-two").touch()
        self.until(lambda: (attempt / "result.json").exists())
        result = json.loads((attempt / "result.json").read_text())
        self.assertEqual((result["state"], result["exit"]), ("finished", 13))
        self.finish("one", one)

    def test_pressure_recovers_and_never_reclaims_old_records(self):
        """Only real pressure holds admission; another record remains untouched."""
        stale = self.stack / "locks/heavy/slot1"
        stale.mkdir(parents=True)
        (stale / "pid").write_text("99999999")
        (self.root / "pressure").write_text("2")
        one = self.start("one")
        two = self.start("two")
        records = [self.record(one), self.record(two)]
        self.until(lambda: {str(one.pid), str(two.pid)} <= set(self.pressure_reads()))
        self.assertEqual(self.starts(), [])
        (self.root / "pressure").write_text("1")
        self.until(lambda: set(self.starts()) == {"one", "two"})
        self.finish("one", one)
        self.finish("two", two)
        self.assertTrue(all(not record.exists() for record in records))
        self.assertEqual((stale / "pid").read_text(), "99999999")

    def test_cancel_waiting_and_running(self):
        """Signals clean only this command's record, preserving another live job."""
        (self.root / "pressure").write_text("2")
        waiting = self.start("waiting")
        waiting_record = self.record(waiting)
        self.until(lambda: str(waiting.pid) in self.pressure_reads())
        os.killpg(waiting.pid, signal.SIGTERM)
        self.assertEqual(waiting.wait(timeout=10), 143)
        self.assertFalse(waiting_record.exists())
        self.assertEqual(self.starts(), [])
        (self.root / "pressure").write_text("1")
        one = self.start("one")
        two = self.start("two")
        self.until(lambda: set(self.starts()) == {"one", "two"})
        one_record = self.record(one)
        two_record = self.record(two)
        os.killpg(one.pid, signal.SIGTERM)
        self.assertEqual(one.wait(timeout=10), 143)
        self.assertFalse(one_record.exists())
        self.assertTrue(two_record.exists())
        self.finish("two", two)
        self.assertFalse(two_record.exists())

    def test_invalid_pressure_fails_closed(self):
        """Unknown physical pressure does not admit a command."""
        (self.root / "pressure").write_text("unknown")
        job = self.start("invalid")
        self.assertEqual(job.wait(timeout=10), 1)
        self.assertEqual(self.starts(), [])
        self.assertFalse(any((self.stack / "locks/heavy").glob("slot*")))


if __name__ == "__main__":
    unittest.main()
