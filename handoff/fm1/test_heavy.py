"""Run the admission wrapper on private pools with synthetic commands."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


class AdmissionTest(unittest.TestCase):
    """Exercise admission through the actual shell wrapper and inherited descriptor."""

    def setUp(self):
        """Keep slot files and pressure control confined to this fixture."""
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.stack = self.root / ".stack"
        for name in ("state", "tools", "scratch"):
            (self.stack / name).mkdir(parents=True)
        self.jobs = []
        self.addCleanup(self.stop)
        self.current = self.stack / "state/heavy-slots"
        self.current.write_text("1\n")
        (self.stack / "state/heavy-slots-tip").write_text("1\n")
        tools = Path(os.environ.get("FM1_TEST_TOOLS", "../.stack/tools")).resolve()
        source = (tools / "heavy-slot").read_text()
        self.assertIn("ROOT=/Users/builder/urnetwork-sidecar\n", source)
        self.assertIn("heavy-order.py", source)
        self.runner = self.stack / "tools/heavy-slot"
        self.runner.write_text(source.replace("/Users/builder/urnetwork-sidecar", str(self.root))
                               .replace("sleep 20", "sleep 0.05").replace("sleep 30", "sleep 0.05")
                               .replace("sysctl -n kern.memorystatus_vm_pressure_level", 'cat "$ROOT/pressure"'))
        shutil.copyfile(Path(__file__).with_name("heavy-order.py"), self.stack / "tools/heavy-order.py")
        (self.root / "pressure").write_text("1")

    def stop(self):
        """Stop only fixture children when an assertion fails."""
        for job in self.jobs:
            if job.poll() is None:
                os.killpg(job.pid, signal.SIGTERM)
                job.wait(timeout=10)

    def start(self, name, pool="", code=0):
        """A started child records its name and waits on a fixture release file."""
        env = dict(os.environ, HEAVY_POOL=pool)
        command = ('echo "$1" >> starts\n'
                   'while [ ! -e "release-$1" ]; do sleep 0.05; done\n'
                   'exit "$2"')
        job = subprocess.Popen(["/bin/bash", self.runner, "/bin/bash", "-c", command, "test", name, str(code)],
                               env=env, cwd=self.root, start_new_session=True)
        self.jobs.append(job)
        return job

    def starts(self):
        """Return the chronological log of actual command starts."""
        log = self.root / "starts"
        return log.read_text().splitlines() if log.exists() else []

    def until(self, predicate):
        """Wait for a specific observable transition with a bounded failure time."""
        stop = time.monotonic() + 15
        while not predicate():
            self.assertLess(time.monotonic(), stop, (self.starts(), [j.poll() for j in self.jobs]))
            time.sleep(0.025)

    def queued(self, job):
        """A published ticket determines submission order independently of process scheduling."""
        queue = self.stack / "scratch/heavy-order"
        self.until(lambda: any(queue.glob(f"waiting.arrival.{job.pid}.*")))

    def finish(self, name, job, code=0):
        """Release a single build and require its exact exit status."""
        (self.root / ("release-" + name)).touch()
        self.assertEqual(job.wait(timeout=10), code)

    def test_order_and_cancellation(self):
        """Cancellation, even without cleanup, cannot skip a live predecessor."""
        one = self.start("one")
        self.until(lambda: self.starts() == ["one"])
        two = self.start("two", code=6)
        self.queued(two)
        abandoned = self.start("abandoned")
        self.queued(abandoned)
        three = self.start("three")
        self.queued(three)
        os.killpg(abandoned.pid, signal.SIGKILL)
        abandoned.wait(timeout=5)
        self.finish("one", one)
        self.until(lambda: len(self.starts()) == 2)
        self.assertEqual(self.starts(), ["one", "two"])
        self.finish("two", two, 6)
        self.until(lambda: len(self.starts()) == 3)
        self.assertEqual(self.starts(), ["one", "two", "three"])
        self.finish("three", three)

    def test_finite_submission_waits_for_its_slot(self):
        """A released caller keeps its original position and gate until command exit."""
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
            reply = json.loads(client.stdout)
            self.assertEqual(reply["state"], "accepted")
            queue = self.stack / "scratch/heavy-order"
            self.until(lambda: any(queue.glob(f"waiting.arrival.{reply['pid']}.*")))
            three = self.start("three")
            self.queued(three)
            self.assertEqual(self.starts(), ["one"])
            self.finish("one", one)
            self.until(lambda: len(self.starts()) == 2)
            self.assertEqual(self.starts(), ["one", "two"])
            self.assertFalse((attempt / "result.json").exists())
        finally:
            (self.root / "release-two").touch()
        self.until(lambda: (attempt / "result.json").exists())
        result = json.loads((attempt / "result.json").read_text())
        self.assertEqual((result["state"], result["exit"]), ("finished", 13))
        self.until(lambda: self.starts() == ["one", "two", "three"])
        self.finish("three", three)

    def test_live_capacity_and_pools(self):
        """Slot count changes are live, including a decrease with existing occupants."""
        one = self.start("one")
        self.until(lambda: self.starts() == ["one"])
        two = self.start("two")
        self.queued(two)
        tip = self.start("tip", pool="tip")
        self.until(lambda: self.starts() == ["one", "tip"])
        self.current.write_text("2")
        self.until(lambda: self.starts() == ["one", "tip", "two"])
        self.current.write_text("1")
        three = self.start("three")
        self.queued(three)
        self.finish("two", two)
        self.finish("tip", tip)
        self.assertEqual(self.starts(), ["one", "tip", "two"])
        self.finish("one", one)
        self.until(lambda: self.starts()[-1] == "three")
        self.finish("three", three)

    def test_busy_queue_is_ordered(self):
        """Keep registrations live through slot reservation even after the Python helper exits."""
        holder = self.start("holder")
        self.until(lambda: self.starts() == ["holder"])
        entries = []
        for index in range(6):
            name = "wait-" + str(index)
            job = self.start(name)
            self.queued(job)
            entries.append((name, job))
        order = self.stack / "scratch/heavy-order"
        for name, job in entries:
            path = next(order.glob(f"waiting.arrival.{job.pid}.*"))
            with path.open("rb") as ticket:
                with self.assertRaises(BlockingIOError, msg=name):
                    fcntl.flock(ticket, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.finish("holder", holder)
        for index, (name, job) in enumerate(entries):
            self.until(lambda: len(self.starts()) == index + 2)
            self.assertEqual(self.starts()[-1], name)
            self.finish(name, job)
        self.assertFalse(any(order.glob("waiting.*")))

    def test_pressure_and_stale_slot(self):
        """A stale slot is recovered and memory pressure still gates launch."""
        slot = self.stack / "locks/heavy/slot1"
        slot.mkdir(parents=True)
        (slot / "pid").write_text("99999999")
        (self.root / "pressure").write_text("2")
        job = self.start("early")
        self.until(lambda: (slot / "cmd").exists())
        self.assertEqual(self.starts(), [])
        (self.root / "pressure").write_text("1")
        self.until(lambda: self.starts() == ["early"])
        self.finish("early", job)


if __name__ == "__main__":
    unittest.main()
