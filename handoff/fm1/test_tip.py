"""Exercise both tip loops against isolated Git fixtures and local test stand-ins."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


class TipChecks(unittest.TestCase):
    """A green result covers the exact repositories tested in one run."""

    def setUp(self):
        """Make unrelated, disposable sidecar and connect repositories."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tools = self.root / ".stack/tools"
        self.tools.mkdir(parents=True)
        (self.root / ".stack/locks").mkdir()
        (self.root / ".stack/state").mkdir()
        for repo in ["sidecar", "connect"]:
            path = self.root / repo
            path.mkdir()
            self.git(repo, "init", "-q", "-b", "sidecar")
            self.commit(repo)
        self.tip = self.git("sidecar", "rev-parse", "HEAD")
        self.write("track-new", """set -eu
dir=$PWD/.tracks/$1
if [ ! -e "$dir/sidecar" ]; then
    mkdir -p "$dir"
    git -C "$PWD/sidecar" worktree add --detach -q "$dir/sidecar" sidecar
fi
""")
        for command in ["make", "heavy-slot"]:
            self.write(command, 'echo "fixture $result"\nexit "$result"\n')
        home = Path(os.environ.get("FM1_TEST_TOOLS", "/Users/builder/urnetwork-sidecar/.stack/tools"))
        helper = home / "tip-snapshot.sh"
        if helper.exists():
            shutil.copyfile(helper, self.tools / helper.name)
        for tool in ["tip-shard", "tip-check"]:
            script = (home / tool).read_text()
            self.assertEqual(script.count("ROOT=/Users/builder/urnetwork-sidecar\n"), 1)
            self.assertEqual(script.count("sleep 60\n"), 1)
            script = script.replace("ROOT=/Users/builder/urnetwork-sidecar\n",
                                    "ROOT=" + shlex.quote(str(self.root)) + "\n")
            # End a single observation when the loop would wait for a new tip.
            self.write(tool, script.replace("sleep 60\n", "exit 0\n"))

    def write(self, name, body):
        """Install one command in the fixture directory."""
        path = self.tools / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o700)

    def git(self, repo, *args):
        """Run Git on one fixture."""
        return subprocess.check_output(["git", "-C", self.root / repo, *args], text=True).strip()

    def commit(self, repo):
        """Advance one local branch."""
        self.git(repo, "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                 "commit", "-q", "--allow-empty", "-m", "fixture")

    def check(self, tool, result=0):
        """Run one observation with an explicit simulated test outcome."""
        cmd = [self.tools / tool]
        if tool == "tip-shard":
            cmd.append("modules")
        env = dict(os.environ, PATH=str(self.tools) + os.pathsep + os.environ["PATH"], result=str(result))
        proc = subprocess.run(cmd, cwd=self.root, env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, result, proc.stdout + proc.stderr)

    def paths(self, tool):
        """Return the state file and log directory used by this loop."""
        suffix = "tip-shards/modules" if tool == "tip-shard" else "tip-check"
        return self.root / ".stack/state" / (suffix + ".txt"), self.root / ".stack/scratch" / suffix

    def test_companion_change_rechecks_a_green_tip(self):
        """A sibling can change while sidecar stays at the same revision."""
        for tool in ["tip-shard", "tip-check"]:
            with self.subTest(tool=tool):
                state, logs = self.paths(tool)
                self.check(tool)
                self.check(tool)
                self.assertEqual(len(state.read_text().splitlines()), 1)
                self.commit("connect")
                self.check(tool)
                self.assertEqual(len(state.read_text().splitlines()), 2)
                self.assertEqual((logs / (self.tip + ".siblings")).read_text(),
                                 "connect " + self.git("connect", "rev-parse", "HEAD") + "\n")
                self.assertEqual(self.git(".tracks/" + ("tip-check-modules" if tool == "tip-shard"
                                                       else tool) + "/connect", "rev-parse", "HEAD"),
                                 self.git("connect", "rev-parse", "HEAD"))

    def test_advancing_sidecar_keeps_the_previous_success(self):
        """The last successful snapshot can still be inspected after the next checkout."""
        for tool in ["tip-shard", "tip-check"]:
            with self.subTest(tool=tool):
                state, logs = self.paths(tool)
                before = self.git("sidecar", "rev-parse", "HEAD")
                self.check(tool)
                self.commit("sidecar")
                after = self.git("sidecar", "rev-parse", "HEAD")
                self.check(tool)
                entries = [line.split() for line in state.read_text().splitlines()]
                self.assertEqual([row[0] for row in entries], [before, after])
                for row in entries:
                    self.assertEqual(len(row), 4)
                    self.assertEqual((logs / (row[0] + ".log")).read_text(), "fixture 0\n")

    def test_retry_keeps_red_and_green_logs(self):
        """The failed run stays available when a retry succeeds."""
        for tool in ["tip-shard", "tip-check"]:
            with self.subTest(tool=tool):
                state, logs = self.paths(tool)
                self.check(tool, 1)
                self.check(tool)
                self.assertEqual([s.split()[1] for s in state.read_text().splitlines()], ["red", "green"])
                self.assertEqual(sorted(p.read_text() for p in logs.rglob("*.log")), ["fixture 0\n", "fixture 1\n"])
                self.assertEqual(len(list(logs.rglob("*.siblings"))), 2)

    def test_interrupted_retry_cannot_borrow_a_prior_success(self):
        """A new manifest and partial log alone cannot authenticate an older result."""
        for tool in ["tip-shard", "tip-check"]:
            with self.subTest(tool=tool):
                state, logs = self.paths(tool)
                self.check(tool)
                self.commit("connect")
                (logs / (self.tip + ".siblings")).write_text("connect " + self.git("connect", "rev-parse", "HEAD") + "\n")
                (logs / (self.tip + ".log")).write_text("partial\n")
                self.check(tool)
                self.assertEqual(len(state.read_text().splitlines()), 2)
                self.assertIn("partial\n", [p.read_text() for p in logs.rglob("*.log")])

    def test_missing_evidence_forces_a_fresh_check(self):
        """Pre-upgrade successes and incomplete records are never assumed current."""
        for tool in ["tip-shard", "tip-check"]:
            with self.subTest(tool=tool):
                state, logs = self.paths(tool)
                state.parent.mkdir(exist_ok=True)
                state.write_text(self.tip + " green 2026-12-12T00:00:00Z 1s\n")
                self.check(tool)
                self.assertEqual(len(state.read_text().splitlines()), 2)
                (logs / (self.tip + ".log")).rename(logs / "interrupted.log")
                self.check(tool)
                self.assertEqual(len(state.read_text().splitlines()), 3)


if __name__ == "__main__":
    unittest.main()
