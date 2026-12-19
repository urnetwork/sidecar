"""Offline launch tests using synthetic roots and local Git only."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).with_name("track-new").read_text()


def git(path, *args):
    return subprocess.check_output(["git", "-C", path, *args], text=True).strip()


class TrackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "project"
        self.extend = self.base / "extend"
        self.legacy = self.base / "legacy"
        self.slot = self.root / ".tracks" / "tip-check-root-plain"
        self.scratch = self.root / ".stack" / "scratch" / self.slot.name
        self.slot.parent.mkdir(parents=True)
        self.scratch.parent.mkdir(parents=True)
        self.protected = self.root / "vault"
        self.protected.mkdir()
        (self.root / ".tests.yml").touch()
        (self.root / "warp.json").touch()
        (self.root / "other").mkdir()
        (self.root / "other" / ".git").mkdir()
        self.command = self.base / "track-new"
        text = SOURCE
        for original, fake in (("/Users/builder/urnetwork-sidecar", self.root),
                               ("/Volumes/Extend/urnetwork-sidecar", self.extend),
                               ("/Volumes/SidecarWork", self.legacy)):
            literal = f'Path("{original}")'
            self.assertEqual(text.count(literal), 1)
            text = text.replace(literal, f'Path({str(fake)!r})')
        # Fail on directory discovery or a probe of either synthetic secret.
        guard = """
import sys
def audit(event, args):
    if event in ("os.listdir", "os.scandir") and args[0] == str(ROOT):
        raise AssertionError("workspace enumeration")
sys.addaudithook(audit)
old = os.stat
def guarded(path, *args, **kwargs):
    if any(part.casefold() in ("vault", ".tests.yml") for part in Path(path).parts):
        raise AssertionError("protected probe")
    return old(path, *args, **kwargs)
os.stat = guarded
"""
        self.command.write_text(text.replace('if __name__ == "__main__":', guard + '\nif __name__ == "__main__":'))
        self.command.chmod(0o755)
        for name in ("sidecar", "connect", "minio", "tests"):
            path = self.root / name
            path.mkdir()
            git(path, "init", "-q", "-b", "sidecar")
            git(path, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgSign=false", "commit", "--allow-empty", "-qm", "seed")

    def launch(self, *args, code=0):
        result = subprocess.run([self.command, *args], capture_output=True, text=True, cwd=self.base)
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout

    def disks(self, *disks):
        for disk in disks:
            (disk / "tracks").mkdir(parents=True)
            (disk / "scratch").mkdir()

    def test_local_create_reopen_and_promote(self):
        output = self.launch(self.slot.name, "sidecar")
        self.assertIn(f"track {self.slot.name} ready at {self.slot}", output)
        self.assertIn(f"sidecar    sc/{self.slot.name} ", output)
        self.assertEqual({p.name for p in self.slot.iterdir()}, {"sidecar", "connect", "minio", "tests"})
        for name in ("tests", "minio", "connect"):
            self.assertEqual(os.readlink(self.slot / name), "../../" + name)
        owner = self.slot / "sidecar"
        (owner / "in-progress").touch()
        self.launch(self.slot.name, "sidecar", "connect")
        self.assertTrue((owner / "in-progress").is_file())
        self.assertEqual(git(self.slot / "connect", "branch", "--show-current"), "sc/" + self.slot.name)
        git(self.root / "connect", "worktree", "remove", str(self.slot / "connect"))
        self.launch(self.slot.name, "connect")
        self.assertEqual(git(self.slot / "connect", "branch", "--show-current"), "sc/" + self.slot.name)

    def test_volume_selection_and_detached_snapshot(self):
        self.disks(self.legacy, self.extend)
        self.launch(self.slot.name, "sidecar")
        self.assertEqual(self.slot.readlink(), self.extend / "tracks" / self.slot.name)
        self.assertEqual(self.scratch.readlink(), self.extend / "scratch" / self.slot.name)
        self.assertEqual((self.slot / "tests").readlink(), self.root / "tests")
        (self.slot / "tests").unlink()
        git(self.root / "tests", "worktree", "add", "-q", "--detach", str(self.slot / "tests"), "sidecar")
        self.launch(self.slot.name, "sidecar", "tests", "connect")
        self.assertEqual(git(self.slot / "tests", "branch", "--show-current"), "")

    def test_old_volume_survives_preference_change(self):
        self.disks(self.legacy)
        self.launch(self.slot.name, "sidecar")
        self.disks(self.extend)
        self.launch(self.slot.name, "sidecar", "tests")
        self.assertEqual(self.slot.readlink(), self.legacy / "tracks" / self.slot.name)
        self.assertEqual(self.scratch.readlink(), self.legacy / "scratch" / self.slot.name)

    def test_reject_all_arguments_before_writes(self):
        self.launch(code=64)
        self.launch(self.slot.name, code=64)
        self.disks(self.extend)
        for value in ("", ".", "..", "a..b", "x.lock", "-a", "VauLt", ".tests.YML", "../other",
                      "x/y", "/x", "a\nb", "a b", "foo:", "t\\r", "ab*"):
            with self.subTest(track=value):
                self.launch(value, "sidecar", code=65)
        for value in ("vault", "VAULT", ".tests.yml", "", "other", "sdk", "Sidecar",
                      "connect/", "./sidecar", "tests/../other", "/sidecar"):
            with self.subTest(repo=value):
                self.launch(self.slot.name, "sidecar", value, code=65)
        for path in (self.slot.parent, self.scratch.parent, self.extend / "tracks", self.extend / "scratch"):
            self.assertEqual(list(path.iterdir()), [])
        self.assertEqual(git(self.root / "sidecar", "branch", "--list", "sc/*"), "")

    def test_redirects_rejected_before_first_worktree(self):
        self.disks(self.extend)
        alias = self.base / "indirect"
        alias.symlink_to(self.protected)
        for path in (self.slot, self.scratch, self.extend / "tracks" / self.slot.name,
                     self.extend / "scratch" / self.slot.name, self.root / "sdk",
                     self.root / "sidecar" / ".git" / "worktrees"):
            with self.subTest(link=path):
                path.symlink_to(alias)
                self.launch(self.slot.name, "sidecar", code=65)
                self.assertTrue(path.is_symlink())
                path.unlink()
        self.assertFalse(self.slot.exists())
        self.assertFalse(self.scratch.exists())
        self.assertEqual(git(self.root / "sidecar", "branch", "--list", "sc/*"), "")

    def test_ancestor_aliases_rejected(self):
        self.disks(self.extend)
        for parent in (self.root / "tests" / ".git", self.slot.parent, self.scratch.parent,
                       self.extend / "tracks", self.extend, self.root):
            with self.subTest(parent=parent):
                saved = self.base / "held"
                parent.rename(saved)
                parent.symlink_to(self.protected)
                self.launch(self.slot.name, "sidecar", code=65)
                parent.unlink()
                saved.rename(parent)
        self.assertFalse(self.slot.exists())

    def test_unrelated_link_and_checkout_remain_untouched(self):
        self.launch(self.slot.name, "sidecar")
        custom = self.slot / "connect"
        custom.unlink()
        private = self.base / "private"
        private.mkdir()
        custom.symlink_to(private)
        self.launch(self.slot.name, "sidecar", "tests")
        self.assertEqual(custom.readlink(), private)
        self.launch(self.slot.name, "connect", code=65)
        self.assertEqual(custom.readlink(), private)

    def test_reopening_rejects_registration_alias(self):
        self.launch(self.slot.name, "sidecar")
        registration = Path(git(self.slot / "sidecar", "rev-parse", "--git-dir"))
        common = registration / "commondir"
        common.unlink()
        common.symlink_to(self.protected)
        self.launch(self.slot.name, "sidecar", code=65)

    def test_reject_unowned_external_track(self):
        self.disks(self.extend)
        unowned = self.extend / "tracks" / self.slot.name
        unowned.mkdir()
        (unowned / "unknown").symlink_to(self.protected)
        self.launch(self.slot.name, "sidecar", code=65)
        self.assertFalse(self.slot.exists())

    def test_unexpected_link_or_git_pointer_never_followed(self):
        self.slot.mkdir()
        link = self.slot / "tests"
        link.symlink_to(self.protected)
        self.launch(self.slot.name, "sidecar", "tests", code=65)
        self.assertEqual(link.readlink(), self.protected)
        link.unlink()
        link.mkdir()
        pointer = link / ".git"
        pointer.symlink_to(self.protected)
        self.launch(self.slot.name, "sidecar", "tests", code=65)
        pointer.unlink()
        pointer.write_text("gitdir: " + str(self.protected) + "\n")
        self.launch(self.slot.name, "sidecar", "tests", code=65)
        self.assertFalse((self.slot / "sidecar").exists())


if __name__ == "__main__":
    unittest.main()
