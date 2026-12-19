"""Synthetic search scopes with no dependency on a live checkout or private files."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parent
script = source / "scoped-search"


class TestSearch(unittest.TestCase):
    """Validate the complete argument list before ripgrep can use an implicit path."""

    def setUp(self):
        """All markers, links and filenames belong to one temporary fixture."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name).resolve()
        self.root = base / "workspace"
        self.disk = base / "external"
        self.repo = self.root / "example"
        self.repo.mkdir(parents=True)
        self.target = self.repo / "my file"
        self.target.write_text("needle scoped\n")
        self.private = self.root / "VAULT"
        self.private.mkdir()
        (self.private / "marker").write_text("needle outside\n")
        (self.repo / "escape").symlink_to(self.private)
        (self.repo / "one").symlink_to("../VAULT")
        (self.repo / "two").symlink_to("one")
        (self.repo / "three").symlink_to("escape/../example")
        (self.repo / "loop").symlink_to("loop")
        (self.repo / "config").symlink_to("../.Tests.Yml")

    def search(self, *args):
        """Call the real policy with only synthetic roots."""
        return runpy.run_path(str(script))["search"](*args)

    def refuse(self, *targets):
        with patch("subprocess.run") as run, self.assertRaises((OSError, ValueError)):
            self.search("needle", [str(p) for p in targets], self.root, self.disk)
        run.assert_not_called()

    def test_empty_expansion(self):
        """A real nullglob with no matches must have no search process."""
        # Reproduce the dropped argument with a shell counter, never an actual unscoped search.
        count = subprocess.check_output(["bash", "-c", 'shopt -s nullglob; set -- missing-*.go; echo "$#"'],
                                        cwd=self.repo, text=True)
        self.assertEqual(count.strip(), "0")
        result = subprocess.run(["bash", "-c", 'shopt -s nullglob; exec "$1" needle missing-*.go',
                                 "fixture", str(script)], cwd=self.repo, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.refuse()
        for operand in ["", "   ", "-", self.root, self.root.parent, self.repo / "absent"]:
            self.refuse(self.target, operand)

    def test_protected_components(self):
        """Reject a protected component before probing it, including an indirect link."""
        original = Path.lstat

        def checked(path):
            self.assertFalse(set(part.casefold() for part in path.parts) & {"vault", ".tests.yml"})
            return original(path)
        with patch.object(Path, "lstat", checked):
            for path in [self.private, self.root / ".tests.yml", self.private / "marker",
                         *(self.repo / n for n in ("escape", "one", "two", "three", "config", "loop"))]:
                self.refuse(self.target, path)

    def test_scoped_paths(self):
        """Search a normal repository and a linked private worktree without following nested links."""
        work = self.disk / "tracks/lane"
        repo = work / "repo"
        repo.mkdir(parents=True)
        (repo / "sample").write_text("needle linked\n")
        alias = self.root / ".tracks/lane"
        alias.parent.mkdir()
        alias.symlink_to(work)
        self.refuse(alias)
        self.refuse(alias / "repo" / "../../..")
        self.refuse(self.disk / "tracks")
        self.refuse(self.root / ".tracks")
        child = self.repo / "private-link"
        child.symlink_to(self.private)
        (self.repo / "VaUlT").mkdir()
        (self.repo / "VaUlT/marker").write_text("needle outside nested scope")
        run = subprocess.run

        def observed(argv, **options):
            result = run(argv, capture_output=True, **options)
            self.assertEqual(result.stdout.count(b"needle"), 2)
            self.assertIn(b"needle scoped", result.stdout)
            self.assertIn(b"needle linked", result.stdout)
            self.assertNotIn(b"outside", result.stdout)
            return result
        with patch("subprocess.run", observed):
            self.assertEqual(self.search("needle", [str(self.repo), str(alias / "repo")],
                                         self.root, self.disk), 0)

    def test_normal_ignores(self):
        """Repository searches skip ignored output. Explicit files and scratch folders remain usable."""
        (self.repo / ".git").mkdir()
        (self.repo / ".gitignore").write_text("generated/\nprivate.tmp\n")
        generated = self.repo / "generated"
        generated.mkdir()
        (generated / "file").write_text("needle scratch\n")
        ignored = self.repo / "private.tmp"
        ignored.write_text("needle ignored\n")
        run = subprocess.run
        for path, expected in [(self.repo, b"scoped"), (ignored, b"ignored"), (generated, b"scratch")]:
            def observed(argv, **options):
                result = run(argv, capture_output=True, **options)
                self.assertEqual(result.stdout.count(b"needle"), 1)
                self.assertIn(expected, result.stdout)
                return result

            with patch("subprocess.run", observed):
                self.assertEqual(self.search("needle", [str(path)], self.root, self.disk), 0)

    def test_scope_guidance(self):
        """Every assignment family carries the same boundary."""
        for path in [source / "BRIEF.md", source / "LANES.md", source / "board-progress",
                     source / "direct.mjs", *sorted((source / "workflows").glob("*.js"))]:
            self.assertIn("explicit nonempty", path.read_text(), path)


if __name__ == "__main__":
    unittest.main()
