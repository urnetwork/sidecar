package scriptevs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A workspace that holds the clone lantern, whose .git has the mark on what came from outside.
func testWorkspace(t *testing.T) (*testRun, string) {
	t.Helper()
	directory := t.TempDir()
	for name, content := range map[string]string{
		"lantern/a.txt": "wick\n", "lantern/.git/config": "[remote]\n", "lantern/.git/HEAD": "ref: refs/heads/main\n", "lantern/.git/ur/untrusted": "untrusted\n",
	} {
		file := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &testRun{t: t, notesId: sidecar.NewId(), workspace: &sidecar.HarnessScriptWorkspace{Directory: directory}}, directory
}

// The files below a folder with what each holds.
func testTree(t *testing.T, directory string) string {
	t.Helper()
	text := strings.Builder{}
	err := fs.WalkDir(os.DirFS(directory), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(name)))
		text.WriteString(name + "=" + string(content) + ";")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return text.String()
}

// SHL-6. /tmp of an agent's scripts is its workspace: what its other tools and git made there is there for the script, and what
// the script writes is there for them and for the next script.
func TestShellHasTheWorkspaceAsItsFolder(t *testing.T) {
	run, directory := testWorkspace(t)
	end, err := run.run(`cd /tmp/lantern; echo lamp >> a.txt; cat .git/config; mkdir -p /tmp/new/inner; sort a.txt > /tmp/new/inner/b.txt; git status`)
	if err != nil || end.Status != 0 || !strings.HasPrefix(end.Stdout, "[remote]\n") {
		t.Fatalf("%+v, %v", end, err)
	}
	for name, want := range map[string]string{"lantern/a.txt": "wick\nlamp\n", "new/inner/b.txt": "lamp\nwick\n"} {
		if content, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(name))); err != nil || string(content) != want {
			t.Errorf("%s holds %q, %v", name, content, err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "own.txt"), []byte("a tool's\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if end, err := run.run(`cat /tmp/own.txt /tmp/new/inner/b.txt; mv /tmp/lantern /tmp/lamp; ls /tmp`); err != nil || end.Stdout != "a tool's\nlamp\nwick\nlamp\nnew\nown.txt\n" {
		t.Errorf("the next script: %+v, %v", end, err)
	}
	if end, err := run.run(`rm -rf /tmp/lamp; ls /tmp`); err != nil || end.Status != 0 || end.Stdout != "new\nown.txt\n" {
		t.Errorf("a clone is deleted: %+v, %v", end, err)
	}
}

// What git keeps in a clone is git's alone, by whatever name a script comes to it: its remote would be another repository, or
// what came from outside would lose its mark.
func TestShellChangesNothingOfGits(t *testing.T) {
	for _, text := range []string{
		`echo x > /tmp/lantern/.git/config`, `echo x >> /tmp/lantern/.GIT/config`, `cd /tmp/lantern/.git; echo x > config`,
		`cd /tmp/lantern; ln -s .git g; echo x > g/config`, `cd /tmp/lantern; ln -s .git/config c; echo x > c`, `ln /tmp/lantern/.git/config /tmp/c; echo x > /tmp/c`,
		`mv /tmp/lantern/.git /tmp/old`, `rm -rf /tmp/lantern/.git`, `rm -f /tmp/lantern/.git/ur/untrusted`, `rm -rf /tmp/lantern/.git/ur`,
		`sed -i s/remote/x/ /tmp/lantern/.git/config`, `cp /tmp/lantern/a.txt /tmp/lantern/.git/config`, `mv /tmp/lantern/a.txt /tmp/lantern/.git/HEAD`,
		`mkdir -p /tmp/new/.git`, `cp -r /tmp/lantern/.git /tmp/copied`, `cd /tmp/lantern; find . -name untrusted -delete`, `rm -rf /tmp/lantern/a.txt /tmp/lantern/.git/ur/untrusted`,
	} {
		run, directory := testWorkspace(t)
		before := testTree(t, filepath.Join(directory, "lantern", ".git"))
		end, err := run.run(text)
		if err != nil {
			t.Fatal(err)
		}
		if after := testTree(t, filepath.Join(directory, "lantern", ".git")); after != before {
			t.Errorf("%s left git's files as %s", text, after)
		}
		if _, err := os.Lstat(filepath.Join(directory, "new", ".git")); err == nil {
			t.Errorf("%s made a .git", text)
		}
		if !strings.HasPrefix(text, "cp -r") && !strings.Contains(end.Stderr, "only git changes its own files") {
			t.Errorf("%s ended %+v", text, end)
		}
	}
}

// No link that a script finds or makes leads out of the workspace.
func TestShellStaysInTheWorkspace(t *testing.T) {
	run, directory := testWorkspace(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("the person's\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(directory, "out")); err != nil {
		t.Fatal(err)
	}
	end, err := run.run(`cat /tmp/out; echo x > /tmp/out; ln -s ` + outside + ` /tmp/again; cat /tmp/again; cat /tmp/../` + outside)
	if err != nil || strings.Contains(end.Stdout, "person's") {
		t.Errorf("%+v, %v", end, err)
	}
	if content, err := os.ReadFile(outside); err != nil || string(content) != "the person's\n" {
		t.Errorf("the file outside holds %q, %v", content, err)
	}
}
