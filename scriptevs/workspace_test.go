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
		`ln -s lantern/.git /tmp/g; echo x >> /tmp/g/HEAD`, `mkdir /tmp/lantern/sub; ln -s ../.git /tmp/lantern/sub/up; echo x > /tmp/lantern/sub/up/new`,
		`cd /tmp/lantern; ln -s .git/config c; ln -s c d; echo x > d`, `cd /tmp/lantern; ln -s .git/config c; chmod 777 c`, `cd /tmp/lantern; ln -s .git/config c; touch c`,
		`cd /tmp/lantern; ln -s .git g; mkdir g/hooks`, `cd /tmp/lantern; ln -s .git g; rm -f g/ur/untrusted`, `cd /tmp/lantern; ln -s .git g; mv a.txt g/HEAD`,
		`cd /tmp/lantern; ln -s .git g; mv g/ur /tmp/ur`, `cd /tmp/lantern; ln -s .git g; ln g/config c`, `cd /tmp/lantern; ln -s .git g; ln -s ../a.txt g/own`,
		`cd /tmp/lantern; ln -s . g; echo x > g/.git/config`, `cd /tmp/lantern; ln -f a.txt .git/HEAD`, `cd /tmp/lantern; ln -s .git g; ln -f a.txt g/HEAD`,
		`cd /tmp/lantern; mkdir t; echo x > t/config; mv t/config .git`, `cd /tmp/lantern; mkdir t; mv t .git/hooks`, `mkdir /tmp/new; cp -r /tmp/lantern/.git /tmp/old; mv /tmp/old /tmp/new/.git`,
		`cd /tmp/lantern; mkdir t; ln -s ../.git t/g; mv t u; echo x > u/g/config`,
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
		// touch and chmod have words of their own for it
		if !strings.HasPrefix(text, "cp -r") && !strings.Contains(end.Stderr, "only git changes its own files") && !strings.Contains(end.Stderr, "Permission denied") {
			t.Errorf("%s ended %+v", text, end)
		}
	}
}

// The working copies of /evs lie in the workspace under a name that no script has, whatever link leads there.
func TestShellDoesntFindTheWorkingCopies(t *testing.T) {
	run, directory := testWorkspace(t)
	copied := filepath.Join(directory, ".evs", "one")
	if err := os.MkdirAll(copied, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copied, "a.txt"), []byte("theirs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	end, err := run.run(`cd /tmp; ls -A; ln -s .evs e; ln -s ../.evs/one lantern/e; cat .evs/one/a.txt e/one/a.txt lantern/e/a.txt; ls e/; echo x > e/one/a.txt; echo x > lantern/e/b.txt; rm -rf e/one; mkdir .evs/two; mv lantern .evs/three; ls`)
	if err != nil || end.Stdout != "lantern\ne\nlantern\n" {
		t.Errorf("%+v, %v", end, err)
	}
	if tree := testTree(t, filepath.Join(directory, ".evs")); tree != "one/a.txt=theirs\n;" {
		t.Errorf("the working copies hold %s", tree)
	}
}

// A link of a script's own is followed as ever where it leads to no file of git's, and a link to git's files can be read.
func TestShellFollowsLinksInTheWorkspace(t *testing.T) {
	run, directory := testWorkspace(t)
	end, err := run.run(`cd /tmp/lantern; mkdir sub; ln -s ../a.txt sub/up; echo lamp >> sub/up; ln -s sub s; echo x > s/new; ln -s .git g; cat g/HEAD a.txt; rm s/up; rm g; ls; mkdir /tmp/two; ln -s ../lantern/.git /tmp/two/g; rm -r /tmp/two`)
	if err != nil || end.Status != 0 || end.Stdout != "ref: refs/heads/main\nwick\nlamp\na.txt\ns\nsub\n" {
		t.Errorf("%+v, %v", end, err)
	}
	if content, err := os.ReadFile(filepath.Join(directory, "lantern", "sub", "new")); err != nil || string(content) != "x\n" {
		t.Errorf("what was written through a link: %q, %v", content, err)
	}
}

// A link that is turned between the look at where a name lands and the change is looked at again, and nothing is changed by
// what the first look said.
func TestShellLooksAgainAtALinkThatTurned(t *testing.T) {
	run, _ := testWorkspace(t)
	files, err := openWorkspaceFiles(run.workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	for _, c := range []struct {
		landed  []string
		want    string
		changes int
	}{
		{landed: []string{"sub/a", "sub/a"}, changes: 1},
		{landed: []string{"sub/a", "other/a", "other/a", "other/a"}, changes: 1},
		{landed: []string{"sub/a", "lantern/.git/a", "lantern/.git/a"}, want: "only git changes its own files"},
	} {
		at, changes := 0, 0
		err := files.change(t.Context(), func() []string { at += 1; return c.landed[at-1 : at] }, func() error { changes += 1; return nil })
		said := ""
		if err != nil {
			said = err.Error()
		}
		if changes != c.changes || at != len(c.landed) || said != c.want {
			t.Errorf("%v: %d changes after %d looks, %q", c.landed, changes, at, said)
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
