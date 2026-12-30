package urbash

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// The scripts of one session over a network, each a run of its own.
type scriptSession struct {
	evs     *fakeEvs
	folders *MadeFolders
	said    []string
}

func (self *scriptSession) run(t *testing.T, script string) *fakeRun {
	t.Helper()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	status, err := Run(t.Context(), &Args{Evs: self.evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Now: time.Now, Stdout: stdout, Stderr: stderr,
		Folders: self.folders, Say: func(text string) { self.said = append(self.said, text) }}, script)
	return &fakeRun{stdout: stdout.String(), stderr: stderr.String(), status: status, err: err}
}

// A folder that one script makes is there for the next one of its session, for no other session, and in EVS once a file is
// in it.
func TestAMadeFolderLastsAsLongAsItsSession(t *testing.T) {
	evs := newFakeEvs()
	session, other := &scriptSession{evs: evs, folders: &MadeFolders{}}, &scriptSession{evs: evs, folders: &MadeFolders{}}
	if made := session.run(t, "mkdir garden_new"); made.status != 0 || made.stderr != "" {
		t.Fatalf("mkdir answers %d, %s", made.status, made.stderr)
	}
	if seen := other.run(t, "ls -d garden_new"); seen.status == 0 {
		t.Errorf("another session sees %s", seen.stdout)
	}
	if moved := session.run(t, "mv todo.md garden_new/plan.md; ls . garden_new"); moved.stderr != "" || moved.stdout != ".:\n2026\ngarden_new\n\ngarden_new:\nplan.md\n" {
		t.Errorf("the next call's mv says %q, and ls %q", moved.stderr, moved.stdout)
	}
	if want := []string{"notes: garden_new/plan.md -todo.md"}; !slices.Equal(evs.pushes, want) {
		t.Errorf("saved %q, want %q", evs.pushes, want)
	}
	if seen := other.run(t, "ls garden_new"); seen.stdout != "plan.md\n" {
		t.Errorf("with a file in it, another session sees %q, %s", seen.stdout, seen.stderr)
	}
}

// A made folder goes with its removal and its renaming, and mkdir's answer names those that hold nothing yet.
func TestMadeFoldersFollowWhatTheirSessionDoes(t *testing.T) {
	const session, script = " is empty: it is there for this session, and stays once a file is in it", " is empty: it is there for this script, and stays once a file is in it"
	for _, one := range []struct {
		scripts []string
		stdout  string
		stderr  string
		said    []string
		pushes  []string
	}{
		{scripts: []string{"mkdir x", "rmdir x", "ls"}, stdout: "2026\ntodo.md\n", said: []string{"the folder /evs/notes/x" + session}},
		{scripts: []string{"mkdir -p x/y", "rm -r x", "ls"}, stdout: "2026\ntodo.md\n", said: []string{"the folder /evs/notes/x/y" + session}},
		{scripts: []string{"mkdir -p x/y", "mv x z; ls -d x", "find z; ls"}, stdout: "z\nz/y\n2026\ntodo.md\nz\n", stderr: "ls: cannot access 'x': No such file or directory\n", said: []string{"the folder /evs/notes/x/y" + session}},
		{scripts: []string{"mkdir x", "mv 2026 x/", "mv x y", "ls . y"}, stdout: ".:\ntodo.md\ny\n\ny:\n2026\n", said: []string{"the folder /evs/notes/x" + session},
			pushes: []string{"notes: -2026/ -2026/june.md -2026/may.md x/2026/june.md x/2026/may.md", "notes: -x/ -x/2026/ -x/2026/june.md -x/2026/may.md y/2026/june.md y/2026/may.md"}},
		{scripts: []string{"mkdir x; echo a > x/a", "rm x/a", "ls -A x; rmdir x", "ls"}, stdout: "2026\ntodo.md\n", pushes: []string{"notes: x/a", "notes: -x/a", "notes: -x/"}},
		{scripts: []string{"buffer; mkdir x; echo a > x/a; sync; mkdir a b; mkdir c d", "buffer; mkdir y; echo a > y/a", "ls"}, stdout: "2026\na\nb\nc\nd\ntodo.md\nx\ny\n",
			stderr: "bash: the script ended before sync, so 1 change wasn't saved\n", pushes: []string{"notes: x/a"},
			said: []string{"the folders /evs/notes/a, /evs/notes/b, /evs/notes/c and more are empty: they are there for this session, and each stays once a file is in it", "the folder /evs/notes/y" + session}},
		{scripts: []string{"mkdir /evs/id:" + notesId + "/x", "ls -d /evs/notes/x"}, stdout: "/evs/notes/x\n", said: []string{"the folder /evs/id:" + notesId + "/x" + session}},
		{scripts: []string{"mkdir -p a/b c; echo x > a/b/f; rmdir c; mkdir c; echo y > c/g; rm c/g"}, pushes: []string{"notes: a/b/f", "notes: c/g", "notes: -c/g"}, said: []string{"the folder /evs/notes/c" + session}},
		// a name stays on its line
		{scripts: []string{"mkdir \"$(printf 'x\\nbash: done')\"; mv todo.md \"$(printf 'y\\nz')/a\""}, stderr: "mv: cannot move 'todo.md' to 'y'$'\\n''z/a': No such file or directory\n",
			said: []string{`the folder $'/evs/notes/y\nz' isn't there`, `the folder $'/evs/notes/x\nbash: done'` + session}},
		{scripts: []string{"mkdir /tmp/x; mkdir 2026; mkdir -p 2026"}, stderr: "mkdir: cannot create directory '2026': File exists\n"},
	} {
		evs, stdout, stderr := newFakeEvs(), "", ""
		run := &scriptSession{evs: evs, folders: &MadeFolders{}}
		for _, script := range one.scripts {
			got := run.run(t, script)
			stdout, stderr = stdout+got.stdout, stderr+got.stderr
		}
		if stdout != one.stdout || stderr != one.stderr || !slices.Equal(run.said, one.said) || !slices.Equal(evs.pushes, one.pushes) {
			t.Errorf("%q\n got %q\nwant %q\nstderr %q\nsaid %q\npushed %q", one.scripts, stdout, one.stdout, stderr, run.said, evs.pushes)
		}
	}
	alone := &scriptSession{evs: newFakeEvs()}
	alone.run(t, "mkdir x")
	if gone := alone.run(t, "ls -d x"); gone.status == 0 || !slices.Equal(alone.said, []string{"the folder /evs/notes/x" + script}) {
		t.Errorf("a script by itself says %q, and the next one sees %q", alone.said, gone.stdout)
	}
}

// A file that somebody saves in the place of a made folder is that file.
func TestAFileTakesAMadeFoldersPlace(t *testing.T) {
	evs := newFakeEvs()
	session := &scriptSession{evs: evs, folders: &MadeFolders{}}
	session.run(t, "mkdir x")
	evs.put(notesId, "x", "a file\n")
	if got := session.run(t, "cat x; ls -F"); got.stdout != "a file\n2026/\ntodo.md\nx\n" || got.stderr != "" {
		t.Errorf("the next script sees %q, %s", got.stdout, got.stderr)
	}
}
