//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

package cli

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A person's device, with its state on a disk as theirs is, in this folder: a repository's working copy is there.
func newTestUrDeviceOnDisk(t *testing.T, state string) *testUrGitDevice {
	t.Helper()
	world, _, _ := newDaemonHostedReaderWorld(t, 1, false)
	backend, err := sidecar.NewSidecarOsBackend(state)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := world.net.StartInstance("on-disk", &sidecartest.TestInstanceArgs{
		Backend: backend,
		Settings: func() *sidecar.SidecarSettings {
			settings := sidecar.DefaultSidecarSettings()
			settings.Gkm.LateDeliverJitter = time.Nanosecond
			return testUrHostedDaemonSettings(settings)
		},
		Start: func(running *sidecar.Sidecar) error {
			if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
				return errors.New("no follower started")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	network := world.networks[0]
	running, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
	world.standing(running, network)
	return newTestUrGitDevice(t, world, running, func(urDaemonTarget) []*sidecar.DaemonMethod {
		return sidecar.DaemonScriptMethods(sidecar.DefaultScriptSettings())
	})
}

// A person's scripts over their repository that git writes, which has one note.
type testNotesScripts struct {
	t      *testing.T
	device *testUrGitDevice
	state  string
	// Its folder in /evs, and where /tmp is on the disk.
	folder    string
	temporary string
}

func newTestNotesScripts(t *testing.T) *testNotesScripts {
	t.Helper()
	self := &testNotesScripts{t: t, state: shortTestDirectory(t), temporary: t.TempDir()}
	self.device = newTestUrDeviceOnDisk(t, self.state)
	made := self.device.create("notes")
	if made.Refusal != nil {
		t.Fatalf("%+v", made.Refusal)
	}
	self.folder = made.Repository.Folder
	here := t.TempDir()
	self.device.git(here, "clone", made.Repository.Address, self.folder)
	self.device.publish(filepath.Join(here, self.folder), "Seen at the pond.\n", "Add the first note")
	return self
}

// Runs one in the repository's folder, as ur bash does.
func (self *testNotesScripts) runs(script string) (stdout string, stderr string, status int) {
	self.t.Helper()
	temporary, err := bash.NewLocalFiles(self.temporary)
	if err != nil {
		self.t.Fatal(err)
	}
	defer temporary.Close()
	cli, out, errs := newTestUrCli(self.device.socketPath)
	status = cli.runScript(self.t.Context(), &urScriptPlace{name: "bash", temporary: temporary, folder: self.temporary, dir: "/evs/" + self.folder}, script)
	return out.String(), errs.String(), status
}

// Where the working copy is, "" before there is one.
func (self *testNotesScripts) copied() string {
	self.t.Helper()
	copies, err := filepath.Glob(filepath.Join(self.state, "scripts", "*", "*", "*", ".git"))
	if err != nil || 1 < len(copies) {
		self.t.Fatalf("%q, %v", copies, err)
	}
	if len(copies) == 0 {
		return ""
	}
	return filepath.Dir(copies[0])
}

// Every file below a folder with what it holds.
func (self *testNotesScripts) held(folder string) map[string]string {
	self.t.Helper()
	held := map[string]string{}
	if err := filepath.WalkDir(folder, func(at string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		text, err := os.ReadFile(at)
		name, _ := filepath.Rel(folder, at)
		held[name] = string(text)
		return err
	}); err != nil {
		self.t.Fatal(err)
	}
	return held
}

// Every command of ur's shell that writes, makes, moves or removes a file ends in the same save, which leaves git's own folder to git
// by each spelling of its name: as the first change in a repository's folder, and once the working copy is there. What is beside it
// is written as ever, and git's own files are read.
func TestDaemonScriptsLeaveGitsFolderToGit(t *testing.T) {
	const own = "only git changes its own files"
	notes := newTestNotesScripts(t)
	for name, text := range map[string]string{"x": "mine\n", "s.sh": "echo mine > .GIT/hooks/new\n", "new.diff": "--- /dev/null\n+++ b/.GIT/hooks/new\n@@ -0,0 +1 @@\n+mine\n"} {
		if err := os.WriteFile(filepath.Join(notes.temporary, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeTestGitsArchives(t, notes.temporary)
	// the first one makes the working copy, and is refused in it
	_, stderr, status := notes.runs("mkdir -p .GIT/hooks; echo mine > .GIT/hooks/new")
	if status == 0 || !strings.Contains(stderr, own) || notes.copied() == "" {
		t.Fatalf("the first change: %d, %q, and the copy is at %q", status, stderr, notes.copied())
	}
	gits := filepath.Join(notes.copied(), ".git")
	before := notes.held(gits)
	if _, ok := before["hooks/new"]; ok {
		t.Fatalf("the first change: %q", before)
	}
	for _, script := range []string{
		"echo mine > .GIT/config", "echo mine > .GIT/hooks/new", "echo mine >> .GIT/config", ": > .Git/HEAD", "echo mine > .git/config", "echo mine > .g$'\\u200c'it/config", "mkdir -p in/.git; echo mine > in/.git/config",
		"cp /tmp/x .GIT/config", "cp note.txt .GIT/hooks/new", "cp -r /tmp/hooks .GIT/", "install -m 755 /tmp/x .GIT/hooks/new",
		"mv note.txt .GIT/hooks/new", "cp /tmp/x /tmp/y; mv /tmp/y .GIT/config", "mv .GIT/config /tmp/taken", "mv .GIT/config config", "mv .GIT taken",
		"rm .GIT/config", "rm -r .GIT", "find .GIT -name config -delete", "mkdir -p .GIT/hooks/in; echo mine > .GIT/hooks/in/new",
		"ln /tmp/x .GIT/hooks/new", "ln -s /tmp/x .GIT/hooks/new", "ln -sf /tmp/x .GIT/config",
		"tar xf /tmp/a.tar", "unzip -o /tmp/a.zip", "patch -p1 < /tmp/new.diff", "sed -i s/main/mine/ .GIT/config", "sed 's/.*/mine/w .GIT/hooks/new' note.txt",
		"echo mine | tee .GIT/hooks/new", "dd if=/tmp/x of=.GIT/config", "truncate -s 0 .GIT/config", "sort -o .GIT/config note.txt", "split -l 1 note.txt .GIT/hooks/new", "touch .GIT/hooks/new", "gzip -k .GIT/config",
		`awk 'BEGIN { print "mine" > ".GIT/hooks/new" }'`, "save() { echo mine > $1; }; save .GIT/hooks/new", "bash -c 'echo mine > .GIT/hooks/new'", "bash /tmp/s.sh", "buffer; echo mine > .GIT/config; sync",
	} {
		_, stderr, status := notes.runs(script)
		if status == 0 && !strings.Contains(stderr, own) {
			t.Errorf("%s: ended with %d and %q", script, status, stderr)
		}
		if after := notes.held(gits); !maps.Equal(after, before) {
			t.Errorf("%s: %q, and git's are %q\nwant %q", script, stderr, after, before)
			before = after
		}
	}
	if stdout, stderr, status := notes.runs("cat note.txt; grep -c url .git/config; mkdir .github; echo one > .github/a; echo two > .gitignore; echo three > .gitattributes; echo four > git; cat .github/a .gitignore .gitattributes git"); status != 0 || stdout != "Seen at the pond.\n1\none\ntwo\nthree\nfour\n" {
		t.Errorf("what isn't git's: %d, %q, %q", status, stdout, stderr)
	}
}

// A repository's links to its own folders and files are gone through as ever, and one that leads out of it leads a script nowhere.
func TestDaemonScriptsGoThroughARepositorysLinks(t *testing.T) {
	notes := newTestNotesScripts(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "theirs"), []byte("theirs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, status := notes.runs("mkdir -p docs/more; echo one > docs/a; echo two > docs/b; echo three > docs/more/c; echo four > docs/d"); status != 0 {
		t.Fatal(stderr)
	}
	copied := notes.copied()
	for name, to := range map[string]string{"way": "docs", "deep": "way/more", "file": "docs/a", "docs/up": "../note.txt", "out": outside, "theirs": filepath.Join(outside, "theirs")} {
		if err := os.Symlink(to, filepath.Join(copied, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, one := range []struct{ script, stdout, stderr string }{
		{script: "cat way/a deep/c file docs/up", stdout: "one\nthree\none\nSeen at the pond.\n"},
		{script: "echo 1 > way/a; echo 2 >> way/b; cat docs/a docs/b", stdout: "1\ntwo\n2\n"},
		{script: "sed -i s/three/3/ deep/c; cat docs/more/c", stdout: "3\n"},
		{script: "echo 4 > file; cat docs/a; echo seen > docs/up; cat note.txt", stdout: "4\nseen\n"},
		{script: "cp way/a way/b; mv docs/d note.txt; ls docs; cat docs/b note.txt", stdout: "a\nb\nmore\nup\n4\nfour\n"},
		{script: "rm file docs/b; ls; cat docs/a", stdout: "deep\ndocs\nnote.txt\nout\ntheirs\nway\n4\n"},
		{script: "cat out/theirs", stderr: "cat: out/theirs: Permission denied\n"},
		{script: "echo mine > out/theirs", stderr: "bash: line 1: out/theirs: Permission denied\n"},
		{script: "echo mine > out/new", stderr: "bash: line 1: out/new: Permission denied\n"},
		{script: "echo mine > theirs", stderr: "bash: line 1: theirs: Permission denied\n"},
		{script: "rm out theirs; ls", stdout: "deep\ndocs\nnote.txt\nout\ntheirs\nway\n", stderr: "rm: cannot remove 'out': Permission denied\nrm: cannot remove 'theirs': Permission denied\n"},
	} {
		if stdout, stderr, _ := notes.runs(one.script); stdout != one.stdout || stderr != one.stderr {
			t.Errorf("%s: %q and %q\nwant %q and %q", one.script, stdout, stderr, one.stdout, one.stderr)
		}
	}
	if held := notes.held(outside); len(held) != 1 || held["theirs"] != "theirs\n" {
		t.Errorf("outside there is %q", held)
	}
}

// Archives that hold files of git's own folder.
func writeTestGitsArchives(t *testing.T, folder string) {
	t.Helper()
	tarred, err := os.Create(filepath.Join(folder, "a.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer tarred.Close()
	zipped, err := os.Create(filepath.Join(folder, "a.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer zipped.Close()
	tars, zips := tar.NewWriter(tarred), zip.NewWriter(zipped)
	for _, name := range []string{".GIT/config", ".GIT/hooks/new"} {
		err := tars.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: 5})
		if err == nil {
			_, err = tars.Write([]byte("mine\n"))
		}
		inner, zipErr := zips.Create(name)
		if zipErr == nil {
			_, zipErr = inner.Write([]byte("mine\n"))
		}
		if err := errors.Join(err, zipErr); err != nil {
			t.Fatal(err)
		}
	}
	hooks := filepath.Join(folder, "hooks")
	if err := errors.Join(tars.Close(), zips.Close(), os.Mkdir(hooks, 0o755), os.WriteFile(filepath.Join(hooks, "new"), []byte("mine\n"), 0o644)); err != nil {
		t.Fatal(err)
	}
}
