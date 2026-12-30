package urbash

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// A network in memory with the rules of the real one that a script can meet: versions, one push for a save, all of it
// or none, repositories that are locked or Git's, and folders that come with their first file and stay until they are
// removed.
type fakeEvs struct {
	stateLock   sync.Mutex
	repos       []*Repo
	repoFiles   map[string]map[string]*fakeFile
	repoFolders map[string]map[string]bool
	// Every version that each file had, by its repository's id and path.
	versions map[string][]*fakeFile
	// How long a save takes, before others can see it.
	saveTime time.Duration
	// How long an answer is on its way, which has what was there when it was asked for. A file's content takes three times
	// as long.
	answerTime time.Duration
	pushes     []string
	lastPush   uint64
	asked      []int
	refuses    error
	// Why nobody can say which repositories there are, as where this device has no network to ask.
	reposErr  error
	statCount int
	listCount int
}

type fakeFile struct {
	content []byte
	version *Version
}

const (
	notesId = "3f2a000000000000"
	plumId  = "77aa000000000000"
	codeId  = "55ab000000000000"
)

func newFakeEvs() *fakeEvs {
	evs := &fakeEvs{repoFiles: map[string]map[string]*fakeFile{}, repoFolders: map[string]map[string]bool{}, repos: []*Repo{
		{Id: notesId, Name: "notes"}, {Id: plumId, Name: "plum", ReadOnly: "this device may read this repository and not change it"},
		{Id: "91c0000000000000", Name: "twin"}, {Id: "91c1000000000000", Name: "twin"}, {Id: "0000000000000001", Name: "passwords", Locked: true},
	}}
	evs.put(notesId, "todo.md", "oil the lamps\nfix the gate\n")
	evs.put(notesId, "2026/may.md", "Plum Ltd\n")
	evs.put(notesId, "2026/june.md", "Plum Ltd again\n")
	evs.put(plumId, "main.go", "package main\n")
	evs.put("0000000000000001", "secret", "outside-marker\n")
	evs.pushes = nil
	return evs
}

// See AbsentTeller.
func (self *fakeEvs) RepoAbsent(name string, repos []string) string {
	return "no repository " + name + " beside " + strings.Join(repos, ", ")
}

// Somebody else's push of one file.
func (self *fakeEvs) put(repoId string, name string, content string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.repoFiles[repoId] == nil {
		self.repoFiles[repoId], self.repoFolders[repoId] = map[string]*fakeFile{}, map[string]bool{}
	}
	self.makeFoldersWithLock(repoId, name)
	self.lastPush += 1
	self.repoFiles[repoId][name] = &fakeFile{content: []byte(content), version: &Version{Number: self.lastPush, PushId: strconv.FormatUint(self.lastPush, 10), ByteCount: int64(len(content)), Time: time.Unix(1700000000, 0)}}
	self.keepWithLock(repoId, name)
}

func (self *fakeEvs) keepWithLock(repoId string, name string) {
	if self.versions == nil {
		self.versions = map[string][]*fakeFile{}
	}
	self.versions[repoId+"/"+name] = append(self.versions[repoId+"/"+name], self.repoFiles[repoId][name])
}

func (self *fakeEvs) makeFoldersWithLock(repoId string, name string) {
	for folder := path.Dir(name); folder != "."; folder = path.Dir(folder) {
		self.repoFolders[repoId][folder] = true
	}
}

func (self *fakeEvs) text(repoId string, name string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if file := self.repoFiles[repoId][name]; file != nil {
		return string(file.content)
	}
	return "(none)"
}

func (self *fakeEvs) Repos(context.Context) ([]*Repo, error) { return self.repos, self.reposErr }

func (self *fakeEvs) List(_ context.Context, place *Place) ([]*Entry, error) {
	defer time.Sleep(self.answerTime)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listCount += 1
	if place.Repo.Locked {
		return nil, errors.New("a locked repository was listed")
	}
	names, below := map[string]bool{}, place.Path+"/"
	if place.Path == "" {
		below = ""
	}
	for name := range self.repoFiles[place.Repo.Id] {
		if rest, ok := strings.CutPrefix(name, below); ok {
			child, _, folder := strings.Cut(rest, "/")
			names[child] = folder
		}
	}
	for name := range self.repoFolders[place.Repo.Id] {
		if rest, ok := strings.CutPrefix(name, below); ok {
			child, _, _ := strings.Cut(rest, "/")
			names[child] = true
		}
	}
	if self.repoFiles[place.Repo.Id][place.Path] != nil {
		return nil, bash.ErrNotDirectory
	}
	if place.Path != "" && !self.repoFolders[place.Repo.Id][place.Path] {
		return nil, fs.ErrNotExist
	}
	entries := []*Entry{}
	for name, folder := range names {
		entries = append(entries, &Entry{Name: name, Folder: folder, Generated: name == gitName})
	}
	return entries, nil
}

func (self *fakeEvs) Stat(ctx context.Context, place *Place, sized bool) (*Version, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(self.answerTime):
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.statCount += 1
	if self.repoFolders[place.Repo.Id][place.Path] || place.Path == "" {
		if sized {
			return nil, errors.New("a folder's size was asked for")
		}
		return &Version{Number: 1, Time: time.Unix(1700000000, 0)}, nil
	}
	if file := self.repoFiles[place.Repo.Id][place.Path]; file != nil {
		return file.version, nil
	}
	return nil, fs.ErrNotExist
}

func (self *fakeEvs) Read(_ context.Context, place *Place, out io.Writer) (*Version, error) {
	defer time.Sleep(3 * self.answerTime)
	self.stateLock.Lock()
	file := self.repoFiles[place.Repo.Id][place.Path]
	self.stateLock.Unlock()
	if file == nil {
		return nil, fs.ErrNotExist
	}
	_, err := io.Copy(out, bytes.NewReader(file.content))
	return file.version, err
}

// Every version of a file is kept.
func (self *fakeEvs) ReadVersion(_ context.Context, place *Place, version uint64, out io.Writer) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, file := range self.versions[place.Repo.Id+"/"+place.Path] {
		if file.version.Number == version {
			_, err := out.Write(file.content)
			return err
		}
	}
	return fs.ErrNotExist
}

func (self *fakeEvs) Save(_ context.Context, repo *Repo, changes []*Change) ([]*Version, error) {
	time.Sleep(self.saveTime)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if repo.ReadOnly != "" || repo.Locked {
		return nil, errors.New("a save reached a repository that takes none")
	}
	files := self.repoFiles[repo.Id]
	for _, change := range changes {
		if change.Folder {
			if !change.Remove || !self.repoFolders[repo.Id][change.Path] {
				return nil, &fs.PathError{Op: "save", Path: change.Path, Err: errors.New("no such folder to remove")}
			}
			continue
		}
		standing := files[change.Path]
		if (standing == nil) != (change.Base == nil) || standing != nil && standing.version.Number != change.Base.Number {
			return nil, &fs.PathError{Op: "save", Path: change.Path, Err: ErrChanged}
		}
	}
	self.lastPush += 1
	versions, said := []*Version{}, []string{}
	for _, change := range changes {
		version := &Version{Number: self.lastPush, PushId: strconv.FormatUint(self.lastPush, 10), ByteCount: int64(len(change.Content)), Time: time.Unix(1700000000, 0)}
		versions = append(versions, version)
		if change.Folder {
			delete(self.repoFolders[repo.Id], change.Path)
			said = append(said, "-"+change.Path+"/")
			continue
		}
		if change.Remove {
			delete(files, change.Path)
			said = append(said, "-"+change.Path)
			continue
		}
		files[change.Path] = &fakeFile{content: change.Content, version: version}
		self.keepWithLock(repo.Id, change.Path)
		self.makeFoldersWithLock(repo.Id, change.Path)
		said = append(said, change.Path)
	}
	for _, change := range changes {
		for name := range files {
			if change.Folder && strings.HasPrefix(name, change.Path+"/") {
				return nil, &fs.PathError{Op: "save", Path: change.Path, Err: errors.New("a folder was removed with a file in it")}
			}
		}
	}
	self.pushes = append(self.pushes, repo.Name+": "+strings.Join(said, " "))
	return versions, nil
}

func (self *fakeEvs) Confirm(_ context.Context, count int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, count)
	return self.refuses
}

// One script over a network, as a terminal runs it but for its /tmp, which is in memory.
type fakeRun struct {
	stdout string
	stderr string
	status int
	err    error
}

func runOver(t *testing.T, evs *fakeEvs, script string) *fakeRun {
	t.Helper()
	settings := bash.DefaultSettings()
	temporary := bash.NewMemoryFiles(settings, time.Now)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	status, err := Run(t.Context(), &Args{Evs: evs, Temporary: temporary, Dir: "/evs/notes", Now: time.Now, Stdout: stdout, Stderr: stderr}, script)
	return &fakeRun{stdout: stdout.String(), stderr: stderr.String(), status: status, err: err}
}

// What a script prints, what it pushes, and what it says where it can't.
func TestScriptsOverEvs(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
		pushes []string
	}{
		{script: "ls /; ls /evs; pwd; ls; ls 2026", stdout: "evs\ntmp\nnotes\npasswords\nplum\ntwin~91c0\ntwin~91c1\n/evs/notes\n2026\ntodo.md\njune.md\nmay.md\n"},
		{script: "cat todo.md; cat /evs/id:" + notesId + "/2026/may.md; wc -c < todo.md; grep -rl Plum .", stdout: "oil the lamps\nfix the gate\nPlum Ltd\n27\n./2026/june.md\n./2026/may.md\n"},
		{script: "find /evs/notes -type f | sort; [ -f todo.md ] && [ -d 2026 ] && [ ! -e none ] && echo ok", stdout: "/evs/notes/2026/june.md\n/evs/notes/2026/may.md\n/evs/notes/todo.md\nok\n"},
		{script: "echo new > a.md; cat a.md; ls", stdout: "new\n2026\na.md\ntodo.md\n", pushes: []string{"notes: a.md"}},
		{script: "echo more >> todo.md; tail -n 2 todo.md", stdout: "fix the gate\nmore\n", pushes: []string{"notes: todo.md"}},
		{script: "for i in 1 2 3; do echo $i > n$i; done; cat n*; rm n?; ls", stdout: "1\n2\n3\n2026\ntodo.md\n", pushes: []string{"notes: n1", "notes: n2", "notes: n3", "notes: -n1 -n2 -n3"}},
		{script: "sed -i 's/Ltd/Oy/' 2026/*.md; cat 2026/*", stdout: "Plum Oy again\nPlum Oy\n", pushes: []string{"notes: 2026/june.md 2026/may.md"}},
		{script: "find . -name '*.md' -exec sed -i 's/Ltd/Oy/' {} \\;; cat 2026/may.md", stdout: "Plum Oy\n", pushes: []string{"notes: 2026/june.md 2026/may.md"}},
		// what stays as it was is no save, by whatever command, and one that is changed and changed back is none either
		{script: "sed -i 's/Ltd/Oy/' todo.md; cat todo.md > /tmp/t; cp /tmp/t todo.md; tee todo.md < /tmp/t; sed -i.old s/lad/lat/ todo.md; ls", stdout: "oil the lamps\nfix the gate\n2026\ntodo.md\ntodo.md.old\n", pushes: []string{"notes: todo.md.old"}},
		{script: "buffer; sed -i s/oil/fill/ todo.md; sed -i s/fill/oil/ todo.md; mv 2026/may.md may; mv may 2026/may.md; sync; echo a > a; echo b > a; echo b > a", pushes: []string{"notes: a", "notes: a"}},
		{script: "rm -r 2026; ls; ls 2026; echo $?", stdout: "todo.md\n2\n", stderr: "ls: cannot access '2026': No such file or directory\n", pushes: []string{"notes: -2026/ -2026/june.md -2026/may.md"}},
		{script: "mv todo.md done.md; ls; mv 2026 old; find . -type f | sort", stdout: "2026\ndone.md\n./done.md\n./old/june.md\n./old/may.md\n", pushes: []string{"notes: done.md -todo.md", "notes: -2026/ -2026/june.md -2026/may.md old/june.md old/may.md"}},
		{script: "mkdir -p x/y; ls -d x/y; echo hi > x/y/z; find x | sort; rm x/y/z; ls x/y; rmdir x/y x; ls", stdout: "x/y\nx\nx/y\nx/y/z\n2026\ntodo.md\n", pushes: []string{"notes: x/y/z", "notes: -x/y/z", "notes: -x/ -x/y/"}},
		{script: "cp -r 2026 /tmp/; echo changed > /tmp/2026/may.md; cp /tmp/2026/may.md 2026/; cat 2026/may.md; diff -r 2026 /tmp/2026 && echo same", stdout: "changed\nsame\n", pushes: []string{"notes: 2026/may.md"}},
		{script: "tar cf /tmp/t.tar 2026; mkdir copy; tar xf /tmp/t.tar -C copy; find copy -type f | sort", stdout: "copy/2026/june.md\ncopy/2026/may.md\n", pushes: []string{"notes: copy/2026/june.md copy/2026/may.md"}},
		// a file is what was written to it so far, as on a disk, and saved once it is closed
		{script: "sort todo.md > todo.md; wc -c < todo.md; echo a b c | tee x x | cat; cat x", stdout: "0\na b c\na b c\n", pushes: []string{"notes: todo.md", "notes: x"}},
		{script: "{ echo one; cat y; wc -c < y; rm y; echo two; } > y; ls; echo x >> todo.md; : >> todo.md; ls todo.md", stdout: "2026\ntodo.md\ntodo.md\n", pushes: []string{"notes: todo.md"},
			stderr: "cat: y: input file is output file\n"},
		{script: "mv todo.md t; mv t todo.md; rm todo.md; echo again > todo.md; cat todo.md todo.md/x", stdout: "again\n", status: 1, stderr: "cat: todo.md/x: Not a directory\n",
			pushes: []string{"notes: t -todo.md", "notes: -t todo.md", "notes: -todo.md", "notes: todo.md"}},
		{script: "touch new; wc -c new; touch todo.md; echo $?", stdout: "0 new\n0\n", pushes: []string{"notes: new"}},
		{script: "stat -c '%s %F' todo.md 2026; du -b todo.md; ls -l todo.md | cut -c1-10", stdout: "27 regular file\n4096 directory\n27\ttodo.md\n-rw-r--r--\n"},
		// a Git repository, a locked one, two of a name, and the root
		{script: "cat /evs/plum/main.go; echo x > /evs/plum/main.go; echo $?; rm /evs/plum/main.go", stdout: "package main\n1\n", status: 1,
			stderr: "bash: line 1: /evs/plum/main.go: this device may read this repository and not change it\nrm: cannot remove '/evs/plum/main.go': this device may read this repository and not change it\n"},
		{script: "ls -ld /evs/passwords | cut -c1-10; ls /evs/passwords; cat /evs/passwords /evs/passwords/secret; grep -r marker /evs/passwords", stdout: "d---------\n", status: 2,
			stderr: "ls: cannot open directory '/evs/passwords': Permission denied\ncat: /evs/passwords: Permission denied\ncat: /evs/passwords/secret: Permission denied\ngrep: /evs/passwords: Permission denied\n"},
		{script: "ls /evs/twin", status: 2, stderr: "ls: cannot access '/evs/twin': there are 2 of this name: twin~91c0, twin~91c1\n"},
		{script: "mv todo.md /evs/new/a; cp todo.md /evs/new/b; echo x > /evs/new/c; mkdir /evs/new/d; mkdir -p /evs/new/d/e; ls", stdout: "2026\ntodo.md\n",
			stderr: "mv: cannot move 'todo.md' to '/evs/new/a': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"cp: cannot create regular file '/evs/new/b': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"bash: line 1: /evs/new/c: no repository new beside notes, twin~91c0, twin~91c1\n" +
				"mkdir: cannot create directory '/evs/new/d': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"mkdir: cannot create directory '/evs/new': no repository new beside notes, twin~91c0, twin~91c1\n"},
		// with a / at its end too, where a disk says of a folder that isn't there that it is none
		{script: "mv todo.md /evs/new/; cp todo.md /evs/new/; mv todo.md 2026 /evs/new/; cp -t /evs/new todo.md; mv todo.md none/; mv todo.md 2026 none/; ls", stdout: "2026\ntodo.md\n",
			stderr: "mv: cannot move 'todo.md' to '/evs/new/': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"cp: cannot create regular file '/evs/new/': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"mv: target '/evs/new/': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"cp: target directory '/evs/new': no repository new beside notes, twin~91c0, twin~91c1\n" +
				"mv: cannot move 'todo.md' to 'none/': Not a directory\nmv: target 'none/': No such file or directory\n"},
		{script: "mkdir /evs/new; echo $?; rm -rf /evs/notes; echo $?; ls; touch /evs/x; mv todo.md /evs/y; ls", stdout: "1\n1\n2026\ntodo.md\n2026\ntodo.md\n",
			stderr: "mkdir: cannot create directory '/evs/new': no repository new beside notes, twin~91c0, twin~91c1\nrm: cannot remove '/evs/notes': a repository is removed by the person alone: ur evs delete 3f2a000000000000\n" +
				"touch: cannot touch '/evs/x': no repository x beside notes, twin~91c0, twin~91c1\nmv: cannot move 'todo.md' to '/evs/y': no repository y beside notes, twin~91c0, twin~91c1\n"},
		// a whole folder too, and the root is a folder like another
		{script: "mv 2026 /evs/old; echo x > /evs; rm -r /evs/plum/none; ls", stdout: "2026\ntodo.md\n",
			stderr: "mv: cannot move '2026' to '/evs/old': no repository old beside notes, twin~91c0, twin~91c1\nbash: line 1: /evs: Is a directory\n" +
				"rm: cannot remove '/evs/plum/none': No such file or directory\n"},
		{script: "echo x > none/a; echo x > todo.md/a; cat todo.md/a; ln -s todo.md l; echo $?", stdout: "1\n",
			stderr: "bash: line 1: none/a: No such file or directory\nbash: line 1: todo.md/a: Not a directory\ncat: todo.md/a: Not a directory\nln: failed to create symbolic link 'l': Operation not supported\n"},
	} {
		evs := newFakeEvs()
		got := runOver(t, evs, one.script)
		if got.err != nil || got.stdout != one.stdout || got.stderr != one.stderr || got.status != one.status || !slices.Equal(evs.pushes, one.pushes) {
			t.Errorf("%s\n got %q\nwant %q\nsaid %q\nwant %q\nstatus %d, want %d, %v\npushed %q\n  want %q", one.script, got.stdout, one.stdout, got.stderr, one.stderr, got.status, one.status, got.err, evs.pushes, one.pushes)
		}
	}
}

// Between buffer and sync a script sees its own changes and nobody else does. sync saves them with one push, and a
// script that ends before it saves none of them.
func TestBufferHoldsUntilSync(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
		pushes []string
	}{
		{script: "buffer; for f in 2026/*.md; do sed -i 's/Ltd/Oy/' $f; done; cat 2026/may.md; echo a > b; ls; sync; cat 2026/may.md", stdout: "Plum Oy\n2026\nb\ntodo.md\nPlum Oy\n", pushes: []string{"notes: 2026/june.md 2026/may.md b"}},
		{script: "buffer; echo a > b; rm b; echo c > todo.md; echo d > todo.md; sync", pushes: []string{"notes: todo.md"}},
		{script: "buffer; echo a > b", stderr: "bash: the script ended before sync, so 1 change wasn't saved\n", status: 1},
		{script: "set -e; buffer; echo a > b; echo b > c; false; sync", stderr: "bash: the script ended before sync, so 2 changes weren't saved\n", status: 1},
		{script: "buffer; buffer; echo $?; sync; sync; echo $?", stdout: "1\n0\n", stderr: "buffer: a buffer is open already; sync ends it\n"},
		{script: "buffer; rm -r 2026; ls; mkdir 2026; echo x > 2026/may.md; ls 2026; sync", stdout: "todo.md\nmay.md\n", pushes: []string{"notes: -2026/june.md 2026/may.md"}},
		{script: "buffer; mv todo.md t; mv t u; cat u | head -n 1; sync; ls", stdout: "oil the lamps\n2026\nu\n", pushes: []string{"notes: -todo.md u"}},
		{script: "buffer; echo a > /tmp/x; cat /tmp/x; sync; echo $?", stdout: "a\n0\n"},
		// a folder stays without its files until it is removed
		{script: "buffer; rm 2026/*; ls; mv 2026 old; mkdir 2026; rmdir 2026 old; ls; sync; ls", stdout: "2026\ntodo.md\ntodo.md\ntodo.md\n", pushes: []string{"notes: -2026/ -2026/june.md -2026/may.md"}},
	} {
		evs := newFakeEvs()
		got := runOver(t, evs, one.script)
		if got.err != nil || got.stdout != one.stdout || got.stderr != one.stderr || got.status != one.status || !slices.Equal(evs.pushes, one.pushes) {
			t.Errorf("%s\n got %q\nwant %q\nsaid %q\nwant %q\nstatus %d, want %d, %v\npushed %q\n  want %q", one.script, got.stdout, one.stdout, got.stderr, one.stderr, got.status, one.status, got.err, evs.pushes, one.pushes)
		}
	}
}

// Someone else's change between a script's read and its write is never written over, and in a buffer nothing of the
// repository is saved then.
func TestNeverSavesOverANewerVersion(t *testing.T) {
	for _, one := range []struct {
		script string
		stderr string
		text   string
	}{
		{script: "x=$(cat todo.md); meanwhile; echo \"$x and more\" > todo.md", stderr: "bash: line 1: todo.md: someone changed it since it was read, so it wasn't saved\n", text: "theirs\n"},
		{script: "meanwhile; echo mine > todo.md", text: "mine\n"},
		{script: "x=$(cat todo.md); meanwhile; rm todo.md", stderr: "rm: /evs/notes/todo.md: someone changed it since it was read, so it wasn't saved\n", text: "theirs\n"},
		{script: "buffer; echo other > a; echo mine >> todo.md; meanwhile; sync", stderr: "sync: /evs/notes/todo.md: someone changed it since it was read, so it wasn't saved\n", text: "theirs\n"},
		{script: "[ -e fresh ] || made; echo mine > fresh", text: "oil the lamps\nfix the gate\n"},
	} {
		evs := newFakeEvs()
		stderr := &bytes.Buffer{}
		_, err := Run(t.Context(), &Args{Evs: evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Now: time.Now, Stderr: stderr, Commands: map[string]bash.Command{
			"meanwhile": func(context.Context, *bash.Call) int { evs.put(notesId, "todo.md", "theirs\n"); return 0 },
			"made":      func(context.Context, *bash.Call) int { evs.put(notesId, "fresh", "theirs\n"); return 0 },
		}}, one.script)
		if err != nil || stderr.String() != one.stderr || evs.text(notesId, "todo.md") != one.text {
			t.Errorf("%s\nsaid %q\nwant %q\nleft %q, want %q, %v", one.script, stderr.String(), one.stderr, evs.text(notesId, "todo.md"), one.text, err)
		}
		if evs.text(notesId, "a") != "(none)" {
			t.Errorf("%s\nsaved a part of the buffer", one.script)
		}
	}
}

// Past Settings.ReplaceCount files replaced or removed the person is asked, once. Without a yes the script ends there.
func TestManyAtOnceAsksThePerson(t *testing.T) {
	refused := errors.New("the person has to allow this first")
	for _, one := range []struct {
		script  string
		refuses error
		asked   []int
		left    int
	}{
		{script: "rm -r many", asked: []int{60}, left: 0},
		{script: "rm -r many; echo went on > after", refuses: refused, asked: []int{60}, left: 60},
		{script: "for f in many/*; do rm $f; done; echo went on > after", refuses: refused, asked: []int{51}, left: 10},
		{script: "for f in many/*; do rm $f; done", asked: []int{51}, left: 0},
		{script: "buffer; for f in many/*; do echo x > $f; done; sync; echo went on > after", refuses: refused, asked: []int{60}, left: 60},
		{script: "for i in $(seq 70); do echo $i > new$i; done", left: 60},
		{script: "sed -i s/word/other/ many/*; for f in many/*; do sed -i s/word/other/ $f; done; sed -i s/text/other/ many/10*", left: 50},
	} {
		evs := newFakeEvs()
		for i := range 60 {
			evs.put(notesId, path.Join("many", strconv.Itoa(100+i)), "text\n")
		}
		evs.refuses = one.refuses
		got := runOver(t, evs, one.script)
		left := 0
		for name, file := range evs.repoFiles[notesId] {
			if strings.HasPrefix(name, "many/") && string(file.content) == "text\n" {
				left += 1
			}
		}
		if !slices.Equal(evs.asked, one.asked) || left != one.left || !errors.Is(got.err, one.refuses) {
			t.Errorf("%s\nasked %v, want %v, left %d, want %d, ended with %v, said %.200q", one.script, evs.asked, one.asked, left, one.left, got.err, got.stderr)
		}
		if one.refuses != nil && evs.text(notesId, "after") != "(none)" {
			t.Errorf("%s\nwent on", one.script)
		}
	}
}

// Looking around asks for no file's size, and a long listing asks for each once.
func TestListingAsksForSizesOnlyWhenTheyAreShown(t *testing.T) {
	for _, one := range []struct {
		script string
		stats  int
	}{
		{script: "ls; ls 2026; find . ; echo */*; [ -f todo.md ]", stats: 0},
		{script: "ls -l 2026", stats: 2},
	} {
		evs := newFakeEvs()
		if got := runOver(t, evs, one.script); got.err != nil || got.stderr != "" || evs.statCount != one.stats {
			t.Errorf("%s\nasked %d times, want %d, said %q, %v", one.script, evs.statCount, one.stats, got.stderr, got.err)
		}
	}
}

// A git repository's folder has its .git, by its name and in a listing that asks for all, and what goes through whole
// folders passes it by. Only git changes it. Changes of the other files are git's to undo, so nobody is asked about many.
func TestAGitFolderIsPassedBy(t *testing.T) {
	evs := newFakeEvs()
	evs.repos = append(evs.repos, &Repo{Id: codeId, Name: "code", Git: true})
	evs.put(codeId, ".git/HEAD", "ref: refs/heads/main\n")
	evs.put(codeId, ".git/config", "[core]\n")
	evs.put(codeId, "core.go", "package core\n")
	evs.pushes = nil
	for i := range 60 {
		evs.put(codeId, path.Join("many", strconv.Itoa(100+i)), "text\n")
	}
	got := runOver(t, evs, "cd /evs/code; ls; ls -a | grep git; [ -d .git ] && cat .git/HEAD; grep -r core . ; find . -name '*o*' | sort; echo x > .git/HEAD; rm -r many; ls; cp -r . /tmp/c; ls -a /tmp/c | tail -n 1; du -s . > /dev/null")
	if got.err != nil || got.stdout != "core.go\nmany\n.git\nref: refs/heads/main\n./core.go:package core\n./core.go\ncore.go\ncore.go\n" || got.stderr != "bash: line 1: .git/HEAD: only git changes its own files\n" || len(evs.asked) != 0 {
		t.Errorf("%q\nsaid %q\nasked %v, %v", got.stdout, got.stderr, evs.asked, got.err)
	}
}

// On a disk each of them stands, however long a save takes.
func TestCommandsThatWriteAtTheSameTimeLoseNothing(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		files  map[string]string
	}{
		{script: "for i in 1 2 3 4 5 6; do (echo $i >> log) & done; wait; sort log", stdout: "1\n2\n3\n4\n5\n6\n"},
		{script: "for i in 1 2 3 4 5 6; do (echo $i | tee -a log > /dev/null) & done; wait; sort log", stdout: "1\n2\n3\n4\n5\n6\n"},
		{script: "for i in 1 2 3; do echo $i >> log & seq 7 9 | tee -a log > /dev/null & done; wait; sort -n log | uniq -c | tr -d ' ' | tr '\\n' ' '", stdout: "11 12 13 37 38 39 "},
		// the last one stands, and none is refused
		{script: "for i in 1 2 3 4; do (echo $i > n; echo $i$i > n) & done; wait; wc -l < n; echo last > n", stdout: "1\n", files: map[string]string{"n": "last\n"}},
		// what is being saved is there already for the others
		{script: "(echo new > todo.md) & sleep 0.02; cat todo.md; wc -c < todo.md; wait", stdout: "new\n4\n"},
		{script: "(echo new | tee fresh > /dev/null) & sleep 0.02; cat fresh; mv fresh there; wait; ls", stdout: "new\n2026\nthere\ntodo.md\n", files: map[string]string{"there": "new\n", "fresh": "(none)"}},
		// each in its own file, none waiting for another
		{script: "for i in 1 2 3 4 5; do echo $i > f$i & done; wait; cat f?", stdout: "1\n2\n3\n4\n5\n"},
		// what a command wrote until it was ended stands
		{script: "{ echo half; sleep 0.5; } | timeout 0.2 tee part > /dev/null; cat part; echo whole > part", stdout: "half\n", files: map[string]string{"part": "whole\n"}},
		{script: "seq 200000 | tee all | head -n 1; wc -l < all | grep -c .", stdout: "1\n1\n"},
		{script: "buffer; for i in 1 2 3; do (echo $i >> log) & done; (echo 4 | tee -a log > /dev/null) & wait; sort log; sync; sort log | tail -n 1", stdout: "1\n2\n3\n4\n4\n"},
	} {
		evs := newFakeEvs()
		evs.saveTime = 50 * time.Millisecond
		got := runOver(t, evs, one.script)
		if got.stdout != one.stdout || got.stderr != "" || got.err != nil {
			t.Errorf("%s\n got %q\nwant %q\nsaid %q, %v", one.script, got.stdout, one.stdout, got.stderr, got.err)
		}
		for name, want := range one.files {
			if text := evs.text(notesId, name); text != want {
				t.Errorf("%s\nleft %s as %q, want %q", one.script, name, text, want)
			}
		}
	}
}

// An answer from before a save says nothing of what is there after it.
func TestALateAnswerIsNotKeptOverASave(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
	}{
		{script: "{ echo a > a; ls > /dev/null & sleep 0.02; } > new; wait; ls", stdout: "2026\na\nnew\ntodo.md\n"},
		{script: "ls > /dev/null; cat todo.md > /dev/null & sleep 0.02; echo x > todo.md; wait; echo y > todo.md; cat todo.md", stdout: "y\n"},
		// ended while it asks for the size, which is then none
		{script: "timeout 1.2 tail -s 0.01 -n 1 -f todo.md; echo $?", stdout: "fix the gate\n124\n"},
	} {
		evs := newFakeEvs()
		evs.saveTime, evs.answerTime = 20*time.Millisecond, 100*time.Millisecond
		if got := runOver(t, evs, one.script); got.stdout != one.stdout || got.stderr != "" || got.err != nil {
			t.Errorf("%s\n got %q\nwant %q\nsaid %q, %v", one.script, got.stdout, one.stdout, got.stderr, got.err)
		}
	}
}

// What a command does beside the network's files needs no network: it neither fails nor says a word of it.
func TestACommandWithoutItsFilesNeedsNoNetwork(t *testing.T) {
	evs := newFakeEvs()
	evs.reposErr = errors.New("no network")
	run := runOver(t, evs, "echo oil | tr o O > /tmp/a; cat /tmp/a; cat /evs/notes/todo.md; echo $?")
	if run.stdout != "Oil\n1\n" || run.stderr != "cat: /evs/notes/todo.md: no network\n" {
		t.Errorf("printed %q, said %q", run.stdout, run.stderr)
	}
}
