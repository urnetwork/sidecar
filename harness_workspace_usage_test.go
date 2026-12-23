//go:build !ios_extension && !sidecar_http && !js && !windows

// A workspace's running total and its names (DESIGN-THIRD-PASS 53.5's byte count, C1; MANY-9): an edit and a git
// command walk nothing, the cap still refuses the write that passes it, and both read the tree again after a program
// wrote behind them, and once an hour. A file laid behind the workspace shows whether the tree was read.

package sidecar

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A file only a walk of the tree finds.
func (self *gitTestToolWorld) layBehind(name string, byteCount int) {
	self.t.Helper()
	if err := os.WriteFile(filepath.Join(self.workspace.HostPath(), name), []byte(strings.Repeat("b", byteCount)), 0o600); err != nil {
		self.t.Fatal(err)
	}
}

// What the total holds.
func (self *gitTestToolWorld) usage() int64 {
	self.t.Helper()
	held, err := self.workspace.Usage()
	if err != nil {
		self.t.Fatal(err)
	}
	return held
}

// Every regular file's bytes beneath the workspace, read from the disk.
func (self *gitTestToolWorld) walked() int64 {
	self.t.Helper()
	total := int64(0)
	if err := filepath.WalkDir(self.workspace.HostPath(), func(name string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		info, err := entry.Info()
		if err == nil {
			total += info.Size()
		}
		return err
	}); err != nil {
		self.t.Fatal(err)
	}
	return total
}

// The names as a read of the whole tree finds them: each path's kind, size and text, the ignore files, the roots.
func (self *gitTestToolWorld) namesOf(names *workspaceNames) []string {
	snapshot := names.snapshot()
	lines := []string{}
	for name, row := range snapshot.paths {
		size := row.file.Size
		if row.file.Kind == "folder" {
			size = 0
		}
		lines = append(lines, fmt.Sprintf("%s %s %d %v %v", name, row.file.Kind, size, row.file.Binary, row.file.Hidden))
	}
	for name, content := range snapshot.ignores {
		lines = append(lines, fmt.Sprintf("%s ignores %q", name, content))
	}
	for name := range snapshot.gitRoots {
		lines = append(lines, name+" is a repository")
	}
	slices.Sort(lines)
	return lines
}

// MANY-9: with many files present, 100 edits and the git commands between them walk the tree no times, and the edit
// that passes the cap is still refused.
func TestWorkspaceEditsWalkNothing(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.git("-C", "repo", "init")
	for i := range 2000 {
		world.write(fmt.Sprintf("repo/d%d/f%d.txt", i%20, i), fmt.Sprintf("file %d\n", i))
	}
	world.git("add", "-A")
	world.git("commit", "-m", "many files")
	before := world.usage()
	if walked := world.walked(); before != walked {
		t.Fatalf("the total holds %d bytes, the tree %d", before, walked)
	}
	behind := 5000
	world.layBehind("repo/behind.txt", behind)
	for i := range 100 {
		world.write(fmt.Sprintf("repo/d%d/f%d.txt", i%20, i), fmt.Sprintf("file %d, edited %d\n", i, i))
		if i%25 == 0 {
			world.git("add", fmt.Sprintf("d%d", i%20))
			world.git("commit", "-m", "an edit")
		}
	}
	if held, walked := world.usage(), world.walked(); held != walked-int64(behind) {
		t.Errorf("after 100 edits the total holds %d bytes, the tree %d with %d behind it", held, walked, behind)
	}
	if world.workspace.names.snapshot().paths["repo/behind.txt"] != nil {
		t.Error("an edit or a git command read the whole tree for its names")
	}

	// the cap: the edit that passes it is refused, once a count has found what stands behind the total
	write := func(byteCount int) error {
		_, err := world.workspace.WriteFile("repo/large.txt", []byte(strings.Repeat("l", byteCount)))
		return err
	}
	world.workspace.capByteCount = world.usage() + 1000
	if err := write(1001); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Errorf("an edit past the cap: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(world.workspace.HostPath(), "repo", "large.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused edit landed: %v", err)
	}
	world.workspace.capByteCount = world.walked() + 1000
	if err := write(1000); err != nil {
		t.Errorf("an edit up to the cap: %v", err)
	}
	if err := write(1001); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Errorf("an edit one byte past the cap: %v", err)
	}
	if held, walked := world.usage(), world.walked(); held != walked {
		t.Errorf("the total holds %d bytes, the tree %d", held, walked)
	}
}

// The total and the names read the tree again after a program known to write behind them, and an hour after they last
// did, never before.
func TestWorkspaceReadsTheTreeAgain(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	clock := newRecordTestClock()
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), Clock: clock, CapByteCount: 1024 * 1024, RecountInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Remove() })
	world.workspace = workspace
	world.git("-C", "repo", "init")
	world.write("repo/a.txt", "a\n")
	seen := func(name string) bool {
		world.git("-C", "repo", "status")
		return world.workspace.names.snapshot().paths[name] != nil && world.usage() == world.walked()
	}
	world.layBehind("one.txt", 100)
	if seen("one.txt") {
		t.Error("the tree was read before the hour")
	}
	workspace.wroteBehind()
	if !seen("one.txt") {
		t.Error("the tree was not read after a program wrote behind")
	}
	clock.advance(time.Hour - time.Second)
	world.layBehind("two.txt", 100)
	if seen("two.txt") {
		t.Error("the tree was read again before the hour")
	}
	clock.advance(time.Second)
	if !seen("two.txt") {
		t.Error("the tree was not read again after the hour")
	}
	world.layBehind("three.txt", 100)
	if seen("three.txt") {
		t.Error("the tree was read twice in an hour")
	}
}

// A program that ended while a read of the tree was under way may have written where the read had passed, so that read
// does not answer for it.
func TestWorkspaceReadUnderWayAnswersForNoLaterProgram(t *testing.T) {
	clock := newRecordTestClock()
	survey := &workspaceSurvey{}
	read := survey.begin(clock.Now())
	survey.forget()
	survey.taken(read)
	if !survey.due(clock.Now(), 0) {
		t.Error("a read begun before the program ended answered for it")
	}
	survey.taken(survey.begin(clock.Now()))
	if survey.due(clock.Now(), 0) {
		t.Error("a read begun after it did not")
	}
}

// A write is refused only on a count just taken: what a program freed behind the total is found first.
func TestWorkspaceRefusalCountsFirst(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1000)
	if _, err := workspace.WriteFile("big.txt", []byte(strings.Repeat("b", 900))); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(workspace.HostPath(), "big.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("next.txt", []byte(strings.Repeat("n", 950))); err != nil {
		t.Fatalf("a write that fits: %v", err)
	}
	fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	if err := os.Remove(filepath.Join(workspace.HostPath(), "next.txt")); err != nil {
		t.Fatal(err)
	}
	if err := gitWriteFile(fileSystem, "a.txt", []byte(strings.Repeat("a", 900)), 0o644); err != nil {
		t.Fatalf("a git write that fits: %v", err)
	}
	if err := gitWriteFile(fileSystem, "b.txt", []byte(strings.Repeat("b", 101)), 0o644); !errors.Is(err, ErrGitWorkspaceFull) {
		t.Fatalf("a git write past the cap: %v", err)
	}
	if held, err := workspace.Usage(); err != nil || held != 900 {
		t.Fatalf("the total holds %d: %v", held, err)
	}
}

// A write that fails, a rename of a file onto itself and a file taken back leave the total what the tree holds.
func TestWorkspaceTotalThroughFailures(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	check := func(what string) {
		t.Helper()
		if held, walked := world.usage(), world.walked(); held != walked {
			t.Errorf("%s: the total holds %d bytes, the tree %d", what, held, walked)
		}
	}
	world.write("file.txt", strings.Repeat("f", 300))
	check("a write")
	if _, err := world.workspace.WriteFile("file.txt/beneath.txt", []byte(strings.Repeat("b", 500))); err == nil {
		t.Fatal("a write beneath a file landed")
	}
	check("a write beneath a file")
	if _, err := world.workspace.WriteFile("directory/a.txt", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := world.workspace.WriteFile("directory", []byte("a file")); err == nil {
		t.Fatal("a write over a directory landed")
	}
	check("a write over a directory")
	if err := os.Symlink("file.txt", filepath.Join(world.workspace.HostPath(), "alias.txt")); err != nil {
		t.Fatal(err)
	}
	world.write("alias.txt", strings.Repeat("a", 120))
	check("a write through a link")
	world.write("made.txt", "made")
	if err := world.workspace.undoCreatedFile("made.txt"); err != nil {
		t.Fatal(err)
	}
	if world.workspace.names.snapshot().paths["made.txt"] != nil {
		t.Error("the names hold a file taken back")
	}
	check("a file taken back")
	if err := os.Link(filepath.Join(world.workspace.HostPath(), "file.txt"), filepath.Join(world.workspace.HostPath(), "twin.txt")); err != nil {
		t.Fatal(err)
	}
	world.workspace.wroteBehind()
	check("a second name of a file")
	fileSystem := world.fileSystem(".")
	// rename(2) leaves both names of one file, as a folding host leaves a file renamed to another spelling of its name
	if err := fileSystem.Rename("file.txt", "twin.txt"); err != nil {
		t.Fatal(err)
	}
	check("a file renamed onto itself")
}

// Several writers of one workspace, the file tools and the bundled git with counts between them, stay within the cap
// together, and the total ends as what the tree holds.
func TestWorkspaceTotalWithManyWriters(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.workspace.capByteCount = 200 * 1000
	var writers sync.WaitGroup
	refused := make([]int, 8)
	for writer := range refused {
		writers.Go(func() {
			fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(world.workspace, fmt.Sprintf("tree%d", writer))
			if err != nil {
				t.Error(err)
				return
			}
			defer func() {
				if err := closeFileSystem(); err != nil {
					t.Error(err)
				}
			}()
			for i := range 60 {
				content := []byte(strings.Repeat("c", 100*(1+(writer+i)%9)))
				name := fmt.Sprintf("f%d.txt", i%7)
				switch {
				case i%3 == 0:
					_, err = world.workspace.WriteFile(fmt.Sprintf("tools%d/%s", writer, name), content)
				case i%11 == 0:
					if err = fileSystem.Remove(name); errors.Is(err, os.ErrNotExist) {
						err = nil
					}
				default:
					err = gitWriteFileAtomic(fileSystem, ".", name, content, 0o644, false)
				}
				if errors.Is(err, ErrHarnessWorkspaceFull) || errors.Is(err, ErrGitWorkspaceFull) {
					refused[writer] += 1
				} else if err != nil {
					t.Error(err)
				}
				if i%20 == writer {
					world.workspace.wroteBehind()
				}
			}
		})
	}
	writers.Wait()
	held, walked := world.usage(), world.walked()
	if held != walked || world.workspace.capByteCount < walked {
		t.Fatalf("the total holds %d bytes, the tree %d, %d allowed", held, walked, world.workspace.capByteCount)
	}
	fresh := &harnessWorkspace{root: world.workspace.root}
	if err := fresh.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	if got, want := world.namesOf(&world.workspace.names), world.namesOf(&fresh.names); !slices.Equal(got, want) {
		t.Errorf("the names hold\n%s\nthe tree\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A clock a read of the names asks as it begins, which notes each time it was asked with no read's gate held.
type testNamesGateClock struct {
	Clock
	workspace *harnessWorkspace
	asked     atomic.Int64
	ungated   atomic.Int64
}

// See Clock.
func (self *testNamesGateClock) Now() time.Time {
	self.asked.Add(1)
	if self.workspace.namesGate.TryLock() {
		self.workspace.namesGate.Unlock()
		self.ungated.Add(1)
	}
	return self.Clock.Now()
}

// A read of the disk for the names that began before a git command changed a file publishes before the command's own
// read begins, so the older one never stands over the newer.
func TestNamesReadOneAtATime(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(world.workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	world.write("repo/a.txt", "older")
	names := &world.workspace.names

	// another command's read, which has passed the file and has not published yet
	world.workspace.namesGate.Lock()
	old := names.snapshot()
	scan := world.workspace.newNamesScan()
	if err := scan.walk("."); err != nil {
		t.Fatal(err)
	}
	if err := gitWriteFile(fileSystem, "a.txt", []byte("the newer content"), 0o644); err != nil {
		t.Fatal(err)
	}
	clock := &testNamesGateClock{Clock: clockOrReal(world.workspace.clock), workspace: world.workspace}
	world.workspace.clock = clock
	closed := make(chan error, 1)
	go func() { closed <- closeFileSystem() }()
	scan.publish(old, func(string) bool { return true })
	world.workspace.namesGate.Unlock()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if row := names.snapshot().paths["repo/a.txt"]; row == nil || row.file.Size != uint64(len("the newer content")) {
		t.Errorf("the names hold %+v", row)
	}
	// alone, each kind of read holds the gate itself
	if err := errors.Join(world.workspace.refreshNames(map[string]bool{"repo/a.txt": false}), world.workspace.rescanNames(".")); err != nil {
		t.Fatal(err)
	}
	if clock.asked.Load() != 3 || clock.ungated.Load() != 0 {
		t.Errorf("%d reads of the names, %d of them with no gate held", clock.asked.Load(), clock.ungated.Load())
	}
}

// A file another writer replaces or removes between its listing and its read does not fail the read.
func TestNamesReadThroughAChange(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	hostPath := func(name string) string { return filepath.Join(workspace.HostPath(), name) }
	for _, name := range []string{"replaced.txt", "linked.txt", "removed.txt"} {
		if err := os.WriteFile(hostPath(name), []byte("older"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listed := map[string]os.FileInfo{}
	for _, name := range []string{"replaced.txt", "linked.txt", "removed.txt"} {
		info, err := workspace.root.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		listed[name] = info
	}
	if err := errors.Join(os.WriteFile(hostPath("next.txt"), []byte("the newer content"), 0o600), os.Rename(hostPath("next.txt"), hostPath("replaced.txt")),
		os.Remove(hostPath("linked.txt")), os.Symlink("replaced.txt", hostPath("linked.txt")), os.Remove(hostPath("removed.txt"))); err != nil {
		t.Fatal(err)
	}
	scan := workspace.newNamesScan()
	for name, info := range listed {
		if err := scan.read(name, info); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if row := scan.names["replaced.txt"]; row == nil || row.file.Size != uint64(len("the newer content")) {
		t.Errorf("a replaced file reads as %+v", row)
	}
	if row := scan.names["linked.txt"]; row == nil || row.file.Kind != "link" {
		t.Errorf("a file replaced by a link reads as %+v", row)
	}
	if row := scan.names["removed.txt"]; row != nil {
		t.Errorf("a removed file reads as %+v", row)
	}
}

// After each git command the names are what a read of the whole tree would find, though only the paths git changed
// were read.
func TestGitCommandsPublishTheNamesTheyChange(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	check := func(command string) {
		t.Helper()
		fresh := &harnessWorkspace{root: world.workspace.root}
		if err := fresh.rescanNames("."); err != nil {
			t.Fatal(err)
		}
		got, want := world.namesOf(&world.workspace.names), world.namesOf(&fresh.names)
		// the file laid behind stands for every path no command changed
		want = slices.DeleteFunc(want, func(line string) bool { return strings.HasPrefix(line, "repo/behind.txt ") })
		if !slices.Equal(got, want) {
			t.Fatalf("after %s the names hold\n%s\nthe tree\n%s", command, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if held, walked := world.usage(), world.walked(); held != walked {
			t.Fatalf("after %s the total holds %d bytes, the tree %d", command, held, walked)
		}
	}
	git := func(argv ...string) {
		t.Helper()
		if text, details := world.git(argv...); details.ExitCode != 0 {
			t.Fatalf("git %q: %s", argv, text)
		}
		check("git " + strings.Join(argv, " "))
	}
	world.git("-C", "repo", "init")
	world.layBehind("repo/behind.txt", 10)
	world.workspace.usage.survey.forget()
	for name, content := range map[string]string{
		"repo/a.txt": "a\n", "repo/src/b.txt": "b\n", "repo/src/deep/c.bin": "c\x00\n", "repo/src/deep/d.txt": "d\n",
		"repo/.gitignore": "*.log\nbehind.txt\n", "repo/other/e.txt": "e\n", "outside/f.txt": "f\n",
	} {
		world.write(name, content)
	}
	git("add", "-A")
	git("commit", "-m", "first")
	git("switch", "-c", "topic")
	git("mv", "src", "moved")
	git("mv", "a.txt", "moved/a2.txt")
	git("rm", "other/e.txt")
	world.write("repo/.gitignore", "*.log\nbehind.txt\n*.tmp\n")
	world.write("repo/moved/deep/new/g.txt", "g\n")
	git("add", "-A")
	git("commit", "-m", "second")
	git("switch", "main")
	world.write("repo/other/e.txt", "changed\n")
	git("stash")
	git("stash", "pop")
	git("restore", "other/e.txt")
	git("merge", "topic")
	git("reset", "--hard", "HEAD~1")
	git("switch", "topic")
	// a folder's place taken by a file, and back
	git("rm", "-r", "moved/deep")
	world.write("repo/moved/deep", "a file now\n")
	git("add", "-A")
	git("commit", "-m", "third")
	git("switch", "main")
	git("switch", "topic")
	git("reset", "--hard", "HEAD~1")
	// a linked worktree beside the repository, whose folder goes with it
	git("worktree", "add", "-b", "side", "../linked")
	git("worktree", "remove", "../linked")
}

// A jj workspace stays a repository when the git beside it goes, whether the whole tree is read or the changed path
// alone, and jj's own files are never among the names (DESIGN-THIRD-PASS.md 52.5).
func TestNamesKeepAJjWorkspaceWithoutGit(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	for name, content := range map[string]string{
		"repo/.git": "gitdir: elsewhere\n", "repo/.jj/repo/store/type": "git", "repo/notes.md": "notes\n",
		"plain/.git": "gitdir: elsewhere\n", "plain/notes.md": "notes\n",
	} {
		file := filepath.Join(workspace.HostPath(), name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, want ...string) {
		t.Helper()
		snapshot := workspace.names.snapshot()
		if roots := slices.Sorted(maps.Keys(snapshot.gitRoots)); !slices.Equal(roots, want) {
			t.Errorf("%s: the repositories are %v", what, roots)
		}
		if paths := slices.Sorted(maps.Keys(snapshot.paths)); !slices.Equal(paths, []string{"plain", "plain/notes.md", "repo", "repo/notes.md"}) {
			t.Errorf("%s: the names are %q", what, paths)
		}
	}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	check("a read of the whole tree", "plain", "repo")
	for _, folder := range []string{"plain", "repo"} {
		fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(workspace, folder)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(fileSystem.Remove(".git"), closeFileSystem()); err != nil {
			t.Fatal(err)
		}
	}
	check("a read of the changed paths", "repo")
}

// A path that will not read as it was noted falls back to a read of the whole tree, which then holds what changed.
func TestNamesFallBackToTheWholeTree(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.git("-C", "repo", "init")
	world.layBehind("repo/behind.txt", 10)
	names := &world.workspace.names
	if err := world.workspace.refreshNames(map[string]bool{"repo/gone/x.txt": true, "repo/.git": false}); err != nil {
		t.Fatal(err)
	}
	if snapshot := names.snapshot(); snapshot.paths["repo/behind.txt"] != nil || !snapshot.gitRoots["repo"] {
		t.Errorf("a changed path that is gone read the tree: %q, repositories %v", slices.Collect(maps.Keys(snapshot.paths)), snapshot.gitRoots)
	}
	unreadable := filepath.Join(world.workspace.HostPath(), "repo", "locked.txt")
	if err := os.WriteFile(unreadable, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	if file, err := os.Open(unreadable); err == nil {
		file.Close()
		t.Skip("this user reads every file")
	}
	if err := world.workspace.refreshNames(map[string]bool{"repo/locked.txt": false}); err == nil {
		t.Error("a file that does not read was published")
	}
	if err := os.Remove(unreadable); err != nil {
		t.Fatal(err)
	}
	if err := world.workspace.refreshNames(nil); err != nil {
		t.Fatal(err)
	}
	if names.snapshot().paths["repo/behind.txt"] == nil {
		t.Error("the names were not read again after a path did not read")
	}
}
