//go:build !ios_extension && !sidecar_http

// A checkout trusts the index's stat values as status does (the third pass's 53.5; MANY-11): an unchanged file is
// neither read nor hashed, a file changed at or after the index's time is hashed by git's own racy rule, and the rule
// still holds once another command has written the index again.

package sidecar

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A repository on a counted fake file system whose main and other branches hold fileCount files and differ in one.
type gitTestTwoBranches struct {
	t          *testing.T
	fake       *gitFakeFileSystem
	counted    *gitCountingFileSystem
	repository *GitRepository
	main       EvsGitOid
	other      EvsGitOid
}

// The file the two branches differ in.
const gitTestDifferingFile = "d1/differs.txt"

func newGitTestTwoBranches(t *testing.T, fileCount int) *gitTestTwoBranches {
	t.Helper()
	fake := newGitFakeFileSystem(gitFakeHabits{execBit: true, symlinks: true})
	counted := &gitCountingFileSystem{GitFileSystem: fake}
	repository := gitTestInit(t, counted)
	files := func(differing string) []gitTestFile {
		files := []gitTestFile{{path: gitTestDifferingFile, mode: EvsGitModeFile, content: differing}}
		for i := range fileCount - 1 {
			files = append(files, gitTestFile{path: fmt.Sprintf("d%d/f%d.txt", i%7, i), mode: EvsGitModeFile, content: fmt.Sprintf("file %d\n", i)})
		}
		return files
	}
	world := &gitTestTwoBranches{t: t, fake: fake, counted: counted, repository: repository}
	mainTree := gitTestTree(t, repository.Objects(), files("main's\n"))
	world.main = gitTestCommit(t, repository.Objects(), mainTree, nil, "main")
	world.other = gitTestCommit(t, repository.Objects(), gitTestTree(t, repository.Objects(), files("other's\n")), []EvsGitOid{world.main}, "other")
	for branch, tip := range map[string]EvsGitOid{"main": world.main, "other": world.other} {
		if err := repository.Refs().Set(GitBranchPrefix+branch, tip); err != nil {
			t.Fatal(err)
		}
	}
	if err := repository.Refs().SetHead(&GitHead{Symbolic: GitBranchPrefix + "main"}); err != nil {
		t.Fatal(err)
	}
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: mainTree})
	counted.reset()
	return world
}

// Runs one command and answers what it printed.
func (self *gitTestTwoBranches) run(args ...string) string {
	self.t.Helper()
	settings := DefaultGitSettings()
	settings.Clock = self.repository.settings.Clock
	result := GitRun(self.t.Context(), &GitRunArgs{FileSystem: self.counted, Settings: settings, Args: args,
		Committer: &GitCommitter{ClientId: Id{1}, Name: "agent one"}})
	if result.ExitCode != 0 {
		self.t.Fatalf("git %s: exit %d: %s", strings.Join(args, " "), result.ExitCode, result.Stderr)
	}
	return result.Stdout
}

// Replaces a file's bytes under the same time, as a write within one tick of the file system's clock leaves it.
func (self *gitTestTwoBranches) replaceWithinTick(name string, content string) {
	self.t.Helper()
	self.fake.stateLock.Lock()
	defer self.fake.stateLock.Unlock()
	node := self.fake.nodeWithLock(name)
	if len(node.content) != len(content) {
		self.t.Fatalf("%s is replaced by %d bytes for its %d", name, len(content), len(node.content))
	}
	node.content = []byte(content)
}

// Sets the index's time to a file's, as when both were written within one tick.
func (self *gitTestTwoBranches) indexWithinTickOf(name string) {
	self.t.Helper()
	self.fake.stateLock.Lock()
	defer self.fake.stateLock.Unlock()
	self.fake.nodeWithLock(gitIndexName).tick = self.fake.nodeWithLock(name).tick
}

// MANY-11: between two branches that differ in one file, each command that checks a tree out opens at most that file
// and the ones changed since the index was written.
func TestCheckoutHashesChangedFilesAlone(t *testing.T) {
	fileCount := 400
	touched := "d2/f2.txt"
	for _, c := range []struct {
		name string
		args []string
		// the files a person's editor saved since the index was written, their content as it was
		touched []string
		most    []string
	}{
		{name: "switch", args: []string{"switch", "other"}, most: []string{gitTestDifferingFile}},
		{name: "switch, a file touched", args: []string{"switch", "other"}, touched: []string{touched}, most: []string{gitTestDifferingFile, touched}},
		{name: "reset", args: []string{"reset", "--hard", "other"}, most: []string{gitTestDifferingFile}},
		{name: "reset, a file touched", args: []string{"reset", "--hard", "other"}, touched: []string{touched}, most: []string{gitTestDifferingFile, touched}},
		{name: "reset to the tree checked out", args: []string{"reset", "--hard", "HEAD"}},
	} {
		world := newGitTestTwoBranches(t, fileCount)
		for _, name := range c.touched {
			if err := gitWriteFile(world.fake, name, world.fake.content(name), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		world.run(c.args...)
		opened := world.counted.openedFiles()
		t.Logf("%s: %d worktree files opened of %d, %d objects", c.name, len(opened), fileCount, world.counted.openedObjectCount())
		slices.Sort(opened)
		if opened = slices.Compact(opened); slices.ContainsFunc(opened, func(name string) bool { return !slices.Contains(c.most, name) }) {
			t.Errorf("%s opened %d worktree files, wanted at most %q", c.name, len(opened), c.most)
		}
		// one read of the whole tree is a few objects: an unchanged file's blob is not opened
		if count := world.counted.openedObjectCount(); 60 < count {
			t.Errorf("%s opened %d objects", c.name, count)
		}
		wanted := "other's\n"
		if c.args[len(c.args)-1] == "HEAD" {
			wanted = "main's\n"
		}
		if held := string(world.fake.content(gitTestDifferingFile)); held != wanted {
			t.Errorf("%s left %q", c.name, held)
		}
		if status := world.run("status", "--porcelain"); status != "" {
			t.Errorf("%s left %q", c.name, status)
		}
	}
}

// A checkout of a stash and a sparse checkout read no unchanged file either.
func TestStashAndSparseHashChangedFilesAlone(t *testing.T) {
	world := newGitTestTwoBranches(t, 400)
	changed := "d3/f3.txt"
	if err := gitWriteFile(world.fake, changed, []byte("a longer line of its own\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	world.run("stash", "push")
	if opened := world.counted.openedFiles(); slices.ContainsFunc(opened, func(name string) bool { return name != changed }) {
		t.Errorf("a stash opened %d worktree files", len(opened))
	}
	if held := string(world.fake.content(changed)); held != "file 3\n" {
		t.Errorf("the stash left %q", held)
	}
	world.counted.reset()
	if _, err := world.repository.SetSparse(t.Context(), "d3/"); err != nil {
		t.Fatal(err)
	}
	if opened := world.counted.openedFiles(); 0 < len(opened) {
		t.Errorf("a sparse checkout opened %d worktree files", len(opened))
	}
	if world.fake.content("d3/f3.txt") == nil || world.fake.content("d2/f2.txt") != nil {
		t.Error("the sparse checkout holds other paths than its prefix's")
	}
}

// git's racy rule: a file changed within the tick the index was written in is hashed by a checkout, and is still
// known to be changed once another command has written the index later.
func TestCheckoutFindsARacyChange(t *testing.T) {
	for _, c := range []struct {
		name string
		// what writes the index between the change and the checkout, "" for nothing
		between []string
	}{
		{name: "at once"},
		{name: "after an add", between: []string{"add", "new.txt"}},
		{name: "after a switch", between: []string{"switch", "other"}},
	} {
		world := newGitTestTwoBranches(t, 20)
		racy := "d4/f4.txt"
		world.indexWithinTickOf(racy)
		world.replaceWithinTick(racy, "FILE 4\n")
		if err := gitWriteFile(world.fake, "new.txt", []byte("new\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if c.between != nil {
			world.run(c.between...)
		}
		if status := world.run("status", "--porcelain"); !strings.Contains(status, " M "+racy+"\n") {
			t.Errorf("%s: status reads %q", c.name, status)
		}
		world.run("reset", "--hard", "HEAD")
		if held := string(world.fake.content(racy)); held != "file 4\n" {
			t.Errorf("%s: a hard reset left %q", c.name, held)
		}
	}
}

// Stock git finds the change this git marked in the index it wrote, and leaves an unchanged file unread.
func TestStockGitReadsASmudgedIndex(t *testing.T) {
	gitPath := gitTestStockGit(t)
	repository, dir := gitTestInitDirectory(t)
	tree := gitTestTree(t, repository.Objects(), []gitTestFile{
		{path: "racy.txt", mode: EvsGitModeFile, content: "first\n"}, {path: "still.txt", mode: EvsGitModeFile, content: "still\n"},
	})
	if err := repository.Refs().Set(GitBranchPrefix+"main", gitTestCommit(t, repository.Objects(), tree, nil, "main")); err != nil {
		t.Fatal(err)
	}
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: tree})
	// one second's clock: the change keeps the file's time, the index is as old as the file
	if err := os.WriteFile(filepath.Join(dir, "racy.txt"), []byte("FIRST\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(dir, "racy.txt"))
	if err != nil {
		t.Fatal(err)
	}
	worktree := repository.Worktree()
	index, err := worktree.ReadIndex()
	if err != nil {
		t.Fatal(err)
	}
	index.Entry("racy.txt", 0).Stat = gitStatDataOf(info)
	lock, err := worktree.LockIndex()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, gitIndexName), info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := lock.Commit(index); err != nil {
		t.Fatal(err)
	}
	if out, err := gitTestRunGit(t, gitPath, dir, nil, "status", "--porcelain"); err != nil || out != " M racy.txt\n" {
		t.Fatalf("stock git's status reads %q: %v", out, err)
	}
	if out, err := gitTestRunGit(t, gitPath, dir, nil, "ls-files", "--debug", "racy.txt", "still.txt"); err != nil ||
		strings.Count(out, "size: 0") != 1 || !strings.Contains(out, "size: 6") {
		t.Fatalf("the index holds %q: %v", out, err)
	}
}

// A checkout past a directory that became a link removes nothing through the link, as git removes nothing there.
func TestCheckoutRemovesNothingThroughALink(t *testing.T) {
	repository, dir := gitTestInitDirectory(t)
	if !repository.Worktree().Habits().Symlinks {
		t.Skip("this file system makes no links")
	}
	with := gitTestTree(t, repository.Objects(), []gitTestFile{
		{path: "a.txt", mode: EvsGitModeFile, content: "a\n"}, {path: "gone/x.txt", mode: EvsGitModeFile, content: "x\n"},
	})
	without := gitTestTree(t, repository.Objects(), []gitTestFile{{path: "a.txt", mode: EvsGitModeFile, content: "a\n"}})
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: with})
	// the directory's place is taken by a link to one that holds an untracked file of the same name
	if err := errors.Join(os.RemoveAll(filepath.Join(dir, "gone")), os.Mkdir(filepath.Join(dir, "kept"), 0o755),
		os.WriteFile(filepath.Join(dir, "kept", "x.txt"), []byte("untracked\n"), 0o644), os.Symlink("kept", filepath.Join(dir, "gone"))); err != nil {
		t.Fatal(err)
	}
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: without})
	if held, err := os.ReadFile(filepath.Join(dir, "kept", "x.txt")); err != nil || string(held) != "untracked\n" {
		t.Fatalf("the checkout left %q past the link: %v", held, err)
	}
}
