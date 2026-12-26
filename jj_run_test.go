//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// ur jj against its own rules, and against the pinned stock jj on one repository (DESIGN-THIRD-PASS.md 52.4, JJ-14).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// sidecartest's CurrentJj, which an inside test can't import (jj_run_ext_test.go sets it).
var JjTestCurrent func(t testing.TB) string

// A folder whose repository ur jj works in.
type jjRunTest struct {
	t          *testing.T
	dir        string
	fileSystem GitFileSystem
	committer  *GitCommitter
}

func newJjRunTest(t *testing.T) *jjRunTest {
	t.Helper()
	repository, dir := gitTestInitDirectory(t)
	return &jjRunTest{t: t, dir: dir, fileSystem: repository.fileSystem, committer: &GitCommitter{ClientId: NewId(), Name: "planner"}}
}

func (self *jjRunTest) run(args ...string) *GitResult {
	self.t.Helper()
	return GitRun(self.t.Context(), &GitRunArgs{FileSystem: self.fileSystem, Args: args, Jj: true, Committer: self.committer})
}

// Runs what has to succeed.
func (self *jjRunTest) must(args ...string) string {
	self.t.Helper()
	result := self.run(args...)
	if result.ExitCode != 0 {
		self.t.Fatalf("ur jj %q answered %d: %s%s", args, result.ExitCode, result.Stdout, result.Stderr)
	}
	return string(result.Stdout) + string(result.Stderr)
}

// Runs what has to be refused, with want in the answer.
func (self *jjRunTest) refused(want string, args ...string) {
	self.t.Helper()
	before := self.view()
	result := self.run(args...)
	if answer := string(result.Stdout) + string(result.Stderr); result.ExitCode == 0 || !strings.Contains(answer, want) {
		self.t.Fatalf("ur jj %q answered %d, not a refusal with %q: %s", args, result.ExitCode, want, answer)
	}
	if !self.view().same(before) {
		self.t.Fatalf("ur jj %q was refused and changed the state", args)
	}
}

func (self *jjRunTest) write(name string, content string) {
	self.t.Helper()
	name = filepath.Join(self.dir, name)
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		self.t.Fatal(err)
	}
}

// The content of a file, "" and false for none.
func (self *jjRunTest) read(name string) (string, bool) {
	content, err := os.ReadFile(filepath.Join(self.dir, name))
	return string(content), err == nil
}

func (self *jjRunTest) repository() *GitRepository {
	self.t.Helper()
	repository, err := OpenGitRepository(self.t.Context(), &GitOpenArgs{FileSystem: self.fileSystem, Settings: DefaultGitSettings()})
	if err != nil {
		self.t.Fatal(err)
	}
	return repository
}

// What the newest operation left.
func (self *jjRunTest) view() *jjView {
	self.t.Helper()
	repository := self.repository()
	store := &jjStore{fileSystem: self.fileSystem, refs: repository.refs, settings: repository.settings}
	newest, err := store.newest()
	if err != nil {
		self.t.Fatal(err)
	}
	if newest == nil {
		return &jjView{}
	}
	view, err := newest.view()
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The commit at oid.
func (self *jjRunTest) commit(oid EvsGitOid) *jjCommit {
	self.t.Helper()
	return jjTestCommit(self.t, self.repository(), oid)
}

func jjTestCommit(t *testing.T, repository *GitRepository, oid EvsGitOid) *jjCommit {
	t.Helper()
	if jjIsRoot(oid) {
		return jjRootCommit()
	}
	_, content, err := repository.objects.ReadGitObject(t.Context(), oid)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := jjDecodeCommit(oid, content)
	if err != nil {
		t.Fatal(err)
	}
	return commit
}

// The change of the main worktree.
func (self *jjRunTest) current() *jjCommit {
	self.t.Helper()
	return self.commit(self.view().workspaces[jjDefaultWorkspace])
}

// A change keeps its id while its commit is written again, what stands on it follows, and undo brings each step back
// with its files.
func TestJjRunChanges(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "one\n")
	repository.must("status")
	first := repository.current()
	repository.must("describe", "-m", "the first")
	if described := repository.current(); described.change != first.change || described.oid == first.oid || described.message != "the first\n" {
		t.Fatalf("describe left change %s with %q, was %s", described.change, described.message, first.change)
	}
	repository.must("new")
	repository.write("b.txt", "two\n")
	repository.must("commit", "-m", "the second")
	second := repository.commit(repository.current().parents[0])
	if second.message != "the second\n" || repository.commit(second.parents[0]).change != first.change {
		t.Fatalf("commit left %q", second.message)
	}
	// the first is edited: the second is written again on it, under its own change id
	repository.must("edit", first.change[:12])
	if _, held := repository.read("b.txt"); held {
		t.Fatal("the second change's file stands in the first")
	}
	repository.write("a.txt", "one and more\n")
	repository.must("status")
	heads := slices.Collect(maps.Keys(repository.view().heads))
	if len(heads) != 1 {
		t.Fatalf("%d heads after an edit below", len(heads))
	}
	rewritten := repository.commit(heads[0])
	if rewritten.change != second.change || rewritten.parents[0] != repository.current().oid || rewritten.tree.same(second.tree) {
		t.Fatal("the second change does not stand on the edited first")
	}
	// undo takes back what the last command did, and nothing the files hold
	repository.must("describe", "-m", "another name")
	repository.must("undo")
	if message := repository.current().message; message != "the first\n" {
		t.Fatalf("undo left %q", message)
	}
	if content, _ := repository.read("a.txt"); content != "one and more\n" {
		t.Fatalf("undo of a description changed a file to %q", content)
	}
}

// A clock that stands still for whoever asks the time.
type jjStillClock struct {
	Clock
	now time.Time
}

func (self *jjStillClock) Now() time.Time {
	return self.now
}

// A change put back within the second it was written in is the commit it was before, which then stands again.
func TestJjRunPutBackAtOnce(t *testing.T) {
	repository := newJjRunTest(t)
	settings := DefaultGitSettings()
	settings.Clock = &jjStillClock{Clock: clockOrReal(nil), now: time.Unix(1_700_000_000, 0)}
	must := func(args ...string) {
		t.Helper()
		if result := GitRun(t.Context(), &GitRunArgs{FileSystem: repository.fileSystem, Settings: settings, Args: args, Jj: true, Committer: repository.committer}); result.ExitCode != 0 {
			t.Fatalf("ur jj %q answered %d: %s%s", args, result.ExitCode, result.Stdout, result.Stderr)
		}
	}
	repository.write("a.txt", "one\n")
	must("commit", "-m", "the first")
	must("describe", "-m", "the second")
	before := repository.current().oid
	repository.write("a.txt", "one and more\n")
	must("restore")
	if after := repository.current().oid; after != before {
		t.Fatalf("the change put back is %s, was %s", after, before)
	}
	if content, _ := repository.read("a.txt"); content != "one\n" {
		t.Fatalf("the file holds %q", content)
	}
	if view := repository.view(); len(view.heads) != 1 || !view.heads[before] {
		t.Fatalf("the heads are %v", view.heads)
	}
	must("evolog")
}

// undo clears no mark: a worktree that holds others' work taints a run as before (52.4's last row).
func TestJjRunUndoKeepsTheMark(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "one\n")
	repository.must("commit", "-m", "the first")
	if err := gitMarkUntrusted(repository.fileSystem); err != nil {
		t.Fatal(err)
	}
	repository.must("undo")
	if _, err := repository.fileSystem.Lstat(gitUntrustedName); err != nil {
		t.Fatalf("undo took the mark away: %v", err)
	}
}

// A file with a secret is left out of the change and named, and stays in the folder.
func TestJjRunLeavesSecretsOut(t *testing.T) {
	repository := newJjRunTest(t)
	text, _, _ := expandRedactTestText(t, "STRIPE_KEY=«sk_live_{alnum:24}»\n", 11)
	repository.write("keys.env", text)
	repository.write("a.txt", "one\n")
	answer := repository.must("status")
	if !strings.Contains(answer, "keys.env: looks like it holds a secret") {
		t.Fatalf("the file is not named: %s", answer)
	}
	if listed := repository.must("file", "list"); !strings.Contains(listed, "a.txt") || strings.Contains(strings.Split(listed, "Left out")[0], "keys.env") {
		t.Fatalf("the change holds %s", listed)
	}
	repository.must("new")
	if content, held := repository.read("keys.env"); !held || content != text {
		t.Fatal("the file was not left in the folder")
	}
}

// Two sides of one line are a change in conflict, which is told and not pushed; editing the markers out settles it.
func TestJjRunConflict(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "base\n")
	repository.must("commit", "-m", "base")
	base := repository.current().parents[0]
	repository.write("a.txt", "left\n")
	repository.must("commit", "-m", "left")
	left := repository.commit(repository.current().parents[0])
	repository.must("new", base.String(), "-m", "right")
	repository.write("a.txt", "right\n")
	if answer := repository.must("rebase", "-d", left.change[:12]); !strings.Contains(answer, "a.txt: 2 sides") {
		t.Fatalf("the conflict is not told: %s", answer)
	}
	if !repository.current().tree.conflicted() {
		t.Fatal("the change is not in conflict")
	}
	if content, _ := repository.read("a.txt"); !strings.Contains(content, "<<<<<<<") || !strings.Contains(content, "left") || !strings.Contains(content, "right") {
		t.Fatalf("the file shows %q", content)
	}
	repository.write("a.txt", "both\n")
	repository.must("status")
	if current := repository.current(); current.tree.conflicted() || current.message != "right\n" {
		t.Fatal("the settled change is still in conflict")
	}
}

// A part of a change that others stand on goes into one before it: every change after that stands once, on the new
// version of what it stood on.
func TestJjRunSquashMovesWhatComesAfterOnce(t *testing.T) {
	repository := newJjRunTest(t)
	for _, name := range []string{"first", "second", "third", "fourth"} {
		repository.write(name+".txt", name+"\n")
		if name == "third" {
			repository.write("part.txt", "for the first\n")
		}
		repository.must("commit", "-m", name)
	}
	repository.must("squash", "--from", "@--", "--into", "@----", "-u", "part.txt")
	count, expected := 0, []string{"fourth", "third", "second", "first"}
	for commit := repository.commit(repository.current().parents[0]); ; commit = repository.commit(commit.parents[0]) {
		if commit.subject() != expected[count] {
			t.Fatalf("change %d before the current one is %q", count+1, commit.subject())
		}
		if count += 1; count == len(expected) {
			break
		}
	}
	logged := repository.must("log", "-r", "all()")
	for _, name := range expected {
		if strings.Count(logged, name) != 1 {
			t.Fatalf("%s stands %d times:\n%s", name, strings.Count(logged, name), logged)
		}
	}
	if shown := repository.must("diff", "--name-only", "-r", "@----"); strings.TrimSpace(shown) != "first.txt\npart.txt" {
		t.Fatalf("the first change has %q", shown)
	}
}

// What is written where one version of a conflict has no file gives it one: the conflict stays, and its markers are never
// a settled file's lines.
func TestJjRunConflictWithAMissingVersion(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("other.txt", "base\n")
	repository.must("commit", "-m", "base")
	base := repository.current().parents[0]
	repository.write("a.txt", "left\n")
	repository.must("commit", "-m", "left")
	left := repository.commit(repository.current().parents[0])
	repository.must("new", base.String(), "-m", "right")
	repository.write("a.txt", "right\n")
	repository.must("rebase", "-d", left.change[:12])
	text, _ := repository.read("a.txt")
	at := strings.Index(text, "=======\n")
	if !repository.current().tree.conflicted() || at < 0 {
		t.Fatalf("two new files of one name are %q", text)
	}
	edited := text[:at] + "in the base\n" + text[at:]
	repository.write("a.txt", edited)
	repository.must("status")
	if !repository.current().tree.conflicted() {
		t.Fatal("a line written for the missing version settled the conflict, its markers in the file")
	}
	if content, _ := repository.read("a.txt"); content != edited {
		t.Fatalf("the edited conflict is %q", content)
	}
	repository.must("new")
	if content, _ := repository.read("a.txt"); !strings.Contains(content, "in the base\n=======\n") {
		t.Fatalf("the change after it shows %q", content)
	}
	repository.write("a.txt", "both\n")
	repository.must("squash", "-u")
	if repository.commit(repository.current().parents[0]).tree.conflicted() {
		t.Fatal("the settled conflict still stands")
	}
}

// A merge that moves together with one of its parents keeps the other, and what that holds.
func TestJjRunRebaseKeepsAMergesOtherParent(t *testing.T) {
	repository := newJjRunTest(t)
	add := func(name string, parents ...string) *jjCommit {
		repository.must(append([]string{"new", "-m", name}, parents...)...)
		repository.write(name+".txt", name+"\n")
		repository.must("status")
		return repository.current()
	}
	base := add("base")
	side := add("side", base.change[:12])
	moved := add("moved", base.change[:12])
	merge := add("merge", moved.change[:12], side.change[:12])
	target := add("target", base.change[:12])
	repository.must("rebase", "-r", moved.change[:12]+" | "+merge.change[:12], "-d", target.change[:12])
	repository.must("edit", merge.change[:12])
	parents := repository.current().parents
	if len(parents) != 2 || repository.commit(parents[0]).change != moved.change || parents[1] != side.oid || repository.commit(parents[0]).parents[0] != target.oid {
		t.Fatalf("the merge stands on %v", parents)
	}
	if _, held := repository.read("side.txt"); !held {
		t.Fatal("what the other parent holds is gone from the merge")
	}
}

// A conflict that is not of files is a text that says what stands against what. An edit that leaves that standing is no
// answer: it is named, stays out of the change and isn't written over. New content in the text's place settles it.
func TestJjRunConflictOfAFolder(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "base\n")
	repository.must("commit", "-m", "base")
	base := repository.current().parents[0]
	repository.write("both", "a file\n")
	repository.must("commit", "-m", "left")
	left := repository.commit(repository.current().parents[0])
	repository.must("new", base.String(), "-m", "right")
	repository.write("both/b.txt", "a folder\n")
	repository.must("rebase", "-d", left.change[:12])
	conflicted := repository.current()
	text, _ := repository.read("both")
	if !conflicted.tree.conflicted() || !strings.HasPrefix(text, "Conflict:\n") || !strings.Contains(text, "  Adding tree with id ") {
		t.Fatalf("the conflict of a file and a folder shows %q", text)
	}
	edited := text + "a note\n"
	repository.write("both", edited)
	if answer := repository.must("status"); !strings.Contains(answer, "both: still says what is in conflict") {
		t.Fatalf("the edited text isn't named: %s", answer)
	}
	if !repository.current().tree.same(conflicted.tree) {
		t.Fatal("the edited text went into the change")
	}
	repository.refused("would be overwritten", "new", base.String())
	if content, _ := repository.read("both"); content != edited {
		t.Fatalf("the edited text was written over: %q", content)
	}
	repository.write("both", "one file for both\n")
	repository.must("status")
	if repository.current().tree.conflicted() {
		t.Fatal("the settled change is still in conflict")
	}
	if shown := repository.must("file", "show", "both"); shown != "one file for both\n" {
		t.Fatalf("the change has %q", shown)
	}
}

// A link that cancels among a conflict's versions leaves the files' lines to settle, not a text about them.
func TestJjConflictWhereALinkCancels(t *testing.T) {
	repository := newJjRunTest(t).repository()
	trees := &jjTrees{objects: repository.objects, settings: repository.settings}
	value := func(mode uint32, text string) jjValue {
		oid, err := trees.writeText(text)
		if err != nil {
			t.Fatal(err)
		}
		return jjValue{mode: mode, oid: oid}
	}
	link := value(EvsGitModeSymlink, "none.txt")
	left, base, right := value(EvsGitModeFile, "left\n"), value(EvsGitModeFile, "base\n"), value(EvsGitModeFile, "right\n")
	shown := func(values ...jjValue) string {
		file, err := trees.conflictFile(t.Context(), values, []string{"one", "two", "three", "four", "five"}[:len(values)])
		if err != nil {
			t.Fatal(err)
		}
		text, err := trees.readText(t.Context(), file.written.oid)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	if text := shown(left, link, link, base, right); !strings.HasPrefix(text, "<<<<<<< ") || !strings.Contains(text, "left\n") || !strings.Contains(text, "right\n") {
		t.Fatalf("a link that cancels leaves %q", text)
	}
	if text := shown(left, link, right); !strings.HasPrefix(text, "Conflict:\n") || !strings.Contains(text, "Removing symlink with id ") {
		t.Fatalf("a link that both sides wrote a file for is shown as %q", text)
	}
}

// A commit whose every child is put elsewhere stays, where it stands or where it goes.
func TestJjRunRebaseKeepsACommitWithoutChildren(t *testing.T) {
	repository := newJjRunTest(t)
	for _, name := range []string{"first", "second", "third"} {
		repository.write(name+".txt", name+"\n")
		repository.must("commit", "-m", name)
	}
	third := repository.commit(repository.current().parents[0])
	second := repository.commit(third.parents[0])
	first := repository.commit(second.parents[0])
	repository.must("rebase", "-r", second.change[:12], "-d", first.change[:12])
	logged := repository.must("log", "-r", "all()")
	for _, name := range []string{"first", "second", "third"} {
		if !strings.Contains(logged, name) {
			t.Fatalf("%s is gone:\n%s", name, logged)
		}
	}
	if moved := repository.commit(repository.current().parents[0]); moved.change != third.change || moved.parents[0] != first.oid {
		t.Fatalf("what came after stands on %v", moved.parents)
	}
	repository.must("rebase", "-s", third.change[:12], "-d", "root()")
	if logged := repository.must("log", "-r", "all()"); !strings.Contains(logged, "first") || !strings.Contains(logged, "second") {
		t.Fatalf("what is left without a child is gone:\n%s", logged)
	}
}

// Bookmarks are git's branches, move forward alone unless told otherwise, and follow a change that is written again.
func TestJjRunBookmarks(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "one\n")
	repository.must("commit", "-m", "the first")
	repository.must("bookmark", "create", "main", "-r", "@-")
	branch := func() EvsGitOid {
		t.Helper()
		oid, err := repository.repository().refs.Read(GitBranchPrefix + "main")
		if err != nil || oid == nil {
			t.Fatalf("no branch main: %v", err)
		}
		return *oid
	}
	if branch() != repository.current().parents[0] {
		t.Fatal("git's branch is not where the bookmark is")
	}
	repository.must("describe", "@-", "-m", "the first, renamed")
	if moved := branch(); moved != repository.current().parents[0] || repository.commit(moved).message != "the first, renamed\n" {
		t.Fatal("the bookmark did not follow its change")
	}
	repository.write("b.txt", "two\n")
	repository.must("commit", "-m", "the second")
	repository.must("bookmark", "move", "main", "--to", "@-")
	repository.refused("backwards or sideways", "bookmark", "set", "main", "-r", "@--")
	repository.refused("already exists", "bookmark", "create", "main")
	repository.refused("No such bookmark", "bookmark", "delete", "other")
	repository.refused("root commit", "bookmark", "create", "other", "-r", "root()")
	repository.must("bookmark", "rename", "main", "trunk")
	repository.must("bookmark", "delete", "trunk")
	if len(repository.view().bookmarks) != 0 {
		t.Fatal("the bookmark stands after its deletion")
	}
}

// What is not in the table answers what is, with exit 2, and writes nothing.
func TestJjRunRefusesTheRest(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "one\n")
	repository.must("status")
	for _, args := range [][]string{{"split"}, {"config", "list"}, {"git", "remote", "add", "origin", "https://code.example/x"}, {"log", "-T", "commit_id"}, {"--config=ui.pager=x", "log"}} {
		before := repository.view()
		result := repository.run(args...)
		if result.ExitCode != 2 || !strings.Contains(string(result.Stderr), "not supported by ur jj") {
			t.Errorf("%q answered %d: %s", args, result.ExitCode, result.Stderr)
		}
		if !repository.view().same(before) {
			t.Errorf("%q changed the state", args)
		}
	}
	repository.refused("origin", "git", "fetch")
	repository.refused("origin", "git", "push")
}

// The scan lists a change ur jj keeps that no branch holds, and says so where the state does not read (52.5).
func TestJjRunScan(t *testing.T) {
	repository := newJjRunTest(t)
	repository.write("a.txt", "one\n")
	repository.must("commit", "-m", "the first")
	repository.must("bookmark", "create", "main", "-r", "@-")
	repository.write("b.txt", "two\n")
	repository.must("commit", "-m", "hidden work")
	repository.must("new", "main")
	scan := func() string {
		t.Helper()
		result, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: repository.dir})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(jjTestTitles(result), "\n")
	}
	if titles := scan(); !strings.Contains(titles, "hidden work") || strings.Contains(titles, "the first") {
		t.Fatalf("the scan found\n%s", titles)
	}
	repository.write(jjOperationHeadName, "not an operation\n")
	if titles := scan(); !strings.Contains(titles, ErrThreadJjFormat.Error()) {
		t.Fatalf("a state that does not read is passed over:\n%s", titles)
	}
}

// JJ-14's other side: one repository of ur jj's and one of stock jj's, the same commands on both.
type jjStockTest struct {
	*jjRunTest
	path string
	// ur jj's change ids by stock jj's
	changes map[string]string
}

func (self *jjStockTest) stock(dir string, args ...string) string {
	self.t.Helper()
	command := exec.Command(self.path, args...)
	command.Dir = dir
	command.Env = []string{"HOME=" + self.t.TempDir(), "PATH=" + os.Getenv("PATH"), "JJ_CONFIG=" + os.DevNull, "LC_ALL=C",
		"JJ_USER=planner", "JJ_EMAIL=planner@ur.invalid", "PAGER=cat", "EDITOR=true"}
	output, err := command.CombinedOutput()
	if err != nil {
		self.t.Fatalf("jj %q: %v\n%s", args, err, output)
	}
	return string(output)
}

// The commits heads reach, each named by its content, message and parents alone, with its change id.
func jjTestShapes(t *testing.T, repository *GitRepository, heads []EvsGitOid) map[string]string {
	t.Helper()
	names, changes := map[EvsGitOid]string{}, map[string]string{}
	var name func(oid EvsGitOid) string
	name = func(oid EvsGitOid) string {
		if held, ok := names[oid]; ok {
			return held
		}
		commit := jjTestCommit(t, repository, oid)
		text := fmt.Sprintf("%v\n%q\n", commit.tree, commit.message)
		for _, parent := range commit.parents {
			text += name(parent) + "\n"
		}
		digest := sha256.Sum256([]byte(text))
		names[oid] = hex.EncodeToString(digest[:])
		if !jjIsRoot(oid) {
			changes[names[oid]+" "+strings.TrimSpace(commit.message)] = commit.change
		}
		return names[oid]
	}
	for _, head := range heads {
		name(head)
	}
	return changes
}

// Holds both to the same commits, and to change ids that stay with the same changes.
func (self *jjStockTest) compare(stockDir string, after []string) {
	self.t.Helper()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(stockDir, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	defer closeFileSystem()
	repository, err := OpenGitRepository(self.t.Context(), &GitOpenArgs{FileSystem: fileSystem, Settings: DefaultGitSettings()})
	if err != nil {
		self.t.Fatal(err)
	}
	heads := []EvsGitOid{}
	for _, line := range strings.Fields(self.stock(stockDir, "--ignore-working-copy", "log", "--no-graph", "-r", "visible_heads()", "-T", `commit_id ++ "\n"`)) {
		oid, err := evsGitOidDecodeHex([]byte(line))
		if err != nil {
			self.t.Fatal(err)
		}
		heads = append(heads, oid)
	}
	theirs := jjTestShapes(self.t, repository, heads)
	ours := jjTestShapes(self.t, self.repository(), slices.Collect(maps.Keys(self.view().heads)))
	if left, right := slices.Sorted(maps.Keys(ours)), slices.Sorted(maps.Keys(theirs)); !slices.Equal(left, right) {
		self.t.Fatalf("after %q ur jj has\n%s\nand jj\n%s", after, strings.Join(left, "\n"), strings.Join(right, "\n"))
	}
	for shape, change := range theirs {
		if held, ok := self.changes[change]; ok && held != ours[shape] {
			self.t.Fatalf("after %q %s is change %s, was %s", after, shape, ours[shape], held)
		}
		self.changes[change] = ours[shape]
	}
}

// JJ-14: each command leaves the commits and change ids that stock jj leaves, and each reads the other's work.
func TestJjRunAsStock(t *testing.T) {
	path := JjTestCurrent(t)
	test := &jjStockTest{jjRunTest: newJjRunTest(t), path: path, changes: map[string]string{}}
	stockDir := t.TempDir()
	test.stock(stockDir, "git", "init", "--colocate", ".")
	files := func(name string, content string) {
		t.Helper()
		test.write(name, content)
		if err := os.WriteFile(filepath.Join(stockDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	step := 0
	for _, args := range [][]string{
		{"describe", "-m", "one"},
		{"new"},
		{"commit", "-m", "two"},
		{"commit", "-m", "three"},
		{"describe", "@--", "-m", "two, renamed"},
		{"bookmark", "create", "topic", "-r", "@-"},
		{"new", "@--", "-m", "beside"},
		{"squash", "-m", "two and beside"},
		{"undo"},
		{"rebase", "-s", "topic", "-d", "@"},
		{"edit", "topic"},
		{"restore", "--from", "@-"},
		{"undo"},
		{"new", "--insert-before", "topic", "-m", "between"},
		{"abandon", "topic"},
		{"undo"},
		{"new", "topic"},
	} {
		// a file of its own for each step, so no two commits are alike
		if step += 1; args[0] == "describe" || args[0] == "commit" || args[0] == "squash" {
			files(fmt.Sprintf("file-%d.txt", step), fmt.Sprintf("step %d\n", step))
		}
		test.must(args...)
		test.stock(stockDir, args...)
		test.compare(stockDir, args)
	}
	for name := range map[string]bool{"file-1.txt": true, "file-3.txt": true, "file-4.txt": true} {
		_, ours := test.read(name)
		if _, err := os.Stat(filepath.Join(stockDir, name)); (err == nil) != ours {
			t.Errorf("%s stands in one folder alone", name)
		}
	}

	// stock jj over ur jj's repository, then ur jj again over what stock jj did there
	topic := test.commit(test.view().bookmarks["topic"])
	test.stock(test.dir, "git", "init", "--colocate", ".")
	if id := strings.TrimSpace(test.stock(test.dir, "log", "--no-graph", "-r", "topic", "-T", "change_id")); id != topic.change {
		t.Fatalf("jj reads change %s, ur jj wrote %s", id, topic.change)
	}
	test.stock(test.dir, "describe", "topic", "-m", "named by jj")
	test.must("status")
	if read := test.commit(test.view().bookmarks["topic"]); read.change != topic.change || read.message != "named by jj\n" {
		t.Fatalf("ur jj reads change %s with %q", read.change, read.message)
	}
}
