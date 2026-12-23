//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// JJ-8's scan over jj's files as jj writes them (thread_jj.go), built here field by field over commits stock git makes,
// so every shape runs with no jj installed: the changes and files listed with git beside them and without, a second
// workspace, what closes them, and each state that doesn't read shown as one that can't be checked. Real jj makes the
// same files in sidecartest's TestEvsJjOpenWork.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"
)

// One field of a protobuf message that holds bytes.
func jjTestField(number protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), value)
}

// One field that holds a number.
func jjTestVarint(number protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, number, protowire.VarintType), value)
}

// A message of fields.
func jjTestMessage(fields ...[]byte) []byte {
	return slices.Concat(fields...)
}

// A change id of one letter.
func jjTestChangeId(letter string) string {
	return strings.Repeat(letter, 2*threadJjChangeIdByteCount)
}

// A jj repository on disk: main pushed at `pushed`; above it `described`, which a description names, and `current`, the
// default workspace's change, which nothing names; an empty change and an older version of `described` beside them.
type jjTestRepository struct {
	t         *testing.T
	folder    string
	colocated bool

	pushed    EvsGitOid
	described EvsGitOid
	current   EvsGitOid
	empty     EvsGitOid
	hidden    EvsGitOid

	// what the next view names
	heads      []EvsGitOid
	workspaces map[string]EvsGitOid
	// each workspace's folder beside the main one
	folders map[string]string
	// the remote's bookmarks
	remotes map[string]EvsGitOid

	commitCount int
}

// git in the repository's own git directory, wherever it is.
func (self *jjTestRepository) git(args ...string) string {
	gitPath := filepath.Join(self.folder, ".git")
	if !self.colocated {
		gitPath = filepath.Join(self.folder, ".jj/repo/store/git")
	}
	return strings.TrimSpace(threadTestGit(self.t, self.folder, append([]string{"--git-dir=" + gitPath, "--work-tree=" + self.folder}, args...)...))
}

// A commit of the files the folder holds, with a change id in its header as jj writes one, each newer than the last.
func (self *jjTestRepository) commit(changeId string, message string, parents ...EvsGitOid) EvsGitOid {
	self.t.Helper()
	self.git("add", "-A", "--", ".", ":!.jj")
	return self.commitIndex(changeId, message, parents...)
}

// A commit of what the index holds.
func (self *jjTestRepository) commitIndex(changeId string, message string, parents ...EvsGitOid) EvsGitOid {
	self.t.Helper()
	self.commitCount += 1
	identity := fmt.Sprintf("fixture <fixture@example.com> %d +0000\n", 1700000000+self.commitCount)
	content := "tree " + self.git("write-tree") + "\n"
	for _, parent := range parents {
		content += "parent " + parent.String() + "\n"
	}
	content += "author " + identity + "committer " + identity
	if changeId != "" {
		content += "change-id " + changeId + "\n"
	}
	name := filepath.Join(self.t.TempDir(), "commit")
	if err := os.WriteFile(name, []byte(content+"\n"+message), 0o600); err != nil {
		self.t.Fatal(err)
	}
	oid, _, err := gitParseRefContents([]byte(self.git("hash-object", "-t", "commit", "-w", name)))
	if err != nil || oid == nil {
		self.t.Fatal(err)
	}
	return *oid
}

// Writes a file of the repository's, making its folder.
func (self *jjTestRepository) write(name string, content []byte) {
	self.t.Helper()
	path := filepath.Join(self.folder, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		self.t.Fatal(err)
	}
}

// A new repository, its git directory beside its files or inside jj's store.
func newJjTestRepository(t *testing.T, colocated bool) *jjTestRepository {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git on this host")
	}
	self := &jjTestRepository{t: t, folder: filepath.Join(t.TempDir(), "jj project"), colocated: colocated}
	for name, content := range map[string]string{
		".jj/repo/store/type": "git", ".jj/repo/store/git_target": "../../../.git",
		".jj/repo/op_store/type": "simple_op_store", ".jj/repo/op_heads/type": "simple_op_heads_store",
		".jj/repo/workspace_store/type": "simple_workspace_store", ".jj/repo/op_heads/heads/lock": "",
	} {
		self.write(name, []byte(content))
	}
	if colocated {
		// jj writes this only where git would list its directory
		self.write(".jj/.gitignore", []byte("/*\n"))
	} else {
		self.write(".jj/repo/store/git_target", []byte("git"))
	}
	self.git("init", "-q")
	self.write("readme.txt", []byte("one\n"))
	self.pushed = self.commit("", "the first version\n")
	self.hidden = self.commit(jjTestChangeId("m"), "an older version\n", self.pushed)
	self.empty = self.commit(jjTestChangeId("p"), "planned, not begun\n", self.pushed)
	self.write("parser.txt", []byte("parse\n"))
	self.described = self.commit(jjTestChangeId("m"), "add the parser\n\nIt reads one line.\n", self.pushed)
	self.write("lexer.txt", []byte("lex\n"))
	self.current = self.commit(jjTestChangeId("k"), "", self.described)
	if colocated {
		// git's side as jj leaves it: HEAD on no branch, at the parent of the workspace's change
		self.git("update-ref", "refs/heads/main", self.pushed.String())
		self.git("update-ref", "refs/remotes/origin/main", self.pushed.String())
		self.git("update-ref", "refs/jj/keep/"+self.current.String(), self.current.String())
		self.git("update-ref", "--no-deref", "HEAD", self.described.String())
		self.git("read-tree", "HEAD")
	}
	self.heads = []EvsGitOid{self.current, self.empty}
	self.workspaces = map[string]EvsGitOid{"default": self.current}
	self.folders = map[string]string{}
	self.remotes = map[string]EvsGitOid{"main": self.pushed}
	self.writeWorkspace(self.folder, "default")
	self.writeOperation("1")
	return self
}

// Records folder's files as jj does after a snapshot, for the workspace name.
func (self *jjTestRepository) writeWorkspace(folder string, name string) {
	self.t.Helper()
	record := jjTestField(5, make([]byte, 20))
	err := filepath.WalkDir(folder, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".jj" || entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		record = append(record, jjTestField(2, jjTestMessage(jjTestField(1, []byte(filepath.ToSlash(relative))),
			jjTestField(2, jjTestMessage(jjTestVarint(1, uint64(info.ModTime().UnixMilli())), jjTestVarint(2, uint64(info.Size()))))))...)
		return nil
	})
	if err != nil {
		self.t.Fatal(err)
	}
	directory := filepath.Join(folder, ".jj/working_copy")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		self.t.Fatal(err)
	}
	for file, content := range map[string][]byte{
		"type": []byte("local"), "checkout": jjTestMessage(jjTestField(2, make([]byte, 64)), jjTestField(3, []byte(name))), "tree_state": record,
	} {
		if err := os.WriteFile(filepath.Join(directory, file), content, 0o644); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The view the repository's fields name.
func (self *jjTestRepository) view() []byte {
	view := []byte{}
	for _, head := range self.heads {
		view = append(view, jjTestField(1, head[:])...)
	}
	for name, commit := range self.workspaces {
		view = append(view, jjTestField(8, jjTestMessage(jjTestField(1, []byte(name)), jjTestField(2, commit[:])))...)
	}
	view = append(view, jjTestField(5, jjTestMessage(jjTestField(1, []byte("main")), jjTestField(2, jjTestField(1, self.pushed[:]))))...)
	view = append(view, jjTestField(11, jjTestMessage(jjTestField(1, []byte("git")),
		jjTestField(2, jjTestMessage(jjTestField(1, []byte("unpushed")), jjTestField(2, jjTestField(1, self.current[:]))))))...)
	for name, commit := range self.remotes {
		view = append(view, jjTestField(11, jjTestMessage(jjTestField(1, []byte("origin")),
			jjTestField(2, jjTestMessage(jjTestField(1, []byte(name)), jjTestField(2, jjTestField(1, commit[:])), jjTestVarint(3, 1)))))...)
	}
	return view
}

// Makes an operation of the repository's view the log's one head, its ids digit repeated.
func (self *jjTestRepository) writeOperation(digit string) {
	self.t.Helper()
	id := strings.Repeat(digit, 2*threadJjOperationIdByteCount)
	viewId, err := hex.DecodeString(id)
	if err != nil {
		self.t.Fatal(err)
	}
	heads := filepath.Join(self.folder, ".jj/repo/op_heads/heads")
	if err := os.RemoveAll(heads); err != nil {
		self.t.Fatal(err)
	}
	self.write(".jj/repo/op_heads/heads/lock", nil)
	self.write(".jj/repo/op_heads/heads/"+id, nil)
	self.write(".jj/repo/op_store/operations/"+id, jjTestField(1, viewId))
	self.write(".jj/repo/op_store/views/"+id, self.view())
	index := jjTestField(1, jjTestMessage(jjTestField(1, []byte("default")), jjTestField(2, []byte("../.."))))
	for name, folder := range self.folders {
		relative, err := filepath.Rel(filepath.Join(self.folder, ".jj/repo"), folder)
		if err != nil {
			self.t.Fatal(err)
		}
		index = append(index, jjTestField(1, jjTestMessage(jjTestField(1, []byte(name)), jjTestField(2, []byte(relative))))...)
	}
	self.write(".jj/repo/workspace_store/index", index)
}

// Scans the workspace at folder.
func (self *jjTestRepository) scan(folder string, settings *ThreadSettings, tips ...EvsGitOid) *ThreadScanResult {
	self.t.Helper()
	result, err := ThreadScanRepository(self.t.Context(), &ThreadScanArgs{Path: folder, Settings: settings, Tips: tips})
	if err != nil {
		self.t.Fatal(err)
	}
	return result
}

// Each finding as its kind and title.
func jjTestTitles(result *ThreadScanResult) []string {
	titles := []string{}
	for _, finding := range result.Findings {
		titles = append(titles, harnessThreadWhatNames[finding.What]+" | "+finding.Title)
	}
	return titles
}

// Holds a scan to what it finds.
func (self *jjTestRepository) expect(result *ThreadScanResult, want ...string) {
	self.t.Helper()
	if titles := jjTestTitles(result); !slices.Equal(titles, want) {
		self.t.Errorf("the scan (unverified %v) found\n%s\nnot\n%s", result.Unverified, strings.Join(titles, "\n"), strings.Join(want, "\n"))
	}
}

// JJ-8: a change nothing names is open work, with git beside it and without, and the scan writes nothing.
func TestThreadScanJjListsEveryChangeNoRemoteHolds(t *testing.T) {
	for _, colocated := range []bool{true, false} {
		repository := newJjTestRepository(t, colocated)
		before := threadTestSnapshot(t, repository.folder)
		result := repository.scan(repository.folder, nil)
		if result.Unverified != nil || result.Repository != repository.folder || result.DefaultBranch != "main" {
			t.Fatalf("colocated %v: %+v", colocated, result)
		}
		repository.expect(result, "change | kkkkkkkk: no description", "change | mmmmmmmm: add the parser")
		current, described := result.Findings[0], result.Findings[1]
		if current.Where.Message != jjTestChangeId("k") || current.Where.Oid == nil || *current.Where.Oid != repository.current ||
			current.Next != "describe it, or squash it into another change" || described.Next != "push it with jj git push -c mmmmmmmm" {
			t.Errorf("the changes are %+v and %+v", current, described)
		}
		if current.Key() == described.Key() || current.Unverified || !result.Changes[jjTestChangeId("m")] {
			t.Errorf("the changes' keys are %q and %q", current.Key(), described.Key())
		}
		after := threadTestSnapshot(t, repository.folder)
		if len(before) != len(after) {
			t.Fatal("the scan made or removed a file")
		}
		for name, held := range before {
			if after[name] != held {
				t.Errorf("the scan changed %s", name)
			}
		}
		// the search and a session's folder find it by .jj alone
		found, err := ThreadFindRepositories(t.Context(), filepath.Dir(repository.folder), 2, DefaultThreadScanSettings())
		if err != nil || !slices.Equal(found, []string{repository.folder}) {
			t.Errorf("found %v, %v", found, err)
		}
	}
}

// Files newer than what jj recorded are in no change yet, and an ignored one is no work.
func TestThreadScanJjListsFilesNotRecorded(t *testing.T) {
	for _, colocated := range []bool{true, false} {
		repository := newJjTestRepository(t, colocated)
		repository.write("lexer.txt", []byte("lex, and more\n"))
		repository.write("new.txt", []byte("new\n"))
		repository.write(".gitignore", []byte("*.log\n"))
		repository.write("build.log", []byte("built\n"))
		if err := os.Remove(filepath.Join(repository.folder, "readme.txt")); err != nil {
			t.Fatal(err)
		}
		result := repository.scan(repository.folder, nil)
		repository.expect(result, "change | kkkkkkkk: no description", "change | mmmmmmmm: add the parser",
			"change | workspace default: 4 files jj has not recorded")
		files := result.Findings[2]
		if !slices.Equal(files.Where.Paths, []string{"lexer.txt", "readme.txt", ".gitignore", "new.txt"}) || files.Where.Worktree != repository.folder ||
			files.Where.Count != 4 || len(files.Where.Fingerprint) == 0 || result.Worktrees[repository.folder] {
			t.Errorf("the files are %+v", files.Where)
		}
	}
}

// A path jj's record leaves out is one its sparse patterns do, not a deleted file.
func TestThreadScanJjSparseWorkspace(t *testing.T) {
	repository := newJjTestRepository(t, false)
	if err := os.Remove(filepath.Join(repository.folder, "readme.txt")); err != nil {
		t.Fatal(err)
	}
	repository.writeWorkspace(repository.folder, "default")
	repository.expect(repository.scan(repository.folder, nil), "change | kkkkkkkk: no description", "change | mmmmmmmm: add the parser")
}

// Another workspace is read through the main one, from either folder, and one whose folder is gone still has its change.
func TestThreadScanJjReadsEveryWorkspace(t *testing.T) {
	repository := newJjTestRepository(t, false)
	main, other := repository.folder, filepath.Join(t.TempDir(), "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, other, "readme.txt", "one\n")
	threadTestWrite(t, other, "notes.txt", "notes\n")
	// the other workspace's change is made of its own files, in the main one's git directory
	threadTestGit(t, main, "--git-dir="+filepath.Join(main, ".jj/repo/store/git"), "--work-tree="+other, "add", "-A")
	noted := repository.commitIndex(jjTestChangeId("q"), "take notes\n", repository.pushed)
	repository.folders["other"] = other
	repository.workspaces["other"] = noted
	repository.heads = append(repository.heads, noted)
	repository.writeWorkspace(other, "other")
	if err := os.WriteFile(filepath.Join(other, ".jj/repo"), []byte(filepath.Join(main, ".jj/repo")), 0o644); err != nil {
		t.Fatal(err)
	}
	repository.writeOperation("2")
	want := []string{"change | qqqqqqqq: take notes", "change | kkkkkkkk: no description", "change | mmmmmmmm: add the parser"}
	for _, folder := range []string{main, other} {
		result := repository.scan(folder, nil)
		if result.Repository != main {
			t.Errorf("%s is of %s", folder, result.Repository)
		}
		repository.expect(result, want...)
		if where := result.Findings[0].Where; where.Worktree != other || !where.AtRisk {
			t.Errorf("the other workspace's change is at %+v", where)
		}
	}
	// a workspace the repository does not name leads nowhere
	repository.folders = map[string]string{}
	repository.writeOperation("3")
	stray := repository.scan(other, nil)
	repository.expect(stray, "unreadable | other: a jj repository this version can't check")
	if !errors.Is(stray.Unverified, ErrThreadJjFormat) {
		t.Errorf("a stray workspace: %v", stray.Unverified)
	}
	if err := os.RemoveAll(other); err != nil {
		t.Fatal(err)
	}
	repository.folders["other"] = other
	repository.writeOperation("4")
	repository.expect(repository.scan(main, nil), want...)
}

// Two visible commits of one change are each work of their own, and changes past the bound are counted.
func TestThreadScanJjDivergentAndManyChanges(t *testing.T) {
	repository := newJjTestRepository(t, true)
	repository.write("parser.txt", []byte("parse twice\n"))
	divergent := repository.commit(jjTestChangeId("m"), "add the parser\n", repository.pushed)
	repository.git("read-tree", "HEAD")
	repository.write("parser.txt", []byte("parse\n"))
	repository.writeWorkspace(repository.folder, "default")
	repository.heads = append(repository.heads, divergent)
	repository.writeOperation("2")
	result := repository.scan(repository.folder, nil)
	newest := "change | mmmmmmmm (commit " + divergent.String()[:8] + "): add the parser"
	repository.expect(result, newest, "change | kkkkkkkk: no description",
		"change | mmmmmmmm (commit "+repository.described.String()[:8]+"): add the parser")
	settings := DefaultThreadSettings()
	settings.Scan.JjChangeCount = 1
	bounded := repository.scan(repository.folder, settings)
	repository.expect(bounded, newest, "change | jj project: 2 more changes no remote holds")
	if len(bounded.Changes) != 3 {
		t.Errorf("%d changes are open", len(bounded.Changes))
	}
}

// With no remote the default branch keeps the work, as in git.
func TestThreadScanJjWithNoRemote(t *testing.T) {
	repository := newJjTestRepository(t, false)
	repository.remotes = nil
	repository.writeOperation("2")
	result := repository.scan(repository.folder, nil)
	repository.expect(result, "change | kkkkkkkk: no description", "change | mmmmmmmm: add the parser")
	if next := result.Findings[1].Next; next != "put it on the default branch, or abandon it" {
		t.Errorf("next is %q", next)
	}
}

// A push, a rewrite and a record each close what they settle, and a change stays one thread through its versions.
func TestThreadEvidenceOfJjWork(t *testing.T) {
	repository := newJjTestRepository(t, false)
	store, _ := newThreadTestStore(nil)
	repository.write("new.txt", []byte("new\n"))
	reconcile := func() *ThreadReconcileResult {
		t.Helper()
		versions, _ := store.List(t.Context())
		tips := []EvsGitOid{}
		for _, version := range versions {
			if version.Thread.Where.Oid != nil {
				tips = append(tips, *version.Thread.Where.Oid)
			}
		}
		result, err := ThreadReconcile(t.Context(), &ThreadReconcileArgs{Store: store, Scan: repository.scan(repository.folder, nil, tips...), Source: ThreadSource{Kind: ThreadSourceFolder, Folder: repository.folder}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if first := reconcile(); len(first.Filed) != 3 || len(first.Closed) != 0 {
		t.Fatalf("first: %d filed, %d closed", len(first.Filed), len(first.Closed))
	}
	// jj records the file in the workspace's change, and the change below is pushed
	repository.current = repository.commit(jjTestChangeId("k"), "", repository.described)
	repository.writeWorkspace(repository.folder, "default")
	repository.heads, repository.workspaces["default"] = []EvsGitOid{repository.current}, repository.current
	repository.remotes["topic"] = repository.described
	repository.writeOperation("2")
	second := reconcile()
	closed := map[string]ThreadEvidence{}
	for _, version := range second.Closed {
		closed[version.Thread.Title+" | "+version.Thread.Close.Text] = version.Thread.Close.Evidence
	}
	if len(closed) != 2 || closed["mmmmmmmm: add the parser | pushed"] != ThreadEvidencePushed ||
		closed["workspace default: 1 file jj has not recorded | jj recorded the files"] != ThreadEvidenceCleared {
		t.Errorf("closed %v", closed)
	}
	if len(second.Filed) != 1 || second.Filed[0].Opened || *second.Filed[0].Version.Thread.Where.Oid != repository.current {
		t.Errorf("the change's next version filed %+v", second.Filed)
	}
	// the last change is abandoned: a state that does not read first closes nothing
	repository.write(".jj/repo/op_store/type", []byte("another"))
	if unread := reconcile(); len(unread.Closed) != 0 {
		t.Errorf("a state that does not read closed %d", len(unread.Closed))
	}
	repository.write(".jj/repo/op_store/type", []byte("simple_op_store"))
	repository.heads = []EvsGitOid{repository.described}
	repository.workspaces["default"] = repository.described
	repository.writeOperation("3")
	for _, name := range []string{"lexer.txt", "new.txt"} {
		if err := os.Remove(filepath.Join(repository.folder, name)); err != nil {
			t.Fatal(err)
		}
	}
	repository.writeWorkspace(repository.folder, "default")
	last := reconcile()
	texts := []string{}
	for _, version := range last.Closed {
		texts = append(texts, version.Thread.Close.Text)
	}
	slices.Sort(texts)
	if !slices.Equal(texts, []string{"rewritten or abandoned in jj", "the repository reads again"}) || len(last.Filed) != 0 {
		t.Errorf("closed %v, filed %d", texts, len(last.Filed))
	}
}

// JJ-8: a state this version does not read is said, never passed over: alone where jj is alone, and beside git's own
// findings where git is there. No link or name leads the reader out of the repository.
func TestThreadScanJjUnknownFormatIsSaid(t *testing.T) {
	const wanted = "unreadable | jj project: a jj repository this version can't check"
	outside := t.TempDir()
	link := func(repository *jjTestRepository, name string) {
		path := filepath.Join(repository.folder, name)
		if err := os.Rename(path, filepath.Join(outside, filepath.Base(name))); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, filepath.Base(name)), path); err != nil {
			t.Fatal(err)
		}
	}
	for what, change := range map[string]func(repository *jjTestRepository){
		"another store": func(repository *jjTestRepository) { repository.write(".jj/repo/store/type", []byte("simple")) },
		"another log":   func(repository *jjTestRepository) { repository.write(".jj/repo/op_heads/type", []byte("other")) },
		"no type": func(repository *jjTestRepository) {
			os.Remove(filepath.Join(repository.folder, ".jj/repo/op_store/type"))
		},
		"no operation": func(repository *jjTestRepository) {
			os.RemoveAll(filepath.Join(repository.folder, ".jj/repo/op_heads/heads"))
		},
		"another working copy": func(repository *jjTestRepository) { repository.write(".jj/working_copy/type", []byte("virtual")) },
		"a cut view": func(repository *jjTestRepository) {
			view := repository.view()
			repository.write(".jj/repo/op_store/views/"+strings.Repeat("1", 128), view[:len(view)-1])
		},
		"a view with no head": func(repository *jjTestRepository) {
			repository.write(".jj/repo/op_store/views/"+strings.Repeat("1", 128), nil)
		},
		"ids of another length": func(repository *jjTestRepository) {
			repository.write(".jj/repo/op_store/views/"+strings.Repeat("1", 128), jjTestField(1, make([]byte, 32)))
		},
		"a head git does not hold": func(repository *jjTestRepository) {
			repository.write(".jj/repo/op_store/views/"+strings.Repeat("1", 128), jjTestField(1, []byte(strings.Repeat("x", 20))))
		},
		"a git directory outside": func(repository *jjTestRepository) {
			repository.write(".jj/repo/store/git_target", []byte(outside))
		},
		// opened as a directory, a pipe holds its reader until someone writes
		"a pipe for the operations": func(repository *jjTestRepository) {
			heads := filepath.Join(repository.folder, ".jj/repo/op_heads/heads")
			if err := errors.Join(os.RemoveAll(heads), unix.Mkfifo(heads, 0o600)); err != nil {
				t.Fatal(err)
			}
		},
		"a linked log":    func(repository *jjTestRepository) { link(repository, ".jj/repo/op_store") },
		"a linked folder": func(repository *jjTestRepository) { link(repository, ".jj") },
		"a file for a .jj": func(repository *jjTestRepository) {
			os.RemoveAll(filepath.Join(repository.folder, ".jj"))
			repository.write(".jj", nil)
		},
	} {
		for _, colocated := range []bool{true, false} {
			if err := os.RemoveAll(outside); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			repository := newJjTestRepository(t, colocated)
			change(repository)
			result := repository.scan(repository.folder, nil)
			titles := jjTestTitles(result)
			if !slices.Contains(titles, wanted) {
				t.Errorf("%s, colocated %v: found %v", what, colocated, titles)
			}
			if result.Changes != nil {
				t.Errorf("%s, colocated %v: a state that does not read answered its changes", what, colocated)
			}
			// git's own files still show the work git can see
			if colocated && (result.Unverified != nil || !slices.Contains(titles, "worktree | worktree jj project: 1 commits on no branch")) {
				t.Errorf("%s: git's findings are %v, unverified %v", what, titles, result.Unverified)
			}
			if !colocated && (!errors.Is(result.Unverified, ErrThreadJjFormat) || len(titles) != 1) {
				t.Errorf("%s: found %v, unverified %v", what, titles, result.Unverified)
			}
		}
	}
}

// Each bound refuses rather than reads on.
func TestThreadScanJjBounds(t *testing.T) {
	for what, change := range map[string]func(scan *ThreadScanSettings){
		"bytes of a file":    func(scan *ThreadScanSettings) { scan.JjFileByteCount = 16 },
		"operations at once": func(scan *ThreadScanSettings) { scan.JjHeadCount = 0 },
		"commits":            func(scan *ThreadScanSettings) { scan.CommitWalkCount = 1 },
		"remotes' refs":      func(scan *ThreadScanSettings) { scan.Git.PackedRefsByteCount = 16 },
		// the one more is counted though its folder is gone, so a list of nothing but those ends too
		"workspaces": func(scan *ThreadScanSettings) { scan.WorktreeCount = 1 },
	} {
		repository := newJjTestRepository(t, false)
		repository.folders["gone"] = filepath.Join(filepath.Dir(repository.folder), "gone")
		repository.writeOperation("2")
		settings := DefaultThreadSettings()
		change(settings.Scan)
		result := repository.scan(repository.folder, settings)
		if !errors.Is(result.Unverified, ErrThreadJjFormat) {
			t.Errorf("past the %s: %v", what, result.Unverified)
		}
	}
}

// A workspace the repository places at a pipe is passed over like one whose folder is gone, not waited on.
func TestThreadScanJjPassesOverAWorkspaceThatIsAPipe(t *testing.T) {
	repository := newJjTestRepository(t, true)
	pipe := filepath.Join(filepath.Dir(repository.folder), "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	repository.folders["pipe"] = pipe
	repository.writeOperation("2")
	repository.expect(repository.scan(repository.folder, nil), "change | kkkkkkkk: no description", "change | mmmmmmmm: add the parser")
}

// Views of operations that ran at once are one: each one's work is listed until jj joins them.
func TestThreadJjViewJoinsOperations(t *testing.T) {
	one, two := EvsGitOid{1}, EvsGitOid{2}
	view := newThreadJjView(1024)
	conflicted := jjTestField(2, jjTestField(3, jjTestMessage(jjTestField(1, jjTestField(1, one[:])), jjTestField(2, jjTestField(1, two[:])), jjTestField(2, nil))))
	for _, content := range [][]byte{
		jjTestMessage(jjTestField(1, one[:]), jjTestField(5, jjTestMessage(jjTestField(1, []byte("topic")), conflicted))),
		// a remote's bookmark as an older release writes it, inside the local one
		jjTestMessage(jjTestField(1, two[:]), jjTestField(1, one[:]), jjTestField(5, jjTestMessage(jjTestField(1, []byte("topic")), jjTestField(2, jjTestField(1, one[:])),
			jjTestField(3, jjTestMessage(jjTestField(1, []byte("origin")), jjTestField(2, jjTestField(1, two[:]))))))),
		// both views have this one at the same commit, so it is at one
		jjTestMessage(jjTestField(1, two[:]), jjTestField(5, jjTestMessage(jjTestField(1, []byte("main")), jjTestField(2, jjTestField(1, one[:]))))),
		jjTestMessage(jjTestField(1, two[:]), jjTestField(5, jjTestMessage(jjTestField(1, []byte("main")), jjTestField(2, jjTestField(1, one[:]))))),
	} {
		if err := view.add(content); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(view.heads, []EvsGitOid{one, two, one, two, two}) || !slices.Equal(view.branches(), []GitRef{{Name: "refs/heads/main", Oid: one}}) ||
		!slices.Equal(view.remotes, []GitRef{{Name: "refs/remotes/origin/topic", Oid: two}}) {
		t.Errorf("the views join as %+v", view)
	}
}

// A commit with no header has the id jj derives: the last 16 bytes of its own, back to front to the bit.
func TestThreadJjChangeIdOfAPlainCommit(t *testing.T) {
	oid := EvsGitOid{0xff, 0xff, 0xff, 0xff, 0x01, 0x80}
	id, summary := threadJjChange(oid, []byte("tree x\n\n\nfirst line\nsecond\n"))
	if id != strings.Repeat("z", 28)+"zyrz" || summary != "first line" {
		t.Errorf("the id is %s, the summary %q", id, summary)
	}
	if id, _ := threadJjChange(oid, []byte("tree x\nchange-id "+jjTestChangeId("w")+"\n\nx\n")); id != jjTestChangeId("w") {
		t.Errorf("the header's id is %s", id)
	}
	// a header that is no change id is not shown as one
	if id, _ := threadJjChange(oid, []byte("tree x\nchange-id "+strings.Repeat("/", 32)+"\n\nx\n")); id != strings.Repeat("z", 28)+"zyrz" {
		t.Errorf("a header of another shape gave %s", id)
	}
}

// Any bytes in any of the files a hostile repository may hold: read or refused, never a panic, and only ids of the
// right shape come out.
func FuzzThreadJjState(f *testing.F) {
	oid := EvsGitOid{7}
	f.Add([]byte(nil))
	f.Add(jjTestField(1, make([]byte, threadJjOperationIdByteCount)))
	f.Add(jjTestMessage(jjTestField(1, oid[:]), jjTestField(8, jjTestMessage(jjTestField(1, []byte("default")), jjTestField(2, oid[:]))),
		jjTestField(5, jjTestMessage(jjTestField(1, []byte("main")), jjTestField(2, jjTestField(1, oid[:])))),
		jjTestField(11, jjTestMessage(jjTestField(1, []byte("origin")), jjTestField(2, jjTestMessage(jjTestField(1, []byte("main")), jjTestField(2, jjTestField(1, oid[:]))))))))
	f.Add(jjTestField(1, jjTestMessage(jjTestField(1, []byte("default")), jjTestField(2, []byte("../..")))))
	f.Add(jjTestMessage(jjTestField(5, oid[:]), jjTestField(2, jjTestMessage(jjTestField(1, []byte("a/b")), jjTestField(2, jjTestMessage(jjTestVarint(1, 1), jjTestVarint(2, 2)))))))
	f.Add([]byte("tree 0\nchange-id " + jjTestChangeId("k") + "\n\nsummary\n"))
	f.Fuzz(func(t *testing.T, content []byte) {
		if viewId, err := threadJjOperationView(content); err == nil && len(viewId) != threadJjOperationIdByteCount {
			t.Fatalf("a view id of %d bytes", len(viewId))
		}
		view := newThreadJjView(1024 * 1024)
		if err := view.add(content); err == nil {
			for _, ref := range slices.Concat(view.remotes, view.branches()) {
				if err := GitCheckRefName(ref.Name); err != nil {
					t.Fatalf("a ref named %q: %v", ref.Name, err)
				}
			}
			if slices.Contains(view.heads, EvsGitOid{}) {
				t.Fatal("jj's root commit as a head")
			}
		}
		if paths, err := threadJjWorkspacePaths(content); err == nil {
			for name, path := range paths {
				if name == "" || path == "" {
					t.Fatal("a workspace with no name or no folder")
				}
			}
		}
		threadJjRecordedFiles(content)
		id, summary := threadJjChange(oid, content)
		if len(id) != 2*threadJjChangeIdByteCount || strings.Trim(id, "klmnopqrstuvwxyz") != "" || strings.Contains(summary, "\n") {
			t.Fatalf("a change %q of summary %q", id, summary)
		}
	})
}
