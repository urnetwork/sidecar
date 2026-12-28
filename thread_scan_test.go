//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-2 and THR-7's scan and evidence over a stock git fixture holding every kind of unmerged work (INTEGRATION.md
// §11.3.24): uncommitted changes staged, unstaged and untracked beside an ignored file; a branch not pushed; a branch
// pushed and not merged; branches merged by fast-forward, by rebase (patch ids) and by squash (the whole diff's patch
// id); a branch with no merge base; a stash; a linked worktree under the temporary folder; objects and refs packed.
// The scan writes nothing, and the evidence closes what it shows done.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Runs stock git in dir, isolated from the host's config, failing the test where it fails.
func threadTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return threadTestGitAt(t, dir, time.Time{}, args...)
}

// As threadTestGit, a commit it makes made at at, the host's time where zero.
func threadTestGitAt(t *testing.T, dir string, at time.Time, args ...string) string {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
		"-c", "init.defaultBranch=main", "-c", "gc.auto=0", "-c", "commit.gpgsign=false"}, args...)...)
	command.Dir = dir
	command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	if !at.IsZero() {
		date := at.UTC().Format(time.RFC3339)
		command.Env = append(command.Env, "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	}
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// Writes a file under dir.
func threadTestWrite(t *testing.T, dir string, name string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Every file under each root, by path: its bytes' hash, mode and time, to show a scan changed nothing.
func threadTestSnapshot(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			held := info.Mode().String() + " " + info.ModTime().Format(time.RFC3339Nano)
			if info.Mode().IsRegular() {
				content, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(content)
				held += " " + string(sum[:])
			}
			snapshot[path] = held
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return snapshot
}

// The fixture: a remote, a working clone holding every kind of unmerged work, and a linked worktree.
type threadTestFixture struct {
	remote   string
	work     string
	worktree string
}

// Build a private repository with a remote and a linked worktree.
func newThreadTestFixture(t *testing.T) *threadTestFixture {
	t.Helper()
	// Stock git records a linked repository's physical path, including beneath a temporary-folder symlink.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fixture := &threadTestFixture{
		remote: filepath.Join(root, "remote.git"), work: filepath.Join(root, "work"), worktree: filepath.Join(t.TempDir(), "wt"),
	}
	threadTestGit(t, root, "init", "--bare", "-b", "main", fixture.remote)
	threadTestGit(t, root, "clone", "-q", fixture.remote, fixture.work)
	work := fixture.work
	git := func(args ...string) string { return threadTestGit(t, work, args...) }
	commit := func(name string, content string, message string) {
		threadTestWrite(t, work, name, content)
		git("add", name)
		git("commit", "-q", "-m", message)
	}
	commit("base.txt", "base\n", "base")
	git("push", "-q", "origin", "main")
	git("remote", "set-head", "origin", "main")
	// pushed, not merged
	git("checkout", "-q", "-b", "pushed-unmerged")
	commit("p.txt", "p\n", "pushed work")
	git("push", "-q", "origin", "pushed-unmerged")
	git("checkout", "-q", "main")
	// not pushed
	git("checkout", "-q", "-b", "unpushed")
	commit("u.txt", "u\n", "unpushed work")
	git("checkout", "-q", "main")
	// merged by fast-forward
	git("checkout", "-q", "-b", "merged")
	commit("m.txt", "m\n", "merged work")
	git("checkout", "-q", "main")
	git("merge", "-q", "--ff-only", "merged")
	// merged by rebase: the same change made again on main
	git("checkout", "-q", "-b", "rebased")
	commit("r.txt", "first\nsecond\n", "rebased work")
	git("checkout", "-q", "main")
	threadTestWrite(t, work, "base.txt", "base\nbase two\n")
	git("commit", "-q", "-am", "base two")
	git("cherry-pick", "rebased")
	// merged by squash
	git("checkout", "-q", "-b", "squashed")
	commit("s.txt", "one\n", "squash one")
	threadTestWrite(t, work, "s.txt", "one\ntwo\n")
	git("commit", "-q", "-am", "squash two")
	git("checkout", "-q", "main")
	git("merge", "-q", "--squash", "squashed")
	git("commit", "-q", "-m", "squash")
	git("push", "-q", "origin", "main")
	// no merge base
	git("checkout", "-q", "--orphan", "gh-pages")
	git("rm", "-q", "-rf", ".")
	commit("index.html", "page\n", "pages")
	git("push", "-q", "origin", "gh-pages")
	git("checkout", "-q", "main")
	// objects and refs packed, as a person's repository mostly holds them
	git("gc", "-q")
	// a stash
	threadTestWrite(t, work, "base.txt", "base\nbase two\nstashed\n")
	git("stash", "push", "-q", "-m", "try idea")
	// a linked worktree under the temporary folder, holding an untracked file
	git("worktree", "add", "-q", "-b", "wt-branch", fixture.worktree)
	threadTestWrite(t, fixture.worktree, "notes.txt", "scratch\n")
	// uncommitted: unstaged, staged, untracked, and an ignored file
	threadTestWrite(t, work, ".gitignore", "*.log\n")
	threadTestWrite(t, work, "x.log", "log\n")
	threadTestWrite(t, work, "base.txt", "base\nbase two\nchanged\n")
	threadTestWrite(t, work, "staged.txt", "staged\n")
	git("add", "staged.txt")
	return fixture
}

// The findings of a scan, by what each names.
func threadTestFindings(result *ThreadScanResult) map[string]*Thread {
	findings := map[string]*Thread{}
	for _, finding := range result.Findings {
		name := harnessThreadWhatNames[finding.What] + ":" + finding.Where.Branch
		if finding.What == ThreadWhatWorktree || finding.What == ThreadWhatUncommitted {
			name = harnessThreadWhatNames[finding.What] + ":" + filepath.Base(finding.Where.Worktree)
		}
		findings[name] = finding
	}
	return findings
}

// A stash's message is read whole before it is cut, as its title is (DESIGN-COMPUTE §37.8's cut row).
func TestThreadScanReadsAStashsMessageBeforeItIsCut(t *testing.T) {
	fixture := newThreadTestFixture(t)
	settings := DefaultThreadSettings()
	if err := os.WriteFile(filepath.Join(fixture.work, "base.txt"), []byte("another idea\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// git writes "On main: " before it
	threadTestGit(t, fixture.work, "stash", "push", "-q", "-m", testScrubCutText(settings.WhereMaxCharCount-18))
	result, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: fixture.work, Words: func(text string, maxCharCount int) string {
		return threadTextCut(strings.ReplaceAll(text, testScrubCutHidden, "[REDACTED]"), maxCharCount)
	}})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, finding := range result.Findings {
		if finding.What != ThreadWhatStash || !strings.Contains(finding.Where.Message, "xxx") {
			continue
		}
		count += 1
		if part := testRgPartOf(finding.Where.Message, testScrubCutHidden); part != "" || !strings.Contains(finding.Where.Message, "[RED") {
			t.Errorf("the stash's message ends %q and shows %q of the value", finding.Where.Message[len(finding.Where.Message)-30:], part)
		}
	}
	if count != 1 {
		t.Errorf("%d findings of the long stash", count)
	}
}

// Compare the complete repository snapshots before and after collecting findings.
func TestThreadScanFindsEveryKindOfUnmergedWorkReadOnly(t *testing.T) {
	fixture := newThreadTestFixture(t)
	before := threadTestSnapshot(t, fixture.work, fixture.worktree, fixture.remote)
	result, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: fixture.work})
	if err != nil {
		t.Fatal(err)
	}
	after := threadTestSnapshot(t, fixture.work, fixture.worktree, fixture.remote)
	if len(before) != len(after) {
		t.Fatalf("the scan changed the file set: %d before, %d after", len(before), len(after))
	}
	for path, held := range before {
		if after[path] != held {
			t.Fatalf("the scan changed %s", path)
		}
	}
	if result.Unverified != nil {
		t.Fatalf("the fixture read unverified: %v", result.Unverified)
	}
	if result.DefaultBranch != "main" || result.Repository != fixture.work {
		t.Fatalf("default %q of %q", result.DefaultBranch, result.Repository)
	}
	findings := threadTestFindings(result)
	names := slices.Sorted(func(yield func(string) bool) {
		for name := range findings {
			if !yield(name) {
				return
			}
		}
	})
	want := []string{"stash:", "uncommitted:work", "unmerged:pushed-unmerged", "unpushed:unpushed", "worktree:wt"}
	if !slices.Equal(names, want) {
		t.Fatalf("findings %v, want %v", names, want)
	}
	uncommitted := findings["uncommitted:work"]
	if !slices.Equal(uncommitted.Where.Paths, []string{"base.txt", "staged.txt", ".gitignore"}) || uncommitted.Where.Count != 3 ||
		uncommitted.Where.AtRisk || len(uncommitted.Where.Fingerprint) != sha256.Size {
		t.Fatalf("uncommitted: %+v", uncommitted.Where)
	}
	if unpushed := findings["unpushed:unpushed"]; unpushed.Where.Count != 1 || unpushed.Title != "unpushed: 1 commit not pushed" ||
		unpushed.Next != "push unpushed" || unpushed.Where.RefsReadMillis == 0 {
		t.Fatalf("unpushed: %+v", unpushed)
	}
	if unmerged := findings["unmerged:pushed-unmerged"]; unmerged.Where.Count != 1 || unmerged.Next != "merge pushed-unmerged into main" {
		t.Fatalf("unmerged: %+v", unmerged)
	}
	worktree := findings["worktree:wt"]
	if !worktree.Where.AtRisk || !slices.Equal(worktree.Where.Paths, []string{"notes.txt"}) {
		t.Fatalf("worktree: %+v", worktree.Where)
	}
	if stash := findings["stash:"]; stash.Where.Message != "On main: try idea" || stash.Where.Oid == nil {
		t.Fatalf("stash: %+v", stash.Where)
	}
	for branch, evidence := range map[string]ThreadEvidence{
		"merged": ThreadEvidenceReachable, "rebased": ThreadEvidencePatchIds, "squashed": ThreadEvidenceDiffPatchId,
		"wt-branch": ThreadEvidenceReachable,
	} {
		if merged := result.Merged[branch]; merged == nil || merged.Evidence != evidence {
			t.Fatalf("%s merged: %+v, want evidence %d", branch, merged, evidence)
		}
	}
	if _, found := result.Merged["gh-pages"]; found {
		t.Fatal("a branch with no merge base read merged")
	}
	if squashed := result.Merged["squashed"]; !strings.HasPrefix(squashed.Text, "merged as ") || !strings.HasSuffix(squashed.Text, " into main") {
		t.Fatalf("the squash's text: %q", squashed.Text)
	}
}

// A linked checkout resolves its own worktree through the shared repository.
func TestThreadScanReadsALinkedWorktreeAsItsRepository(t *testing.T) {
	fixture := newThreadTestFixture(t)
	result, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: fixture.worktree})
	if err != nil || result.Unverified != nil {
		t.Fatalf("%+v, %v", result, err)
	}
	if result.Repository != fixture.work || len(threadTestFindings(result)) != 5 {
		t.Fatalf("a linked worktree's scan: %q, %v", result.Repository, threadTestFindings(result))
	}
}

// Worktrees git links by relative paths, as git 2.48's worktree.useRelativePaths and jj's workspaces have them, read as
// the others do.
func TestThreadScanReadsWorktreesLinkedByRelativePaths(t *testing.T) {
	fixture := newThreadTestFixture(t)
	linked := filepath.Join(fixture.work, ".git/worktrees/wt")
	// written here, since a git before 2.48 makes none; the format first, without which git takes the extension for a fault
	threadTestGit(t, fixture.work, "config", "core.repositoryformatversion", "1")
	threadTestGit(t, fixture.work, "config", "extensions.relativeWorktrees", "true")
	worktree, err := filepath.EvalSymlinks(fixture.worktree)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []struct{ file, prefix, from, to string }{
		{file: filepath.Join(linked, "gitdir"), from: linked, to: filepath.Join(worktree, ".git")},
		{file: filepath.Join(worktree, ".git"), prefix: "gitdir: ", from: worktree, to: linked},
	} {
		relative, err := filepath.Rel(link.from, link.to)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(link.file, []byte(link.prefix+relative+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, folder := range []string{fixture.work, worktree} {
		result, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: folder})
		if err != nil || result.Unverified != nil {
			t.Fatalf("%+v, %v", result, err)
		}
		if findings := threadTestFindings(result); result.Repository != fixture.work || len(findings) != 5 || findings["worktree:wt"] == nil {
			t.Fatalf("from %s: %q, %v", folder, result.Repository, findings)
		}
	}
}

// An unsupported object format is unverified. An absent repository is a separate outcome.
func TestThreadScanFilesAnUnreadableRepositoryUnverified(t *testing.T) {
	folder := t.TempDir()
	threadTestGit(t, folder, "init", "-q", "-b", "main")
	threadTestGit(t, folder, "config", "core.repositoryformatversion", "1")
	threadTestGit(t, folder, "config", "extensions.objectFormat", "sha256")
	result, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: folder})
	if err != nil {
		t.Fatal(err)
	}
	if result.Unverified == nil || len(result.Findings) != 1 || !result.Findings[0].Unverified || result.Findings[0].What != ThreadWhatUnreadable {
		t.Fatalf("an unreadable repository: %+v", result)
	}
	if _, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: filepath.Join(folder, "none")}); !threadScanNoRepository(err) {
		t.Fatalf("a folder that is no repository: %v", err)
	}
}

// A .git file that names a pipe is unverified, not waited on.
func TestThreadScanNamesAPipeUnverified(t *testing.T) {
	folder := t.TempDir()
	if err := unix.Mkfifo(filepath.Join(folder, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, folder, ".git", "gitdir: pipe\n")
	result, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: folder})
	if err != nil || result.Unverified == nil || len(result.Findings) != 1 || result.Findings[0].What != ThreadWhatUnreadable {
		t.Fatalf("a pipe for a git directory: %+v, %v", result, err)
	}
}

// Exclude hidden roots, dependencies and repositories below the walk limit.
func TestThreadFindRepositoriesSkipsHiddenAndDependencyFolders(t *testing.T) {
	folder := t.TempDir()
	for _, name := range []string{"a", "deep/b/c", ".hidden/d", "node_modules/e", "one/two/three/four/five"} {
		if err := os.MkdirAll(filepath.Join(folder, name), 0o755); err != nil {
			t.Fatal(err)
		}
		threadTestGit(t, filepath.Join(folder, name), "init", "-q")
	}
	found, err := ThreadFindRepositories(context.Background(), folder, 4, DefaultThreadScanSettings())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(folder, "a"), filepath.Join(folder, "deep/b/c")}
	if !slices.Equal(found, want) {
		t.Fatalf("found %v, want %v", found, want)
	}
}

// The counted threads of a store by their key, and the closed ones.
func threadTestState(t *testing.T, store *ThreadStore) (map[string]*Thread, map[string]*Thread) {
	t.Helper()
	versions, err := store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	counted, closed := map[string]*Thread{}, map[string]*Thread{}
	for _, version := range versions {
		name := harnessThreadWhatNames[version.Thread.What] + ":" + version.Thread.Where.Branch
		if version.Thread.State.Counted() {
			counted[name] = version.Thread
		} else {
			closed[name] = version.Thread
		}
	}
	return counted, closed
}

// Close only findings that a later scan can prove resolved.
func TestThreadEvidenceClosesWhatTheScanShowsDone(t *testing.T) {
	fixture := newThreadTestFixture(t)
	store, _ := newThreadTestStore(nil)
	runId := NewId()
	source := ThreadSource{Kind: ThreadSourceRun, RunId: &runId}
	reconcile := func() *ThreadReconcileResult {
		t.Helper()
		versions, _ := store.List(context.Background())
		tips := []EvsGitOid{}
		for _, version := range versions {
			if version.Thread.Where.Oid != nil {
				tips = append(tips, *version.Thread.Where.Oid)
			}
		}
		scan, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: fixture.work, Tips: tips})
		if err != nil || scan.Unverified != nil {
			t.Fatalf("%+v, %v", scan, err)
		}
		result, err := ThreadReconcile(context.Background(), &ThreadReconcileArgs{Store: store, Scan: scan, Source: source})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := reconcile()
	if len(first.Filed) != 5 || len(first.Closed) != 0 {
		t.Fatalf("first: %d filed, %d closed", len(first.Filed), len(first.Closed))
	}
	// seen again: one thread for one thing, each keeping its id
	again := reconcile()
	for at, filing := range again.Filed {
		if filing.Opened || filing.Version.Thread.Id != first.Filed[at].Version.Thread.Id {
			t.Fatalf("a finding seen again opened a thread: %+v", filing)
		}
	}
	// someone else merges the pushed branch, the unpushed branch is deleted, the stash dropped
	other := filepath.Join(t.TempDir(), "other")
	threadTestGit(t, filepath.Dir(other), "clone", "-q", fixture.remote, other)
	threadTestGit(t, other, "merge", "-q", "--no-edit", "origin/pushed-unmerged")
	threadTestGit(t, other, "push", "-q", "origin", "main")
	threadTestGit(t, fixture.work, "fetch", "-q", "origin")
	threadTestGit(t, fixture.work, "branch", "-q", "-D", "unpushed")
	threadTestGit(t, fixture.work, "stash", "drop", "-q")
	result := reconcile()
	if len(result.Closed) != 2 || len(result.Gone) != 1 {
		t.Fatalf("%d closed, %d gone", len(result.Closed), len(result.Gone))
	}
	counted, closed := threadTestState(t, store)
	merged := closed["unmerged:pushed-unmerged"]
	if merged == nil || merged.State != ThreadStateFinished || merged.Close.Evidence != ThreadEvidenceReachable ||
		merged.Close.By != ThreadCloserEvidence || merged.Close.Text != "merged as "+merged.Where.Oid.String()[:7]+" into main" {
		t.Fatalf("the merged branch: %+v", merged)
	}
	// a stash dropped closes on evidence 12, cleared (QD-1929), shown under Recently closed with what the scan saw
	if stash := closed["stash:"]; stash == nil || stash.State != ThreadStateFinished || stash.Close.By != ThreadCloserEvidence ||
		stash.Close.Evidence != ThreadEvidenceCleared || stash.Close.Text != "the stash was applied or dropped" {
		t.Fatalf("the dropped stash: %+v", stash)
	}
	if _, counts := counted["stash:"]; counts {
		t.Fatal("the dropped stash still counts")
	}
	gone := counted["unpushed:unpushed"]
	if gone == nil || gone.State != ThreadStateGoneUnmerged || gone.Close == nil || gone.Close.By != ThreadCloserUnknown {
		t.Fatalf("the deleted branch: %+v", gone)
	}
	if uncommitted := counted["uncommitted:main"]; uncommitted == nil || uncommitted.State != ThreadStateOpen {
		t.Fatalf("the uncommitted changes: %+v", uncommitted)
	}
	// a scan never closes a thread it can't decide: the repository unreadable closes nothing
	unreadable := threadScanUnreadable(fixture.work, fixture.work, os.ErrPermission, DefaultThreadSettings())
	if result, err := ThreadReconcile(context.Background(), &ThreadReconcileArgs{Store: store, Scan: unreadable, Source: source}); err != nil || len(result.Closed)+len(result.Gone) != 0 {
		t.Fatalf("an unverified scan closed %+v, %v", result, err)
	}
}

// A dropped branch stays closed until its tip changes.
func TestThreadStoreKeepsDroppedWorkDroppedWhileItStands(t *testing.T) {
	store, log := newThreadTestStore(nil)
	runId := NewId()
	oid := EvsGitOid{1}
	thread := &Thread{
		Kind: ThreadKindWork, What: ThreadWhatUnmerged, Source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId},
		Title: "fix-login: 3 commits not in main", Where: ThreadWhere{Repository: "/example/app", Branch: "fix-login", Oid: &oid},
	}
	filed, err := store.File(context.Background(), &ThreadFileArgs{Thread: thread})
	if err != nil || !filed.Opened {
		t.Fatalf("%+v, %v", filed, err)
	}
	now := store.Now().UnixMilli()
	if _, err := store.Close(context.Background(), filed.Version.Thread.Id, ThreadStateDropped,
		&ThreadClose{By: ThreadCloserPerson, AtMillis: now, Evidence: ThreadEvidenceDropped, Text: "dropped"}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	if kept, err := store.File(context.Background(), &ThreadFileArgs{Thread: thread}); err != nil || !kept.KeptDropped || kept.Opened {
		t.Fatalf("a dropped thread standing as it was filed again: %+v, %v", kept, err)
	}
	newer := thread.Clone()
	newOid := EvsGitOid{2}
	newer.Where.Oid = &newOid
	if opened, err := store.File(context.Background(), &ThreadFileArgs{Thread: newer}); err != nil || !opened.Opened ||
		opened.Version.Thread.Id == filed.Version.Thread.Id {
		t.Fatalf("new commits on a dropped branch opened no new thread: %+v, %v", opened, err)
	}
	// each version names the one before; the bodies carry names and counts, never a file's contents
	for _, body := range log.bodies {
		if bytes.Contains(body, []byte("package main")) {
			t.Fatal("a body held a file's contents")
		}
	}
}

// Two successors of one version keep a fork marker on the winning revision.
func TestThreadStoreNewestHoldsAcrossAFork(t *testing.T) {
	clock := newHarnessTestClock()
	store, log := newThreadTestStore(clock)
	thread := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Should I merge it?", Source: ThreadSource{Kind: ThreadSourceRun}}
	filed, err := store.File(context.Background(), &ThreadFileArgs{Thread: thread})
	if err != nil {
		t.Fatal(err)
	}
	// two devices change the same version at once: the later holds, marked forked
	left, right := filed.Version.Thread.Clone(), filed.Version.Thread.Clone()
	left.Why, right.Why = "left device", "right device"
	clock.Advance(time.Second)
	if _, err := store.Put(context.Background(), &ThreadPutArgs{Thread: left, Replaces: filed.Version}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	if _, err := store.Put(context.Background(), &ThreadPutArgs{Thread: right, Replaces: filed.Version}); err != nil {
		t.Fatal(err)
	}
	if len(log.versions) != 3 {
		t.Fatalf("%d versions", len(log.versions))
	}
	held, err := store.Get(context.Background(), filed.Version.Thread.Id)
	if err != nil || held.Thread.Why != "right device" || !held.Forked {
		t.Fatalf("the fork: %+v, %v", held, err)
	}
}

// A drop covers only the changes the person saw, even if the branch has not moved.
func TestThreadStoreRefilesChangedContentAtTheSameHead(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	oid := EvsGitOid{1}
	thread := &Thread{Kind: ThreadKindWork, What: ThreadWhatUncommitted, Title: "Uncommitted changes", Where: ThreadWhere{Repository: "/example", Worktree: "/example", Oid: &oid, Fingerprint: make([]byte, 32)}}
	filed, err := store.File(t.Context(), &ThreadFileArgs{Thread: thread})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Close(t.Context(), filed.Version.Thread.Id, ThreadStateDropped, &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceDropped, AtMillis: store.Now().UnixMilli()}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	thread.Where.Fingerprint[0] = 1
	next, err := store.File(t.Context(), &ThreadFileArgs{Thread: thread})
	if err != nil || !next.Opened || next.Version.Thread.Id == filed.Version.Thread.Id {
		t.Fatalf("changed work after drop: %+v, %v", next, err)
	}
}

// A thread the person changes while a scan reads its repository is the next scan's to judge: a stash restored after the
// scan looked stays open, and one dropped after it is not filed again.
func TestThreadReconcileLeavesWhatChangedSinceTheScanBegan(t *testing.T) {
	ctx := t.Context()
	fixture := newThreadTestFixture(t)
	store, _ := newThreadTestStore(nil)
	runId := NewId()
	source := ThreadSource{Kind: ThreadSourceRun, RunId: &runId}
	scanned := func() *ThreadScanResult {
		t.Helper()
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: fixture.work})
		if err != nil || scan.Unverified != nil {
			t.Fatalf("%+v, %v", scan, err)
		}
		return scan
	}
	newest := func() (map[Id]Id, *ThreadVersion) {
		t.Helper()
		versions, err := store.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		entries := map[Id]Id{}
		var stash *ThreadVersion
		for _, version := range versions {
			entries[version.Thread.Id] = version.EntryId
			if version.Thread.What == ThreadWhatStash {
				if stash != nil {
					t.Fatal("the stash was filed twice")
				}
				stash = version
			}
		}
		return entries, stash
	}
	reconcile := func(scan *ThreadScanResult, before map[Id]Id) *ThreadReconcileResult {
		t.Helper()
		result, err := ThreadReconcile(ctx, &ThreadReconcileArgs{Store: store, Scan: scan, Source: source, Before: before})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	with := scanned()
	reconcile(with, nil)
	threadTestGit(t, fixture.work, "stash", "drop", "-q")
	without := scanned()

	before, stash := newest()
	if _, err := store.Change(ctx, stash.Thread.Id, RecordSourceApprover, func(thread *Thread) error { thread.Next = "restored"; return nil }); err != nil {
		t.Fatal(err)
	}
	if result := reconcile(without, before); len(result.Closed) != 0 {
		t.Fatalf("a scan from before the change closed %+v", result.Closed[0].Thread)
	}
	before, _ = newest()
	if _, err := store.Close(ctx, stash.Thread.Id, ThreadStateDropped, &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceDropped, Text: "dropped"}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	reconcile(with, before)
	if _, held := newest(); held.Thread.State != ThreadStateDropped {
		t.Fatalf("a scan from before the drop left the stash %+v", held.Thread)
	}

	// what nobody changed since is judged as ever
	if _, err := store.Change(ctx, stash.Thread.Id, RecordSourceApprover, func(thread *Thread) error { thread.State, thread.Close = ThreadStateOpen, nil; return nil }); err != nil {
		t.Fatal(err)
	}
	before, _ = newest()
	if result := reconcile(without, before); len(result.Closed) != 1 || result.Closed[0].Thread.Id != stash.Thread.Id {
		t.Fatalf("the next scan closed %d threads", len(result.Closed))
	}
}

// What a Finish that stopped says of the work stands through later scans of the same work, and gives way to the scan's
// next step once the work moves.
func TestThreadScanKeepsWhyAFinishStopped(t *testing.T) {
	ctx := t.Context()
	fixture := newThreadTestFixture(t)
	store, _ := newThreadTestStore(nil)
	source := ThreadSource{Kind: ThreadSourceFolder, Folder: fixture.work}
	scan := func() *Thread {
		t.Helper()
		result, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: fixture.work})
		if err != nil || result.Unverified != nil {
			t.Fatalf("%+v, %v", result, err)
		}
		if _, err := ThreadReconcile(ctx, &ThreadReconcileArgs{Store: store, Scan: result, Source: source}); err != nil {
			t.Fatal(err)
		}
		counted, _ := threadTestState(t, store)
		return counted["unpushed:unpushed"]
	}
	row := scan()
	for _, stopped := range []string{threadTestsFail + "2", threadFinishStopped} {
		found := scan().Next
		if _, err := store.Change(ctx, row.Id, RecordSourceApprover, func(thread *Thread) error { thread.Next = stopped; return nil }); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if next := scan().Next; next != stopped {
				t.Fatalf("a scan of the same work replaced %q by %q", stopped, next)
			}
		}
		// one more commit on the branch alone, which is checked out nowhere
		moved := strings.TrimSpace(threadTestGit(t, fixture.work, "commit-tree", "unpushed^{tree}", "-p", "unpushed", "-m", "Moved"))
		threadTestGit(t, fixture.work, "update-ref", "refs/heads/unpushed", moved)
		if next := scan().Next; next == stopped || next != found {
			t.Fatalf("the moved work still says %q, where a scan says %q", next, found)
		}
	}
}
