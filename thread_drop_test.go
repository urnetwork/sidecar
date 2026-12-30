//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-12 and QD-2064. Stock Git creates and independently inspects only disposable fixtures.
// The holder operates through the bundled readers, writer, sealed journal and strict version boundary.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type threadTestArchive struct {
	place   threadArchivePlace
	body    []byte
	path    string
	history []*EvsHistoryVersion
	proofs  []*EvsErasure
	reads   int
	corrupt bool
	offline bool
}

func (self *threadTestArchive) resolve() (threadArchivePlace, threadArchiveRepo, error) {
	if self.offline {
		return threadArchivePlace{}, nil, ErrThreadVaultUnavailable
	}
	return self.place, self, nil
}
func (self *threadTestArchive) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if !args.Fresh || self.path != args.Path {
		return nil, ErrEvsPathAbsent
	}
	// three versions an answer, or as many as asked for
	from, count := args.Version, 3
	if args.After != nil {
		from = args.After.next.version
	}
	if args.VersionCount != 0 {
		count = args.VersionCount
	}
	versions := self.history
	if from != 0 {
		versions = versions[slices.IndexFunc(versions, func(version *EvsHistoryVersion) bool { return version.Version <= from }):]
	}
	if count < len(versions) {
		return &EvsHistory{Path: self.path, Versions: versions[:count], next: &evsHistoryStep{version: versions[count].Version}}, nil
	}
	return &EvsHistory{Path: self.path, Versions: versions, Whole: true}, nil
}
func (self *threadTestArchive) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if len(args.Writes) != 1 {
		return nil, ErrThreadInvalid
	}
	w := args.Writes[0]
	allowed, ok := ctx.Value(threadArchiveAccess{}).(threadArchiveAccess)
	if !ok || allowed.repo != self.place.Vault || allowed.path != w.Path || w.IfBaseVersion == nil || !ThreadArchiveProtectedPath(w.Path) {
		return nil, ErrThreadInvalid
	}
	v := &EvsHistoryVersion{Version: uint64(len(self.history) + 1), SignerSidecarId: self.place.Holder}
	if w.Remove {
		if self.path != w.Path || *w.IfBaseVersion != self.history[0].Version || self.history[0].Removed {
			return nil, ErrEvsPathMoved
		}
		v.Removed = true
	} else {
		if !w.ForceCheckpoint || *w.IfBaseVersion != 0 || len(self.history) > 0 {
			return nil, ErrEvsPathMoved
		}
		data, err := io.ReadAll(io.NewSectionReader(w.Content, 0, w.Content.Size()))
		if err != nil {
			return nil, err
		}
		self.path, self.body = w.Path, data
		v.Created = true
		v.SlotIds = []Id{NewId()}
		v.EntrySha256 = bytes.Repeat([]byte{1}, 32)
	}
	self.history = append([]*EvsHistoryVersion{v}, self.history...)
	return &EvsWritePathsResult{Version: v.Version, PathVersions: []uint64{v.Version}}, nil
}
func (self *threadTestArchive) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if !args.Fresh || args.Path != self.path || args.Version != 1 {
		return nil, ErrThreadInvalid
	}
	self.reads++
	payload := bytes.Clone(self.body)
	if self.corrupt {
		payload[0] ^= 1
	}
	if _, err := out.Write(payload); err != nil {
		return nil, err
	}
	return &EvsFileInfo{Path: self.path, Version: 1, SignerSidecarId: self.place.Holder, Size: uint64(len(payload))}, nil
}
func (self *threadTestArchive) Erase(ctx context.Context, req *EvsEraseArgs) (*EvsEraseResult, error) {
	if !self.history[0].Removed || !req.Complete || len(req.Keys) != 1 || req.Keys[0].SlotId != self.history[len(self.history)-1].SlotIds[0] {
		return nil, ErrThreadInvalid
	}
	self.body = nil
	self.proofs = append(self.proofs, &EvsErasure{ErasureId: req.ErasureId, Keys: req.Keys, EraserSidecarId: self.place.Holder, Note: req.Note, Complete: true})
	return &EvsEraseResult{Version: 1}, nil
}
func (self *threadTestArchive) ReadErasures(ctx context.Context, after uint64) ([]*EvsErasure, error) {
	return self.proofs, nil
}

// A registered synthetic root contains both the repository and its linked tree.
func threadDropFixture(t *testing.T, root string) (*Harness, *ThreadStore, *threadTestArchive) {
	t.Helper()
	clock := newHarnessTestClock()
	store, log := newThreadTestStore(clock)
	evs := &threadTestArchive{place: threadArchivePlace{Member: NewId(), Holder: log.writer, Vault: NewId()}}
	local := &threadTestLocalStore{ThreadStore: store, local: testWorkPlanReminderRegistryStore(t)}
	m := &ThreadMonitor{local: local, folders: map[string]map[string]threadFolderFinding{root: {}}}
	if err := m.saveFolders(); err != nil {
		t.Fatal(err)
	}
	drops := &threadDrops{store: func() (*ThreadStore, error) { return store, nil }, clock: clock, resolve: evs.resolve, local: local, settings: store.Settings(), files: &threadDropLocal{local: local, settings: store.Settings()}}
	harness := &Harness{clock: clock}
	harness.threads = &harnessThreads{harness: harness, store: store, work: threadWorkHost{drops: drops}}
	return harness, store, evs
}

func TestThreadDropArchivesBeforeRemovalAndRestoresWorktree(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	linked := filepath.Join(root, "feature")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	git := func(args ...string) string { return threadTestGit(t, repo, args...) }
	threadTestWrite(t, repo, ".gitignore", "build.cache\n")
	threadTestWrite(t, repo, "file", "initial\n")
	git("add", ".")
	git("commit", "-q", "-m", "Initial")
	threadTestWrite(t, repo, "file", "private stash\n")
	git("stash", "push", "-qm", "fixture")
	git("worktree", "add", "-qb", "work", linked)
	threadTestWrite(t, linked, "file", "staged\n")
	threadTestGit(t, linked, "add", "file")
	threadTestWrite(t, linked, "file", "unstaged-private\n")
	threadTestWrite(t, linked, "extra", "untracked-private\n")
	threadTestWrite(t, linked, "build.cache", "ignored-private\n")
	h, store, evs := threadDropFixture(t, root)
	ctx := t.Context()
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
	if err != nil || scan.Unverified != nil {
		t.Fatalf("scan %v %v", err, scan)
	}
	row := threadTestFindings(scan)["worktree:feature"]
	if row == nil {
		t.Fatal("linked tree missing")
	}
	row.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	v := threadActionFixture(t, store, row)
	c := &ThreadChoice{Id: threadReviewId(v.Thread.Id), Verb: ThreadDrop}
	for _, dir := range []string{"logs", "refs"} {
		private := filepath.Join(repo, ".git", "worktrees", "feature", dir)
		if err := os.MkdirAll(private, 0o700); err != nil {
			t.Fatal(err)
		}
		threadTestWrite(t, private, "untouched", "other registration")
		if _, err := h.PreviewThread(ctx, c); err == nil {
			t.Fatal("unrecognized worktree data permitted")
		}
		if err := os.Remove(filepath.Join(private, "untouched")); err != nil {
			t.Fatal(err)
		}
	}
	p, err := h.PreviewThread(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if p.Digest == "" || p.Loss == nil || len(p.Loss.Stashes) != 1 || len(p.Loss.Files) != 3 || !strings.Contains(strings.Join(p.Lines, " "), "permanently") {
		t.Fatalf("loss disclosure %#v", p)
	}
	before := git("rev-parse", "refs/heads/work")
	threadTestWrite(t, linked, "extra", "another-version\n")
	if err := h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed); err == nil || len(evs.body) != 0 {
		t.Fatalf("stale preview accepted: %v", err)
	}
	// Reading a new inventory after the working file changed requires the scanner's current revision too.
	scan, err = ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
	if err != nil {
		t.Fatal(err)
	}
	current := threadTestFindings(scan)["worktree:feature"]
	if _, err := store.Change(ctx, v.Thread.Id, RecordSourceObserved, func(t *Thread) error { t.Where = current.Where; return nil }); err != nil {
		t.Fatal(err)
	}
	p, err = h.PreviewThread(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(linked); !errors.Is(err, fs.ErrNotExist) || evs.reads < 2 || git("rev-parse", "refs/heads/work") != before {
		t.Fatal("unexpected removal scope or no read-back")
	}
	if len(evs.body) == 0 || bytes.Contains(evs.body, []byte("private")) || strings.Contains(evs.path, "feature") {
		t.Fatal("clear archive")
	}
	drops := h.threads.work.drops
	journal, err := drops.journals()
	if err != nil || len(journal) != 1 {
		t.Fatalf("receipt %v %v", journal, err)
	}
	opened, err := journal[0].Receipt.read(ctx, evs.resolve, store.Now(), store.Settings().ArchiveByteCount)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := readThreadDropSnapshot(opened, v.Thread)
	if err != nil {
		t.Fatal(err)
	}
	for _, obj := range snapshot.Objects {
		if bytes.Contains(obj.Data, []byte("ignored-private")) {
			t.Fatal("ignored contents retained")
		}
	}
	clock := drops.clock.(*harnessTestClock)
	clock.Advance(10 * 24 * time.Hour)
	c.Verb = ThreadRestore
	evs.corrupt = true
	if _, err := h.PreviewThread(ctx, c); err == nil {
		t.Fatal("tampered archive accepted")
	}
	evs.corrupt = false
	p, err = h.PreviewThread(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("existing worktree overwritten")
	}
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if text := threadTestGit(t, linked, "show", ":file"); strings.TrimSpace(text) != "staged" {
		t.Fatalf("index %q", text)
	}
	for name, want := range map[string]string{"file": "unstaged-private\n", "extra": "another-version\n"} {
		if body, err := os.ReadFile(filepath.Join(linked, name)); err != nil || string(body) != want {
			t.Fatalf("%s: %q %v", name, body, err)
		}
	}
	if _, err := os.Stat(filepath.Join(linked, "build.cache")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("ignored content restored")
	}
	clock.Advance(20 * 24 * time.Hour)
	evs.offline = true
	if err := drops.cleanup(ctx); err == nil {
		t.Fatal("offline expiry reported success")
	}
	held, err := drops.journals()
	if err != nil || len(held) != 1 || len(held[0].Receipt.Key) != 0 {
		t.Fatal("expired local key remains")
	}
	evs.offline = false
	if err := drops.cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if held, err = drops.journals(); err != nil || len(held) != 0 || len(evs.proofs) != 1 || len(evs.body) != 0 {
		t.Fatal("incomplete erase")
	}
}

// The scanner files an attached session's work in a repository whose folder nobody added, and the person drops it there.
// A repository inside the session's, another beside it, and one a .git file only claims to be a worktree of are not the
// session's.
func TestThreadDropOfASessionsWork(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	added, repo, beside, linked, forged := filepath.Join(root, "added"), filepath.Join(root, "repo"), filepath.Join(root, "beside"),
		filepath.Join(root, "linked"), filepath.Join(root, "forged")
	inside := filepath.Join(repo, "inside")
	for _, directory := range []string{added, forged} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, repository := range []string{repo, inside, beside} {
		threadTestGit(t, root, "init", "-q", "-b", "main", repository)
		threadTestWrite(t, repository, "file", "initial\n")
		threadTestGit(t, repository, "add", "file")
		threadTestGit(t, repository, "commit", "-q", "-m", "Initial")
		for _, branch := range []string{"spike", "other"} {
			threadTestGit(t, repository, "checkout", "-qb", branch, "main")
			threadTestWrite(t, repository, "file", branch+"\n")
			threadTestGit(t, repository, "commit", "-qam", branch)
		}
		threadTestGit(t, repository, "checkout", "-q", "main")
	}
	threadTestGit(t, repo, "worktree", "add", "-qb", "work", linked)
	threadTestWrite(t, forged, ".git", "gitdir: "+filepath.Join(repo, ".git", "worktrees", "linked")+"\n")
	for _, test := range []struct {
		folder     string
		repository string
		branch     string
		dropped    bool
	}{
		{folder: repo, repository: repo, branch: "spike", dropped: true},
		{folder: linked, repository: repo, branch: "other", dropped: true},
		{folder: forged, repository: repo, branch: "work"},
		{folder: repo, repository: inside, branch: "spike"},
		{folder: repo, repository: beside, branch: "spike"},
	} {
		h, store, _ := threadDropFixture(t, added)
		oid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(threadTestGit(t, test.repository, "rev-parse", test.branch))))
		if err != nil {
			t.Fatal(err)
		}
		v := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: test.branch,
			Source: ThreadSource{Kind: ThreadSourceSession, Harness: "claude", Session: "s1", Folder: test.folder},
			Where:  ThreadWhere{Repository: test.repository, Branch: test.branch, Oid: &oid}})
		choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(v.Thread.Id)}
		preview, err := h.PreviewThread(t.Context(), choice)
		if !test.dropped {
			if !errors.Is(err, ErrThreadFolderUnwatched) {
				t.Fatalf("a session in %s may drop work of %s: %+v %v", test.folder, test.repository, preview, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("a session's own branch %s from %s: %v", test.branch, test.folder, err)
		}
		if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if held := strings.TrimSpace(threadTestGit(t, test.repository, "branch", "--list", test.branch)); held != "" {
			t.Fatalf("the dropped branch still stands: %q", held)
		}
	}
}

// What a run of the person's filed is dropped as any other work of its folder, only in one they added. Of a folder that is
// no longer there the thread alone is dropped, and its Restore brings back nothing else.
func TestThreadDropOfARunsWork(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	added := filepath.Join(root, "added")
	if err := os.Mkdir(added, 0o700); err != nil {
		t.Fatal(err)
	}
	inside, beside, gone := filepath.Join(added, "repo"), filepath.Join(root, "beside"), filepath.Join(root, "gone")
	for _, repository := range []string{inside, beside} {
		threadTestGit(t, root, "init", "-q", "-b", "main", repository)
		threadTestWrite(t, repository, "file", "initial\n")
		threadTestGit(t, repository, "add", "file")
		threadTestGit(t, repository, "commit", "-q", "-m", "Initial")
		threadTestGit(t, repository, "checkout", "-qb", "spike")
		threadTestWrite(t, repository, "file", "spike\n")
		threadTestGit(t, repository, "commit", "-qam", "spike")
		threadTestGit(t, repository, "checkout", "-q", "main")
	}
	for _, test := range []struct {
		repository string
		refused    error
		archived   bool
		line       string
	}{
		{repository: inside, archived: true, line: "Branch spike"},
		{repository: beside, refused: ErrThreadFolderUnwatched},
		{repository: gone, line: "Drop only this thread. " + gone + " is no longer on this device, so nothing is removed. Restore the thread within 30 days."},
	} {
		h, store, evs := threadDropFixture(t, added)
		from := test.repository
		if from == gone {
			from = beside
		}
		oid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(threadTestGit(t, from, "rev-parse", "spike"))))
		if err != nil {
			t.Fatal(err)
		}
		run, agent := NewId(), NewId()
		v := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "spike",
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, Harness: "ur"},
			Where:  ThreadWhere{Repository: test.repository, Branch: "spike", Oid: &oid}})
		choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(v.Thread.Id)}
		preview, err := h.PreviewThread(t.Context(), choice)
		if !errors.Is(err, test.refused) {
			t.Fatalf("%s: %+v, %v", test.repository, preview, err)
		}
		if test.refused != nil {
			continue
		}
		if !slices.Contains(preview.Lines, test.line) {
			t.Errorf("%s: the sheet says %q", test.repository, preview.Lines)
		}
		if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if dropped, err := store.Get(t.Context(), v.Thread.Id); err != nil || dropped.Thread.State != ThreadStateDropped || (0 < len(evs.body)) != test.archived {
			t.Fatalf("%s: dropped as %+v with an archive of %d bytes, %v", test.repository, dropped, len(evs.body), err)
		}
		choice.Verb = ThreadRestore
		if preview, err = h.PreviewThread(t.Context(), choice); err != nil {
			t.Fatal(err)
		}
		if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if restored, err := store.Get(t.Context(), v.Thread.Id); err != nil || restored.Thread.State != ThreadStateOpen {
			t.Errorf("%s: restored as %+v, %v", test.repository, restored, err)
		}
	}
}

func TestThreadFinishConflictAndExactBranchDrop(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	git := func(args ...string) string { return strings.TrimSpace(threadTestGit(t, repo, args...)) }
	commit := func(text string) {
		threadTestWrite(t, repo, "file", text+"\n")
		git("add", "file")
		git("commit", "-q", "-m", text)
	}
	commit("initial")
	git("checkout", "-qb", "spike")
	commit("shared")
	git("branch", "also-holds-it")
	commit("unique")
	tip := git("rev-parse", "HEAD")
	shared := git("rev-parse", "also-holds-it")
	git("checkout", "-q", "main")
	commit("conflicting")
	h, store, evs := threadDropFixture(t, root)
	ctx := t.Context()
	oid, err := evsGitOidDecodeHex([]byte(tip))
	if err != nil {
		t.Fatal(err)
	}
	v := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "Spike", Source: ThreadSource{Kind: ThreadSourceFolder, Folder: root},
		Where: ThreadWhere{Repository: repo, Branch: "spike", Oid: &oid}})
	before := git("count-objects", "-v")
	location := &ThreadFinishLocation{Run: NewId(), Checkout: repo, Where: "My laptop", Remote: "origin", Destination: "git.example/app", Target: "main", Checks: []string{"tests"}}
	step, err := ThreadInspectFinish(ctx, v, location, "", nil)
	if err != nil || !step.Update || !step.Conflict || step.Practice != "" || git("count-objects", "-v") != before || git("status", "--porcelain") != "" {
		t.Fatalf("read only conflict %+v %v", step, err)
	}
	location.CanOpenPull = true
	if step, err = ThreadInspectFinish(ctx, v, location, "", nil); err != nil || step.Practice != ThreadFinishPull {
		t.Fatalf("unknown practice %+v %v", step, err)
	}
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(v.Thread.Id)}
	sheet, err := h.PreviewThread(ctx, choice)
	if err != nil || !slices.Equal(sheet.Loss.Commits, []string{tip}) {
		t.Fatalf("unique commits %+v %v", sheet, err)
	}
	evs.corrupt = true
	if err := h.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed); err == nil || git("rev-parse", "spike") != tip {
		t.Fatalf("unverified archive authorized deletion: %v", err)
	}
	evs.corrupt = false
	prior := h.threads.work.drops
	if err := prior.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := prior.cleanup(ctx); err != nil || len(evs.proofs) != 1 || git("rev-parse", "spike") != tip {
		t.Fatalf("recovered unfinished upload %v", err)
	}
	if _, err := h.PreviewThread(ctx, choice); err != nil {
		t.Fatal(err)
	}
	// Use a different test vault for the final Drop. The failed operation must not run again.
	h, store, evs = threadDropFixture(t, root)
	v = threadActionFixture(t, store, v.Thread)
	choice.Id = threadReviewId(v.Thread.Id)
	apply := func() {
		t.Helper()
		p, err := h.PreviewThread(ctx, choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.ApplyThread(ctx, choice, p.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	if git("branch", "--list", "spike") != "" || git("rev-parse", "also-holds-it") != shared {
		t.Fatal("wrong branch removed")
	}
	held := h.threads.work.drops
	backup, err := held.journals()
	if err != nil || len(backup) != 1 {
		t.Fatal("missing backup")
	}
	journal := backup[0]
	deadline := journal.Receipt.UntilMillis
	journal.DroppedRevision = Id{}
	journal.Phase = "removed"
	if err := held.save(journal); err != nil {
		t.Fatal(err)
	}
	holder := evs.place.Holder
	evs.place.Holder = NewId()
	if err := held.reconcile(ctx); err == nil {
		t.Fatal("different holder recovered receipt")
	}
	evs.place.Holder = holder
	if err := held.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := held.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	current, err := held.journals()
	if err != nil || len(current) != 1 || current[0].Phase != "dropped" || current[0].Receipt.UntilMillis != deadline {
		t.Fatal("deadline changed on restart")
	}
	choice.Verb = ThreadRestore
	apply()
	current[0].Phase = "reopening"
	if err := held.save(current[0]); err != nil {
		t.Fatal(err)
	}
	if err := held.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := held.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if git("rev-parse", "spike") != tip {
		t.Fatal("restored branch points elsewhere")
	}
}

func TestThreadDropWaitsForOriginalHolder(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, store, evs := threadDropFixture(t, root)
	holder := NewId()
	v := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "Remote work", Source: ThreadSource{Kind: ThreadSourceFolder, SidecarId: &holder, Folder: root},
		Where: ThreadWhere{Repository: root, Branch: "other"}})
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(v.Thread.Id)}
	p, err := h.PreviewThread(t.Context(), choice)
	if err != nil || !strings.Contains(strings.Join(p.Lines, " "), "Drop waits for") {
		t.Fatalf("waiting preview %v %v", p, err)
	}
	if err := h.ApplyThread(t.Context(), choice, p.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	current, err := store.Get(t.Context(), v.Thread.Id)
	if err != nil || !current.Thread.State.Counted() || !strings.HasPrefix(current.Thread.Next, "Drop waits for ") || evs.reads > 0 || len(evs.body) != 0 {
		t.Fatal("request carried out by the wrong device")
	}
}

func TestThreadFirstBacklogVerifiesEveryArchiveBeforeDroppingAny(t *testing.T) {
	ctx := t.Context()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, store, evs := threadDropFixture(t, root)
	local := h.threads.work.drops.local
	h.threads.reminders.local = local
	old := map[string]bool{}
	for _, name := range []string{"app", "web"} {
		repo := filepath.Join(root, name)
		threadTestGit(t, root, "init", "-q", "-b", "main", repo)
		git := func(args ...string) string { return strings.TrimSpace(threadTestGit(t, repo, args...)) }
		threadTestWrite(t, repo, "file", "initial\n")
		git("add", "file")
		git("commit", "-qm", "initial")
		git("checkout", "-qb", "spike")
		threadTestWrite(t, repo, "file", "unique\n")
		git("commit", "-qam", "pending")
		tip, err := evsGitOidDecodeHex([]byte(git("rev-parse", "HEAD")))
		if err != nil {
			t.Fatal(err)
		}
		git("checkout", "-q", "main")
		row := &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: name, Source: ThreadSource{Kind: ThreadSourceFolder, Folder: root},
			Where: ThreadWhere{Repository: repo, Branch: "spike", Oid: &tip}}
		threadActionFixture(t, store, row)
		result := &ThreadScanResult{Findings: []*Thread{row}, commitTimes: map[EvsGitOid]int64{tip: store.Now().Add(-48 * time.Hour).Unix()}}
		result.backlog(store.Now(), map[string]bool{}, old)
	}
	if err := (threadBacklogs{root: old}).save(local); err != nil {
		t.Fatal(err)
	}
	review, err := h.ThreadReview(ctx)
	if err != nil || len(review.Groups) != 1 || review.Groups[0].Backlog != root || review.Groups[0].Name != "2 found from before today" {
		t.Fatalf("backlog %v %v", review, err)
	}
	choice := &ThreadChoice{Verb: ThreadDrop, Backlog: root}
	sheet, err := h.PreviewThread(ctx, choice)
	if err != nil || len(sheet.Members) != 2 || sheet.Digest == "" {
		t.Fatalf("group preview %v %v", sheet, err)
	}
	// The fixture accepts one immutable path. Its second write must fail before either removal.
	if err := h.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed); err == nil || evs.reads == 0 {
		t.Fatal("second archive was not required")
	}
	for _, name := range []string{"app", "web"} {
		if strings.TrimSpace(threadTestGit(t, filepath.Join(root, name), "branch", "--list", "spike")) == "" {
			t.Fatal("removed before complete group archive")
		}
	}
}

// Inspect the reflog order and index with stock Git. A Drop of either must preserve the other.
func TestThreadDropStashAndWorkingChanges(t *testing.T) {
	checkThreadDropStashAndWorkingChanges(t, ThreadWhatStash)
}

// Discarding working changes must preserve existing stashes.
func TestThreadDropWorkingChangesKeepsStashes(t *testing.T) {
	checkThreadDropStashAndWorkingChanges(t, ThreadWhatUncommitted)
}

// Verify that each discard action affects only the selected changes.
func checkThreadDropStashAndWorkingChanges(t *testing.T, kind ThreadWhat) {
	t.Helper()
	ctx := t.Context()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	git := func(args ...string) string { return threadTestGit(t, repo, args...) }
	threadTestWrite(t, repo, ".gitignore", "build.cache\n")
	threadTestWrite(t, repo, "file", "initial\n")
	git("add", ".")
	git("commit", "-q", "-m", "Initial")
	base := git("rev-parse", "HEAD")
	for _, name := range []string{"first", "middle", "last"} {
		threadTestWrite(t, repo, "file", name+"\n")
		git("stash", "push", "-qm", name)
	}
	stashes := git("stash", "list", "--format=%H")
	middle := strings.TrimSpace(git("rev-parse", "stash@{1}"))
	threadTestWrite(t, repo, "file", "staged\n")
	git("add", "file")
	threadTestWrite(t, repo, "file", "unstaged\n")
	threadTestWrite(t, repo, "extra", "untracked\n")
	threadTestWrite(t, repo, "build.cache", "ignored\n")
	before := git("status", "--porcelain")
	h, store, _ := threadDropFixture(t, root)
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
	if err != nil || scan.Unverified != nil {
		t.Fatalf("scan %v %v", scan, err)
	}
	var row *Thread
	for _, finding := range scan.Findings {
		if finding.What == kind && (kind != ThreadWhatStash || finding.Where.Oid.String() == middle) {
			row = finding
		}
	}
	if row == nil {
		t.Fatal("missing thread")
	}
	row.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	v := threadActionFixture(t, store, row)
	choice := &ThreadChoice{Id: threadReviewId(v.Thread.Id), Verb: ThreadDrop}
	apply := func() {
		t.Helper()
		p, err := h.PreviewThread(ctx, choice)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Loss.Stashes) != 3 {
			t.Fatalf("stash refs %#v", p.Loss)
		}
		if err := h.ApplyThread(ctx, choice, p.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	remaining := git("stash", "list", "--format=%H")
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repo, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if kind == ThreadWhatStash {
		if remaining != strings.Replace(stashes, middle+"\n", "", 1) || git("status", "--porcelain") != before || read("extra") != "untracked\n" {
			t.Fatal("wrong stash or checkout changed")
		}
	} else {
		if remaining != stashes || git("status", "--porcelain") != "" || read("file") != "initial\n" {
			t.Fatal("wrong working tree or stashes changed")
		}
		threadTestWrite(t, repo, "extra", "late edit\n")
		choice.Verb = ThreadRestore
		if _, err := h.PreviewThread(ctx, choice); err == nil {
			t.Fatal("restoration would overwrite a later edit")
		}
		if err := os.Remove(filepath.Join(repo, "extra")); err != nil {
			t.Fatal(err)
		}
	}
	choice.Verb = ThreadRestore
	apply()
	if git("rev-parse", "HEAD") != base || git("stash", "list", "--format=%H") != stashes || git("show", ":file") != "staged\n" ||
		git("status", "--porcelain") != before || read("file") != "unstaged\n" || read("extra") != "untracked\n" || read("build.cache") != "ignored\n" {
		t.Fatal("restoration did not return the original index, files and stash order")
	}
}

// The build files a worktree ignores may be gigabytes, so a Drop tells each by which file it is and by its last change,
// without its content: one that nobody may read goes, two names of one file go, and a write of the same size with its
// time put back still takes the person's yes back.
func TestThreadDropLeavesIgnoredFilesUnread(t *testing.T) {
	ctx := t.Context()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, linked := filepath.Join(root, "repo"), filepath.Join(root, "feature")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	threadTestWrite(t, repo, ".gitignore", "*.cache\n")
	threadTestWrite(t, repo, "file", "initial\n")
	threadTestGit(t, repo, "add", ".")
	threadTestGit(t, repo, "commit", "-q", "-m", "Initial")
	threadTestGit(t, repo, "worktree", "add", "-qb", "work", linked)
	threadTestWrite(t, linked, "extra", "untracked\n")
	threadTestWrite(t, linked, "closed.cache", "closed\n")
	threadTestWrite(t, linked, "first.cache", "1234\n")
	if err := os.Chmod(filepath.Join(linked, "closed.cache"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(linked, "first.cache"), filepath.Join(linked, "second.cache")); err != nil {
		t.Fatal(err)
	}
	h, store, _ := threadDropFixture(t, root)
	found := func() *Thread {
		t.Helper()
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
		if err != nil || scan.Unverified != nil {
			t.Fatalf("scan %v %v", err, scan)
		}
		row := threadTestFindings(scan)["worktree:feature"]
		if row == nil {
			t.Fatal("linked tree missing")
		}
		return row
	}
	row := found()
	row.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	v := threadActionFixture(t, store, row)
	choice := &ThreadChoice{Id: threadReviewId(v.Thread.Id), Verb: ThreadDrop}
	review := func() *ThreadPreview {
		t.Helper()
		p, err := h.PreviewThread(ctx, choice)
		if err != nil {
			t.Fatal(err)
		}
		sizes := map[string]int64{}
		for _, file := range p.Loss.Files {
			if file.State == threadDropIgnoredState {
				sizes[file.Name] = file.Size
			}
		}
		if len(sizes) != 3 || sizes["closed.cache"] != 7 || sizes["first.cache"] != 5 || sizes["second.cache"] != 5 {
			t.Fatalf("the review names the ignored files %v", sizes)
		}
		return p
	}
	before := review()

	name := filepath.Join(linked, "first.cache")
	stood, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	_, was, _ := threadDropChangeOf(stood, nil)
	// a disk counts its times in ticks, so the write is made again until it is in a later one
	for deadline := time.Now().Add(5 * time.Second); ; runtime.Gosched() {
		threadTestWrite(t, linked, "first.cache", "4321\n")
		if err := os.Chtimes(name, stood.ModTime(), stood.ModTime()); err != nil {
			t.Fatal(err)
		}
		stands, err := os.Lstat(name)
		if err != nil || stands.Size() != stood.Size() || !stands.ModTime().Equal(stood.ModTime()) {
			t.Fatalf("the write shows: %v, %v", stands, err)
		}
		if _, is, known := threadDropChangeOf(stands, nil); known && is != was {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("this disk doesn't say when a file last changed")
		}
	}
	if err := h.ApplyThread(ctx, choice, before.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("an ignored file written since the review went on that review's yes")
	}
	if content, err := os.ReadFile(name); err != nil || string(content) != "4321\n" {
		t.Fatalf("the refused Drop left %q, %v", content, err)
	}

	current := found()
	if _, err := store.Change(ctx, v.Thread.Id, RecordSourceObserved, func(t *Thread) error { t.Where = current.Where; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, review().Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(linked); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the worktree stands: %v", err)
	}
}

// A worktree a person committed in holds the message git kept of that commit. Drop takes it into the archive, and
// Restore puts it back beside the rest.
func TestThreadDropOfAWorktreeSomeoneCommittedIn(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, linked := filepath.Join(root, "repo"), filepath.Join(root, "feature")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	threadTestGit(t, repo, "commit", "-q", "--allow-empty", "-m", "Initial")
	threadTestGit(t, repo, "worktree", "add", "-qb", "feature", linked)
	threadTestWrite(t, linked, "notes", "committed\n")
	threadTestGit(t, linked, "add", ".")
	threadTestGit(t, linked, "commit", "-q", "-m", "Write the notes")
	threadTestWrite(t, linked, "notes", "committed, and changed\n")
	h, store, _ := threadDropFixture(t, root)
	scan, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: repo})
	if err != nil {
		t.Fatal(err)
	}
	finding := threadTestFindings(scan)["worktree:feature"]
	if finding == nil {
		t.Fatalf("the scan found %+v", scan.Findings)
	}
	finding.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	filed := threadActionFixture(t, store, finding)
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id)}
	for _, verb := range []string{ThreadDrop, ThreadRestore} {
		choice.Verb = verb
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		if _, err := os.Stat(linked); errors.Is(err, fs.ErrNotExist) != (verb == ThreadDrop) {
			t.Fatalf("after %s the worktree reads %v", verb, err)
		}
	}
	if status := threadTestGit(t, linked, "status", "--porcelain"); status != " M notes\n" {
		t.Errorf("the restored worktree's status is %q", status)
	}
	if message, err := os.ReadFile(filepath.Join(repo, ".git", "worktrees", "feature", "COMMIT_EDITMSG")); err != nil || string(message) != "Write the notes\n" {
		t.Errorf("the restored worktree's last message is %q, %v", message, err)
	}
}

// A device that did not make its person's vault becomes its admin before the archive it will have to erase is written.
// Where it cannot, the Drop writes nothing and removes nothing.
func TestThreadDropJoinsTheVaultsAdminsBeforeItsArchive(t *testing.T) {
	ctx := t.Context()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	threadTestWrite(t, repo, "file", "initial\n")
	threadTestGit(t, repo, "add", ".")
	threadTestGit(t, repo, "commit", "-q", "-m", "Initial")
	threadTestWrite(t, repo, "file", "stashed\n")
	threadTestGit(t, repo, "stash", "push", "-qm", "fixture")
	h, store, evs := threadDropFixture(t, root)
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
	if err != nil || scan.Unverified != nil {
		t.Fatalf("scan %v %v", scan, err)
	}
	row := threadTestFindings(scan)["stash:"]
	row.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	choice := &ThreadChoice{Id: threadReviewId(threadActionFixture(t, store, row).Thread.Id), Verb: ThreadDrop}
	refused := errors.New("no admin row")
	asked, written := 0, 0
	h.threads.work.drops.admin = func(context.Context) error {
		asked++
		written = max(written, len(evs.history))
		if asked == 1 {
			return refused
		}
		return nil
	}
	preview, err := h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); !errors.Is(err, refused) || len(evs.history) != 0 ||
		threadTestGit(t, repo, "stash", "list") == "" {
		t.Fatalf("a refused admin row left %d versions of an archive: %v", len(evs.history), err)
	}
	if preview, err = h.PreviewThread(ctx, choice); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if asked != 2 || written != 0 || len(evs.history) != 1 || threadTestGit(t, repo, "stash", "list") != "" {
		t.Fatalf("asked %d times, after %d versions, and the archive has %d", asked, written, len(evs.history))
	}
}
