//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Evidence and refusal cases for the end check and the scanner.
package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A refreshed remote holds an unpushed tip under a different name. A closed pull request
// is still counted until the person confirms, while a host-verified merge closes only its work.
func TestThreadScanRemoteHeadsAndPullEvidence(t *testing.T) {
	fixture := newThreadTestFixture(t)
	local, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: fixture.work})
	if err != nil || local.Unverified != nil {
		t.Fatalf("fixture: %+v %v", local, err)
	}
	snapshot := &ThreadRemoteSnapshot{DefaultBranch: "main",
		Heads:        map[string]EvsGitOid{"main": local.Branches["main"], "other": local.Branches["unpushed"], "pushed-unmerged": local.Branches["pushed-unmerged"]},
		PullRequests: []ThreadPullRequest{{Id: "#12", Branch: "pushed-unmerged", Tip: local.Branches["pushed-unmerged"], WaitsOn: ThreadWaitsOnReviewer}}}
	store, _ := newThreadTestStore(nil)
	reconcile := func() *ThreadReconcileResult {
		scan, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: fixture.work, Remote: snapshot})
		if err != nil || scan.Unverified != nil {
			t.Fatalf("connected scan: %+v %v", scan, err)
		}
		got, err := ThreadReconcile(t.Context(), &ThreadReconcileArgs{Store: store, Scan: scan, Source: ThreadSource{Kind: ThreadSourceFolder, Folder: fixture.work}})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	foundPull, foundPush := false, false
	for _, item := range reconcile().Filed {
		thread := item.Version.Thread
		if thread.Where.Branch == "other" {
			t.Fatal("shared branch was attributed to the member")
		}
		if thread.What == ThreadWhatPullRequest {
			foundPull = thread.Where.PullRequest == "#12" && thread.WaitsOn == ThreadWaitsOnReviewer
		}
		if thread.Where.Branch == "unpushed" {
			foundPush = thread.What == ThreadWhatUnmerged && thread.Where.RefsReadMillis == 0
		}
	}
	if !foundPull || !foundPush {
		t.Fatalf("pull=%v pushed=%v", foundPull, foundPush)
	}
	snapshot.PullRequests[0].Closed = true
	snapshot.PullRequests[0].By = ThreadCloserSomeoneElse
	snapshot.PullRequests[0].Who = "another reviewer"
	snapshot.PullRequests = append(snapshot.PullRequests, ThreadPullRequest{Id: "#13", Branch: "unpushed", Tip: local.Branches["unpushed"], Merged: true})
	changed := reconcile()
	if len(changed.Closed) != 1 || changed.Closed[0].Thread.Close.Evidence != ThreadEvidenceMergedPullRequest || changed.Closed[0].Thread.Where.Branch != "unpushed" {
		t.Fatalf("merged: %+v", changed.Closed)
	}
	if len(changed.Gone) != 1 || changed.Gone[0].Thread.Close.Who != "another reviewer" || !changed.Gone[0].Thread.State.Counted() {
		t.Fatalf("gone: %+v", changed.Gone)
	}
}

// Each observer may synchronously read back or update a filing without acquiring a held write lock.
func TestThreadStoreListenersRunOutsideTheWriter(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	calls := 0
	unlisten := store.AddListener(func(version *ThreadVersion) {
		calls++
		if !store.writeLock.TryLock() {
			t.Fatal("listener called under the write lock")
		}
		store.writeLock.Unlock()
		version.Thread.Title = "listener edit"
	})
	defer unlisten()
	held, err := store.File(t.Context(), &ThreadFileArgs{Thread: &Thread{Title: "original", What: ThreadWhatProse, Kind: ThreadKindQuestion}})
	if err != nil || calls != 1 || held.Version.Thread.Title != "original" {
		t.Fatalf("file: %+v %v", held, err)
	}
	if _, err := store.Close(t.Context(), held.Version.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceAnswer}, RecordSourceObserved); err != nil || calls != 2 {
		t.Fatalf("close: %v, %d callbacks", err, calls)
	}
}

// A repository that cannot be saved must not be silently removed when the agent closes.
func TestThreadWorkspaceRefusalKeepsTheOnlyCopy(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	path := filepath.Join(world.clone, "new-work.txt")
	if err := os.WriteFile(path, []byte("only copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	world.agent.Close()
	for _, ended := range []string{"agent", "Harness"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != "only copy" {
			t.Fatalf("unsent workspace after its %s closed %q: %v", ended, got, err)
		}
		world.world.harness.Close()
	}
}

// The device's saves of the folders this world's runs left (harness_kept_folder.go).
func (self *harnessThreadTestWorld) keptSaves(t *testing.T) *testHarnessKept {
	return &testHarnessKept{testHarnessGitDevice: &testHarnessGitDevice{t: t, world: self.world}}
}

// A workspace that could not be saved at its run's end, as while the store is out of reach, is tried again until it can
// be, then removed.
func TestThreadWorkspaceSavedOnceTheStoreAnswers(t *testing.T) {
	world := newHarnessThreadTestWorldOn(t, true, newTestHarnessStarts(t).args())
	folder := world.agent.(*harnessAgent).workspace.HostPath()
	world.agent.Close()
	if _, err := os.Stat(world.clone); err != nil {
		t.Fatalf("the unsaved workspace: %v", err)
	}
	// its work reaches the remote, so the next attempt finds nothing unsaved
	threadTestGit(t, world.clone, "checkout", "-q", "main")
	threadTestGit(t, world.clone, "merge", "-q", "--ff-only", "fix-cache")
	threadTestGit(t, world.clone, "push", "-q", "origin", "main", "fix-cache")
	world.keptSaves(t).await(nil)
	if _, err := os.Stat(folder); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the saved workspace still stands: %v", err)
	}
}

// The files of a run that its host's stop cut off stay for the run, which goes on in them, whether its work was saved or
// not. A run that its person closed leaves none once its work is saved.
func TestThreadWorkspaceStaysForARunTakenUpAgain(t *testing.T) {
	for _, each := range []struct {
		saved bool
		// the registry of open runs names the workspace, so the run is taken up again in it
		recorded bool
		stands   bool
	}{{saved: true, recorded: true, stands: true}, {saved: false, recorded: true, stands: true}, {saved: true}} {
		world := newHarnessThreadTestWorld(t, true)
		native := world.agent.(*harnessAgent)
		native.workspaceRecorded.Store(each.recorded)
		if each.saved {
			threadTestGit(t, world.clone, "checkout", "-q", "main")
			threadTestGit(t, world.clone, "merge", "-q", "--ff-only", "fix-cache")
			threadTestGit(t, world.clone, "push", "-q", "origin", "main", "fix-cache")
		}
		world.world.harness.Close()
		got, err := os.ReadFile(filepath.Join(world.clone, "cache.txt"))
		if each.stands && (err != nil || string(got) != "fixed\n") || !each.stands && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("saved %v, recorded %v: the file after its host stopped: %q, %v", each.saved, each.recorded, got, err)
		}
		if kept := &world.world.harness.kept; kept.cancel != nil || !kept.closed {
			t.Fatal("a stopped Harness tries to save the work again")
		}
	}
}

// Work that no attempt can save, a stash, stays where it is and is not tried again.
func TestThreadWorkspaceWithAStashIsNotTriedAgain(t *testing.T) {
	world := newHarnessThreadTestWorldOn(t, true, newTestHarnessStarts(t).args())
	folder := filepath.Base(world.agent.(*harnessAgent).workspace.HostPath())
	threadTestWrite(t, world.clone, "cache.txt", "stashed\n")
	threadTestGit(t, world.clone, "stash", "-q")
	world.agent.Close()
	world.keptSaves(t).await(nil)
	if _, err := os.Stat(world.clone); err != nil {
		t.Fatalf("the workspace that holds a stash: %v", err)
	}
	if !world.world.harness.kept.stuck(folder) {
		t.Fatal("the Harness tries to save the stash again")
	}
}

// The optional asks retain the existing plan format and reject overlong or ambiguous claims.
func TestThreadIntentAsksBounds(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	for _, list := range []string{`[{"text":""}]`, `[{"text":"One"},{"text":"one"}]`, `[{"text":"One","answered":" "}]`, `[{"text":"` + strings.Repeat("a", 201) + `"}]`, `[{"text":"One","filed":true}]`, "null"} {
		if _, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(`{"goal":"Review","asks":`+list+`}`), settings); !errors.Is(err, ErrAgentToolArguments) {
			t.Errorf("%s: %v", list, err)
		}
	}
}

// Problem reports group by the program and what was broken. Each run contributes at most once,
// and a subsequent success or a model's answer never closes the group.
func TestThreadProblemReportsGroupByProgramAndWhat(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	first, second := NewId(), NewId()
	file := func(run Id, program string, title string) *ThreadVersion {
		clock.Advance(time.Second)
		thread := &Thread{Kind: ThreadKindProblem, Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run}, Title: title, Why: "The tool is absent.", Where: ThreadWhere{Message: program}}
		filed, err := store.File(t.Context(), &ThreadFileArgs{Thread: thread, Agent: true})
		if err != nil {
			t.Fatal(err)
		}
		return filed.Version
	}
	original := file(first, "daily", "Tests cannot run")
	filed := file(second, "daily", "tests  CANNOT run")
	again := file(second, "daily", "tests cannot run")
	other := file(first, "other", "Tests cannot run")
	if original.Thread.Id != filed.Thread.Id || filed.Thread.Id != again.Thread.Id || other.Thread.Id == original.Thread.Id {
		t.Fatal("reports split or crossed program boundaries")
	}
	held, err := store.Get(t.Context(), filed.Thread.Id)
	if err != nil || held.Thread.Where.Count != 2 || !slices.Equal(held.ProblemRunIds, []Id{second, first}) {
		t.Fatalf("reports: %+v %v", held, err)
	}
	if _, err := store.Close(t.Context(), held.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserAgent, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceFinished}, RecordSourceObserved); !errors.Is(err, ErrThreadInvalid) {
		t.Fatalf("agent closed a problem: %v", err)
	}
	if _, err := store.Close(t.Context(), held.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, AtMillis: clock.Now().UnixMilli(), Evidence: ThreadEvidenceFinished}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
}

// QD-1960 keeps drafts as work. Two documents at the same path remain distinct, and the
// record cannot become a side channel for an agent report or for the edited bytes.
func TestThreadEditorDraftIsWorkKeyedByDocumentId(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	draft := &Thread{Id: NewId(), Kind: ThreadKindWork, What: ThreadWhatEditorDraft, Title: "Draft of notes/123.md", Where: ThreadWhere{Paths: []string{"notes/123.md"}}}
	for _, id := range []Id{draft.Id, NewId()} {
		row := draft.Clone()
		row.Id = id
		filed, err := store.File(t.Context(), &ThreadFileArgs{Thread: row, Source: RecordSourceApprover})
		if err != nil || !filed.Opened || filed.Version.Thread.Id != id {
			t.Fatalf("new draft: %+v %v", filed, err)
		}
		view := harnessThreadViewOf(filed.Version)
		if view.Kind != "work" || view.What != "editor draft" || !slices.Equal(view.Paths, row.Where.Paths) {
			t.Fatalf("view: %+v", view)
		}
		decoded, _, err := threadFromBody(threadBodyOf(filed.Version.Thread, nil), store.Settings())
		if err != nil || decoded.Id != id || decoded.What != ThreadWhatEditorDraft || decoded.Kind != ThreadKindWork {
			t.Fatalf("round trip: %+v %v", decoded, err)
		}
		again, err := store.File(t.Context(), &ThreadFileArgs{Thread: row})
		if err != nil || again.Opened || again.Version.Thread.Id != id {
			t.Fatalf("repeat: %+v %v", again, err)
		}
	}
	for name, change := range map[string]func(*ThreadFileArgs){
		"reserved kind": func(a *ThreadFileArgs) { a.Thread.Kind = ThreadKindDraft; a.Thread.What = 0 },
		"wrong kind":    func(a *ThreadFileArgs) { a.Thread.Kind = ThreadKindQuestion },
		"no id":         func(a *ThreadFileArgs) { a.Thread.Id = Id{} },
		"agent":         func(a *ThreadFileArgs) { a.Agent = true },
		"agent report":  func(a *ThreadFileArgs) { a.Thread.Why = "draft bytes" },
		"message":       func(a *ThreadFileArgs) { a.Thread.Where.Message = "draft bytes" },
		"no target":     func(a *ThreadFileArgs) { a.Thread.Where.Paths = nil },
	} {
		args := &ThreadFileArgs{Thread: draft.Clone()}
		// Rejected input cannot be hidden by a matching existing draft.
		change(args)
		if _, err := store.File(t.Context(), args); !errors.Is(err, ErrThreadInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 2 {
		t.Fatalf("two drafts: %+v %v", versions, err)
	}
}
