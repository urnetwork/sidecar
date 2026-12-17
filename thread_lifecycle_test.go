//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Evidence and refusal cases for the end check and the scanner.
package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if got, err := os.ReadFile(path); err != nil || string(got) != "only copy" {
		t.Fatalf("unsent workspace %q: %v", got, err)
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
