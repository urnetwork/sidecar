//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Pending child tips and unread results share the run's own thread source.

package sidecar

import (
	"strings"
	"testing"
)

// A repeated close observation may update a thread, never file a second one.
func TestHarnessJobAndChildBranchThreads(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	agent := world.agent.(*harnessAgent)
	id := NewId().String()
	branch := harnessChildBranch{directory: "repo", name: harnessChildBranchName(agent.run.Id(), NewId()), remote: "ur://network/id:" + NewId().String()}
	agent.childTips = map[harnessChildBranch]string{branch: strings.Repeat("a", 40)}
	agent.jobs.idJobs = map[string]*harnessJob{
		id: {id: id, call: &HarnessPiToolCall{Id: "call"}, result: &harnessCallResult{keep: false, text: "private result"}},
	}
	for range 2 {
		agent.fileParallelThreads()
	}
	jobs, branches := 0, 0
	for _, thread := range world.counted(t) {
		switch thread.What {
		case ThreadWhatJobResult:
			jobs += 1
			if thread.Where.Message != id || strings.Contains(thread.Title, "private result") {
				t.Fatalf("job thread %v", thread)
			}
		case ThreadWhatChildBranch:
			branches += 1
			if thread.Where.Repository != branch.remote || thread.Where.Branch != branch.name || thread.Where.Oid == nil {
				t.Fatalf("branch thread %v", thread)
			}
		}
	}
	if jobs != 1 || branches != 1 {
		t.Fatalf("jobs %d, branches %d", jobs, branches)
	}
}

// Closing one reader cannot run the owner's workspace preservation while a
// sibling still holds its reference. The last release runs it exactly once.
func TestHarnessJobSharedWorkspaceLastRelease(t *testing.T) {
	calls := 0
	owner := &harnessWorkspaceRef{owners: 1, finish: func(harnessCloseOutcome) error { calls++; return nil }}
	reader, err := owner.acquire()
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.release(); err != nil || calls != 0 {
		t.Fatalf("owner release %d, %v", calls, err)
	}
	if err := reader.release(); err != nil || calls != 1 {
		t.Fatalf("reader release %d, %v", calls, err)
	}
	if _, err := owner.acquire(); err != ErrHarnessAgentClosed {
		t.Fatalf("reopened a closed shared workspace: %v", err)
	}
}

// Thread evidence from a settled child must taint the full wait answer,
// even if its final model message and branch receipt are both trusted.
func TestHarnessAgentWaitUntrustedLeftOpen(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "parent"}).(*harnessAgent)
	child := world.agent(t, &HarnessAgentSpec{Name: "child"}).(*harnessAgent)
	child.stateLock.Lock()
	child.lastLeftOpen = []*HarnessThreadView{{Untrusted: true, Title: "untrusted"}}
	child.lastBranches = []harnessChildReport{{Branch: "work"}}
	child.lastStopReason = HarnessStopEnded
	child.stateLock.Unlock()
	answer, trust, err := harnessWaitAnswer(t.Context(), parent, child)
	if err != nil || trust != HarnessToolUntrusted || answer == nil || len(answer.LeftOpen) != 1 ||
		answer.LeftOpen[0].Title != "untrusted" || len(answer.Branches) != 1 || answer.Branches[0].Branch != "work" {
		t.Fatalf("settled answer %+v, trust %q, %v", answer, trust, err)
	}
}
