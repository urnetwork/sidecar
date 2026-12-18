//go:build !ios_extension && !sidecar_http && !js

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
