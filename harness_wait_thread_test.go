//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A pending approval reaches the run's end check. A thread action must
// never serve in place of the request's signed decision.
package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Make the store and the ordinary test gate observe one original action.
func harnessTestParkedThread(t *testing.T, drop bool, stop bool) {
	t.Helper()
	store, _ := newThreadTestStore(nil)
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
	}}, false, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{
		Gate: approval.gate, Approvals: approval.approvals, Threads: store,
	})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("Waiting."), harnessTextCall("Complete."))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	view := started[len(started)-1].ParkedCall()
	if view == nil {
		t.Fatal("missing parked approval")
	}
	events := log.until(t, HarnessEventAgentSettled)
	left := harnessThreadTestLeftOpen(t, events)
	if len(left) != 1 || left[0].Message != view.Id.String() || left[0].What != "parked call" {
		t.Fatalf("open threads %+v", left)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	agent.fileParkedThreads(t.Context())
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 1 || versions[0].Thread.What != ThreadWhatParkedCall {
		t.Fatalf("duplicate or missing thread %v, %v", versions, err)
	}
	id := versions[0].Thread.Id
	if drop {
		close := &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceDropped, AtMillis: store.Now().UnixMilli()}
		if _, err := store.Close(t.Context(), id, ThreadStateDropped, close, RecordSourceApprover); err != nil {
			t.Fatal(err)
		}
	}
	if stop {
		agent.AbortAs(HarnessPersonOrigin())
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	ended := log.until(t, HarnessEventCallResumed)
	result := ended[len(ended)-1].ParkedCall()
	agent.parkedWorkers.Wait()
	versions, err = store.List(t.Context())
	if err != nil || len(versions) != 1 || result == nil {
		t.Fatalf("settled thread %v, %v", versions, err)
	}
	thread := versions[0].Thread
	withdrawn := approval.approvals.withdrawals()
	if stop {
		if want := (harnessTestWithdrawal{runId: agent.run.Id(), agentId: agent.id, person: true}); len(withdrawn) == 0 || withdrawn[0] != want {
			t.Fatalf("the stop took back %+v", withdrawn)
		}
	} else if want := (harnessTestWithdrawal{approvalId: view.ApprovalId, person: true}); drop != (len(withdrawn) == 1) || drop && withdrawn[0] != want {
		t.Fatalf("drop %t took back %+v", drop, withdrawn)
	}
	if stop {
		if result.Outcome != HarnessParkedWithdrawn || approval.effect.count() != 0 || thread.State == ThreadStateOpen ||
			agent.Running() || len(world.router.made()) != 2 {
			t.Fatalf("stopped result %+v, effect count %d, thread %+v, %d calls", result, approval.effect.count(), thread, len(world.router.made()))
		}
	} else if drop {
		if result.Outcome != HarnessParkedWithdrawn || approval.effect.count() != 0 || thread.State != ThreadStateDropped {
			t.Fatalf("withdrawn result %+v, effect count %d, thread %+v", result, approval.effect.count(), thread)
		}
	} else if result.Outcome != HarnessParkedRan || approval.effect.count() != 1 || thread.State != ThreadStateFinished ||
		thread.Close == nil || thread.Close.Evidence != ThreadEvidenceSettled {
		t.Fatalf("settled result %+v, effect count %d, thread %+v", result, approval.effect.count(), thread)
	}
}

// A late approval after Drop cannot reserve a use.
func TestHarnessParallelParkedThreadDrop(t *testing.T) {
	harnessTestParkedThread(t, true, false)
}

// One approval closes one thread even after repeated end observations.
func TestHarnessParallelParkedThreadApproved(t *testing.T) {
	harnessTestParkedThread(t, false, false)
}

// A stop of the agent withdraws the action too: an approval that comes later, from anyone, runs nothing.
func TestHarnessParallelParkedThreadStopped(t *testing.T) {
	harnessTestParkedThread(t, false, true)
}
