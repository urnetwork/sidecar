//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A pending approval reaches the run's end check. A thread action must
// never serve in place of the request's signed decision.
package sidecar

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Make the store and the ordinary test gate observe one original action.
func harnessTestParkedThread(t *testing.T, drop bool) {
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
	// Finish names the approval that runs the call and confirms nothing itself
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(id)}
	preview, err := world.harness.PreviewThread(t.Context(), choice)
	if err != nil || preview.Need != threadNeedApproval || preview.Approval != view.ApprovalId.String() || preview.Digest != "" || preview.Blocked == "" {
		t.Fatalf("the parked call's Finish shows %+v, %v", preview, err)
	}
	if err := world.harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err == nil || approval.effect.count() != 0 {
		t.Fatalf("a thread ran the call: %v, effect count %d", err, approval.effect.count())
	}
	if drop {
		canceled := []Id{}
		world.harness.threads.work.cancel = func(ctx context.Context, approvalId Id) error {
			canceled = append(canceled, approvalId)
			return nil
		}
		choice := &ThreadChoice{Id: threadReviewId(id), Verb: ThreadDrop}
		sheet, err := world.harness.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := world.harness.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(canceled, []Id{view.ApprovalId}) {
			t.Fatalf("dropping the call canceled %v, not its request %s", canceled, view.ApprovalId)
		}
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
	if drop {
		if result.Outcome != HarnessParkedWithdrawn || approval.effect.count() != 0 || thread.State != ThreadStateDropped {
			t.Fatalf("withdrawn result %+v, effect count %d, thread %+v", result, approval.effect.count(), thread)
		}
	} else if result.Outcome != HarnessParkedRan || approval.effect.count() != 1 || thread.State != ThreadStateFinished ||
		thread.Close == nil || thread.Close.Evidence != ThreadEvidenceSettled || thread.Close.Text != "approved, and the action ran" {
		t.Fatalf("settled result %+v, effect count %d, thread %+v", result, approval.effect.count(), thread)
	}
}

// A late approval after Drop cannot reserve a use.
func TestHarnessParallelParkedThreadDrop(t *testing.T) {
	harnessTestParkedThread(t, true)
}

// One approval closes one thread even after repeated end observations.
func TestHarnessParallelParkedThreadApproved(t *testing.T) {
	harnessTestParkedThread(t, false)
}
