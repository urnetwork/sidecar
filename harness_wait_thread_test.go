//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A pending approval reaches the run's end check. A thread action must
// never serve in place of the request's signed decision.
package sidecar

import (
	"context"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Make the store and the ordinary test gate observe one original action.
func harnessTestParkedThread(t *testing.T, outcome HarnessParkedOutcome, tainted bool, stop bool) {
	t.Helper()
	drop := outcome == HarnessParkedWithdrawn && !stop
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
	if tainted {
		if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
			t.Fatal(err)
		}
	}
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
	if err != nil || len(versions) != 1 || versions[0].Thread.What != ThreadWhatParkedCall ||
		!slices.Equal(versions[0].Thread.Where.ApprovalIds, []Id{view.ApprovalId}) {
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
	if stop {
		agent.AbortAs(HarnessPersonOrigin())
	}
	decision, evidence, effects := ApprovalStatusApproved, "approved, and the action ran", 1
	if outcome == HarnessParkedDenied {
		decision, evidence, effects = ApprovalStatusDenied, "the request was denied", 0
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, decision)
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
	} else if want := (harnessTestWithdrawal{approvalId: view.ApprovalId, runId: agent.run.Id(), agentId: agent.id, person: true}); drop != (len(withdrawn) == 1) || drop && withdrawn[0] != want {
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
	} else if result.Outcome != outcome || approval.effect.count() != effects || thread.State != ThreadStateFinished ||
		thread.Close == nil || thread.Close.Evidence != ThreadEvidenceSettled || thread.Close.Text != evidence {
		t.Fatalf("settled result %+v, effect count %d, thread %+v", result, approval.effect.count(), thread)
	}
}

// A late approval after Drop cannot reserve a use.
func TestHarnessParallelParkedThreadDrop(t *testing.T) {
	harnessTestParkedThread(t, HarnessParkedWithdrawn, false, false)
}

// One approval closes one thread even after repeated end observations.
func TestHarnessParallelParkedThreadApproved(t *testing.T) {
	harnessTestParkedThread(t, HarnessParkedRan, false, false)
}

// A denial settles the call too, so nothing waits for the person any more, also where the run was tainted.
func TestHarnessParallelParkedThreadDenied(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		harnessTestParkedThread(t, HarnessParkedDenied, tainted, false)
	}
}

// A stop of the agent withdraws the action too: an approval that comes later, from anyone, runs nothing.
func TestHarnessParallelParkedThreadStopped(t *testing.T) {
	harnessTestParkedThread(t, HarnessParkedWithdrawn, false, true)
}

// The app starts again between a parked call and the person's Drop: the call waits on under the same request. The Drop
// takes both back, of a tainted run too, so an approval that another device gives afterwards does nothing, and the same
// call of the same run asks anew. Without the Drop that approval counts, as the person gave it, and runs the call.
func TestHarnessParallelParkedThreadDropAfterRestart(t *testing.T) {
	for _, drop := range []string{"", "drop", "drop of a tainted run"} {
		t.Log(drop)
		testHarnessParkedThreadDropAfterRestart(t, drop)
	}
}

func testHarnessParkedThreadDropAfterRestart(t *testing.T, drop string) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	approval := newTestApprovalWorld(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
			return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: approval.mailAction("someone@example.com"),
				PolicyRisk: SidecarRiskNormal, Effect: approval.effect}, nil
		},
	}}, false, HarnessProfileLocal)
	tools := map[string]*HarnessToolSpec{spec.Name: spec}
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	openRuns := func() *harnessStoreOpenRuns {
		return &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
			return instance.Store(&testNetworkId).Directory("harness", "harness")
		}}
	}
	threads, threadLog := newThreadTestStore(nil)
	reader := &harnessTestRunReader{}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{
		Gate: approval.gate, Approvals: &harnessGateApprovals{gate: approval.gate}, Threads: threads, OpenRuns: openRuns(), RunReader: reader,
	})
	reader.journal = world.journal
	agent := world.agent(t, nil).(*harnessAgent)
	runId, agentId := agent.run.Id(), agent.id
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send 1", spec.Name, "{}"}), harnessTextCall("Waiting."))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	first := started[len(started)-1].ParkedCall().ApprovalId
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	// the app ends, and starts again over what it kept
	world.harness.Close()
	approval.open()
	threads = newThreadStoreOn(threadLog, nil, nil)
	harness, err := NewHarness(&HarnessArgs{Settings: DefaultHarnessSettings(), Router: world.router, Clock: world.clock, Journal: world.journal,
		Skill: world.skill, Runs: world.runs, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns(), RunReader: reader, RunBudgets: world.runBudgets,
		Gate: approval.gate, Approvals: &harnessGateApprovals{gate: approval.gate}, Threads: threads})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	reopened, err := harness.Reopen(ctx)
	if err != nil || len(reopened) != 1 || reopened[0].Id() != agentId || reopened[0].Run().Id() != runId {
		t.Fatalf("the agent did not come back: %v, %v", reopened, err)
	}
	agent = reopened[0].(*harnessAgent)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if calls := harness.ParkedCalls(runId); len(calls) != 1 || calls[0].ApprovalId != first {
		t.Fatalf("after the restart these calls wait: %+v", calls)
	}
	versions, err := threads.List(ctx)
	if err != nil || len(versions) != 1 || !versions[0].Thread.State.Counted() || !slices.Equal(versions[0].Thread.Where.ApprovalIds, []Id{first}) {
		t.Fatalf("the open thread %+v, %v", versions, err)
	}
	close := &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceDropped, AtMillis: threads.Now().UnixMilli()}
	switch drop {
	case "drop":
		if _, err := threads.Close(ctx, versions[0].Thread.Id, ThreadStateDropped, close, RecordSourceApprover); err != nil {
			t.Fatal(err)
		}
	case "drop of a tainted run":
		versions[0].Flagged, versions[0].Thread.State, versions[0].Thread.Close = true, ThreadStateDropped, close
		harness.threads.emit(versions[0])
	}
	want := ApprovalStatusPending
	if drop != "" {
		want = ApprovalStatusCancelled
	}
	if got := approval.status(first); got != want {
		t.Fatalf("after the restart, the request is %s and not %s", got, want)
	}
	decide := func(id Id) {
		t.Helper()
		request, err := ParseStoredApprovalRequest(approval.state(id).Request)
		if err != nil {
			t.Fatal(err)
		}
		approval.log.putDecision(id, approval.approve(request))
		if _, err := approval.inbox.Receive(ctx, approval.approve(request)); err != nil {
			t.Fatal(err)
		}
	}
	if drop == "" {
		world.router.script(harnessTextCall("Sent."))
		decide(first)
		agent.parkedWorkers.Wait()
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if _, effects := approval.effect.counts(); effects != 1 {
			t.Fatalf("not dropped and approved: %d effects", effects)
		}
		return
	}
	decide(first)
	if _, effects := approval.effect.counts(); effects != 0 || agent.Running() {
		t.Fatalf("the approval did %d effects by itself, running %t", effects, agent.Running())
	}
	world.router.script(harnessToolsCall([3]string{"send 2", spec.Name, "{}"}), harnessTextCall("Waiting."), harnessTextCall("Sent."))
	log = harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "send the same note")
	started = log.until(t, HarnessEventCallParked)
	second := started[len(started)-1].ParkedCall().ApprovalId
	if _, effects := approval.effect.counts(); second == first || second == (Id{}) || effects != 0 {
		t.Fatalf("the same call waits on %s after %s was dropped, %d effects", second, first, effects)
	}
	decide(second)
	for effects := 0; effects != 1; _, effects = approval.effect.counts() {
		if ctx.Err() != nil {
			t.Fatal("the second approval sent nothing")
		}
		runtime.Gosched()
	}
	agent.parkedWorkers.Wait()
	if err := approval.inbox.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if told := approval.log.withdrawnIds(); !slices.Equal(told, []Id{first}) {
		t.Fatalf("the approvers were told of %v", told)
	}
}
