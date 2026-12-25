//go:build !ios_extension && !sidecar_http && !js && !sidecar_page && !ios && !android && !sdk_mobile_bind

// Exercise parked approvals and calendar replies across a change of session holder.
package sidecar

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Reopen a registered run under the first of two independent signing clients.
// A second client can observe and then take over its unchanged lease.
func testParkedClaimAgent(t *testing.T, world *harnessTestWorld, original *harnessAgent, tools map[string]*HarnessToolSpec) (*harnessAgent, *harnessSessionClaims) {
	t.Helper()
	_, first, second := testSessionClaimPair(t, original.run.Id())
	restart, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: first.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: newHarnessTestOpenRuns(), RunReader: &harnessTestRunReader{journal: world.journal},
		Gate: world.harness.gate, Approvals: world.harness.approvals, Network: world.harness.network, RunBudgets: world.harness.runBudgets,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restart.Close)
	restart.reviewSettings = world.harness.reviewSettings
	restart.openRunStarted(original)
	restart.sessionClaims = first
	opened, err := restart.Reopen(t.Context())
	if err != nil || len(opened) != 1 {
		t.Fatalf("reopen: %d agents, %v", len(opened), err)
	}
	agent := opened[0].(*harnessAgent)
	if agent.id != original.id || agent.run.Id() != original.run.Id() || !agent.sessionHeld(t.Context()) {
		t.Fatal("the reopened agent lacks the original session")
	}
	return agent, second
}

// Only the observing device's clock advances. A local deadline check on the
// first device still passes even though the signed owner has changed.
func testParkedTakeover(t *testing.T, agent *harnessAgent, second *harnessSessionClaims) *harnessSessionLease {
	t.Helper()
	ctx := t.Context()
	if _, err := second.acquire(ctx, agent.run.Id()); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("missing incumbent", err)
	}
	second.clock.(*harnessTestClock).Advance(91 * time.Second)
	current, err := second.acquire(ctx, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(current.release)
	if !current.verify(ctx) || !agent.lease.live() {
		t.Fatal("expected a takeover while the old clock remained suspended")
	}
	return current
}

// A person's decision never transfers session authority. Only a still-held
// invocation can return to the gate, spend a use and perform its effect.
func TestSessionClaimParkedApproval(t *testing.T) {
	testSessionClaimParkedApproval(t, false, ApprovalStatusApproved)
}

// A late approval cannot let the former holder spend a use.
func TestSessionClaimParkedApprovalSuperseded(t *testing.T) {
	testSessionClaimParkedApproval(t, true, ApprovalStatusApproved)
}

// A denial after takeover must leave the successor's lease intact.
func TestSessionClaimParkedApprovalDeniedAfterTakeover(t *testing.T) {
	testSessionClaimParkedApproval(t, true, ApprovalStatusDenied)
}

// Park the call before deciding it and check which holder can resume it.
func testSessionClaimParkedApproval(t *testing.T, takeover bool, decision ApprovalStatusState) {
	t.Helper()
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
	tools := map[string]*HarnessToolSpec{spec.Name: spec}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	agent, second := testParkedClaimAgent(t, world, world.agent(t, nil).(*harnessAgent), tools)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	view := started[len(started)-1].ParkedCall()
	if view == nil || view.ApprovalId != approval.gate.approvalId {
		t.Fatalf("parked %+v", view)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if presentations, reserves := approval.gate.counts(); presentations != 1 || reserves != 0 || approval.effect.count() != 0 || len(world.router.made()) != 2 {
		t.Fatal("unexpected effect or turn before the decision")
	}
	var current *harnessSessionLease
	if takeover {
		current = testParkedTakeover(t, agent, second)
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, decision)
	agent.parkedWorkers.Wait()
	if takeover {
		// a denial presents nothing: the agent is told of it, and that turn is what finds out who has the session
		evsTestAwait(t, "the former holder finds out", func() bool { return !agent.lease.live() })
		agent.Close()
		agent.waitWorkClosed()
		presentations, reserves := approval.gate.counts()
		if presentations != 1 || reserves != 0 || approval.effect.count() != 0 || len(world.router.made()) != 2 {
			t.Fatalf("former holder: %d presentations %d reserves %d effects %d calls", presentations, reserves, approval.effect.count(), len(world.router.made()))
		}
		if !current.verify(t.Context()) {
			t.Fatal("closing the former holder affected the successor")
		}
		return
	}
	ended := log.until(t, HarnessEventCallResumed)
	if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != HarnessParkedRan {
		t.Fatalf("result %+v", event)
	}
	log.until(t, HarnessEventAgentSettled)
	if presentations, reserves := approval.gate.counts(); presentations != 2 || reserves != 1 || approval.effect.count() != 1 || len(world.router.made()) != 3 || !agent.sessionHeld(t.Context()) {
		t.Fatalf("current holder: %d presentations %d reserves %d effects", presentations, reserves, approval.effect.count())
	}
}

// A private card queued under a valid lease can wait through a takeover.
// Check the actual publication point and refuse replay of a spent receipt.
func TestSessionClaimParkedCalendar(t *testing.T) {
	testSessionClaimParkedCalendar(t, "held")
}

// The former holder must suppress a queued calendar card after takeover.
func TestSessionClaimParkedCalendarSuperseded(t *testing.T) {
	testSessionClaimParkedCalendar(t, "superseded")
}

// Queue a reply under a valid lease and check ownership again at publication.
func testSessionClaimParkedCalendar(t *testing.T, name string) {
	t.Helper()
	world, original, _, view, proposals := testCalendarParkedWake(t)
	agent, second := testParkedClaimAgent(t, world, original, map[string]*HarnessToolSpec{CalendarToolAdd: harnessToolSpecs[CalendarToolAdd]})
	tool, _, ok := agent.harness.Tools().Tool(CalendarToolAdd, HarnessProfileLocal)
	if !ok {
		t.Fatal("no native Calendar Add")
	}
	view.Expires = agent.harness.clock.Now().Add(time.Minute)
	const text = "a resumed answer"
	receipt := captureCalendarParkedSource(agent, tool).delivery(view, text, proposals)
	if receipt == nil {
		t.Fatal("missing receipt")
	}
	log := harnessCollect(t, agent)
	ctx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer agent.endRun()
	origin := HarnessRunOrigin(view.RunId, view.AgentId, false)
	if err := agent.deliverWake(ctx, &harnessQueued{wake: true, origin: origin, text: text, calendar: receipt}); err != nil {
		t.Fatal(err)
	}
	queued := agent.takeSteering()
	if len(queued) != 1 || queued[0].calendar != receipt {
		t.Fatal("a queued wake lost its receipt")
	}
	log.until(t, HarnessEventQueueUpdate)
	log.until(t, HarnessEventQueueUpdate)
	var current *harnessSessionLease
	if name == "superseded" {
		current = testParkedTakeover(t, agent, second)
	}
	var messages []*HarnessPiMessage
	if err := agent.deliver(ctx, queued, &messages, false); err != nil || len(messages) != 1 {
		t.Fatalf("delivery: %v", err)
	}
	receipt.publish(t.Context(), agent, origin, messages[0], 999)
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	cards := testCalendarProposalCards(log.until(t, HarnessEventQueueUpdate))
	if current != nil {
		if len(cards) != 0 || agent.lease.live() || !current.verify(t.Context()) {
			t.Fatalf("former holder published %d cards, live %v", len(cards), agent.lease.live())
		}
	} else if len(cards) != 1 || !agent.sessionHeld(t.Context()) {
		t.Fatalf("current holder published %d cards", len(cards))
	}
}
