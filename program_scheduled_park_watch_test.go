//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise a scheduled prompt and the real parked approval watcher on one clock.
package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The last pending action outlives its agent's turn. Expiry consumes
// neither another model turn nor the person's late approval.
func TestScheduledPauseSettlesAfterPark(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	tool := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "post", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}
	spec := harnessTestSpec(tool, false, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec},
		&HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	start, _, _ := testScheduledExecution(t)
	start.Approval.Agents[0].Model = harnessTestModel
	start.Approval.Tools = []string{spec.Name}
	// Admit the initial tool turn and the waiting reply against the
	// real test ledger. No unpriced fixture bypasses a scheduled budget.
	start.Approval.RunBudget.Amount = 2 * harnessRunBudgetTestWorstCase
	start.Approval.MonthBudget.Amount = start.Approval.RunBudget.Amount
	origin := testScheduledSingleWorker(start)
	origin.clock = world.clock
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	defer origin.close()
	ctx := origin.bind(t.Context())
	agent, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "entry", Program: &origin.program,
		Model: harnessTestModel, Tools: []string{spec.Name}})
	if err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"))
	if err := agent.PromptAs(ctx, &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: origin}, "post this", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	var view *HarnessParkedCall
	for _, event := range events {
		if event.Type == HarnessEventCallParked {
			view = event.ParkedCall()
		}
	}
	if view == nil {
		var message string
		events[len(events)-1].Decode("errorMessage", &message)
		t.Fatalf("scheduled run never parked: %v, %s", harnessEventTypesOf(events), message)
	}
	if view.Row != "K-86" || !view.Expires.Equal(world.clock.Now().Add(origin.pauseLimit)) {
		t.Fatalf("schedule %+v", view)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(origin.pauseLimit)
	events = log.until(t, HarnessEventCallResumed)
	resolved := events[len(events)-1].ParkedCall()
	if resolved == nil || resolved.Outcome != HarnessParkedExpired || resolved.Id != view.Id {
		t.Fatalf("resolution %+v", resolved)
	}
	if err := origin.wait(ctx); !errors.Is(err, ErrProgramSchedulePausedTimeout) {
		t.Fatal(err)
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	if presentations, reserves := approval.gate.counts(); presentations != 1 || reserves != 0 || approval.effect.count() != 0 {
		t.Fatalf("effect after expiry, %d presentations and %d uses", presentations, reserves)
	}
}
