//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise a scheduled prompt and the real parked approval watcher on one clock.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One scheduled agent that ended its turn with an action still parked for the person.
type testScheduledPark struct {
	approval *harnessApprovalWorld
	world    *harnessTestWorld
	origin   *programScheduledRun
	ctx      context.Context
	agent    *harnessAgent
	log      *harnessEventLog
	view     *HarnessParkedCall
}

// A scheduled run parked on an outward tool's approval, and the watch over it.
func newTestScheduledPark(t *testing.T) *testScheduledPark {
	t.Helper()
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
	t.Cleanup(origin.close)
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
	return &testScheduledPark{approval: approval, world: world, origin: origin, ctx: ctx, agent: agent.(*harnessAgent), log: log, view: view}
}

// The last pending action outlives its agent's turn. Expiry consumes
// neither another model turn nor the person's late approval.
func TestScheduledPauseSettlesAfterPark(t *testing.T) {
	parked := newTestScheduledPark(t)
	approval, origin, view := parked.approval, parked.origin, parked.view
	parked.world.clock.Advance(origin.pauseLimit)
	events := parked.log.until(t, HarnessEventCallResumed)
	resolved := events[len(events)-1].ParkedCall()
	if resolved == nil || resolved.Outcome != HarnessParkedExpired || resolved.Id != view.Id {
		t.Fatalf("resolution %+v", resolved)
	}
	if err := origin.wait(parked.ctx); !errors.Is(err, ErrProgramSchedulePausedTimeout) {
		t.Fatal(err)
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	if presentations, reserves := approval.gate.counts(); presentations != 1 || reserves != 0 || approval.effect.count() != 0 {
		t.Fatalf("effect after expiry, %d presentations and %d uses", presentations, reserves)
	}
}

// A device that slept lost its session, which closes the agent before its parked action is settled. The action did not
// run, so the occurrence never reads as completed: past the limit it ended there (K-86), and before the limit it stopped.
func TestScheduledPauseOutlivesItsSession(t *testing.T) {
	for name, run := range map[string]struct {
		short time.Duration
		want  error
	}{
		"past the limit":   {short: 0, want: ErrProgramSchedulePausedTimeout},
		"before the limit": {short: time.Minute, want: ErrProgramScheduledStopped},
	} {
		func() {
			defer nameTestCase(t, name)()
			parked := newTestScheduledPark(t)
			_, claims, _ := testSessionClaimPair(t, parked.agent.run.Id())
			lease, err := claims.acquire(t.Context(), parked.agent.run.Id())
			if err != nil {
				t.Fatal(err)
			}
			parked.agent.lease = lease
			parked.agent.closeOnLeaseLoss()

			parked.world.clock.Sleep(parked.origin.pauseLimit - run.short)
			lease.cancel()
			if err := parked.origin.wait(parked.ctx); !errors.Is(err, run.want) {
				t.Fatalf("the occurrence ended as %v, want %v", err, run.want)
			}
			if _, reserves := parked.approval.gate.counts(); reserves != 0 || parked.approval.effect.count() != 0 {
				t.Fatalf("the parked action ran, %d uses", reserves)
			}
		}()
	}
}
