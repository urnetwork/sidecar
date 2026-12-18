//go:build !ios_extension && !sidecar_http && !js

// A Harness approval wait's published status, on the Harness test world, which builds where the native Harness runs.
package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A still-pending call retains its bounded Waiting status past the actual
// slow timer and a signed status refresh.
func TestHarnessPublishesApprovalWaitAcrossSlowTimer(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	env.world.settings.StatusActivityCharCount = 12
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const toolCallId = "write"
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	outward := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name:    "held-write",
		tier:    HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
	}}, false, HarnessProfileLocal)
	first := harnessToolsCall([3]string{toolCallId, outward.Name, "{}"})
	first.release = make(chan struct{})
	router := newHarnessScriptedRouter(t)
	router.script(first, harnessTextCall("The edit is complete."))
	slowHook := &testStatusSlowHook{toolCallIds: make(chan string, 1), waitingIds: make(chan string, 1)}
	// This model waits at the gate so the native slow timer remains armed.
	settings := DefaultHarnessSettings()
	settings.ParkCalls = false
	harness := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{outward.Name: outward}, &HarnessArgs{
		Settings: settings, Gate: approval.gate, Approvals: approval.approvals,
		TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook, "slow-observer": slowHook},
	})
	approval.gate.runs = harness.runs
	agent := harness.agent(t, &HarnessAgentSpec{Name: "fix", Tools: []string{outward.Name}})

	check := func(state AgentState, activity string, version uint64) {
		t.Helper()
		select {
		case written := <-env.written:
			if written.err != nil || written.name != "fix" {
				t.Fatalf("publish the native %s status: %+v", state, written)
			}
		case <-ctx.Done():
			t.Fatalf("wait for native status version %d %s: %v", version, state, ctx.Err())
		}
		read, err := env.phone.Status(ctx, "fix")
		if err != nil || read == nil || read.Status == nil {
			t.Fatalf("open the independent agent status: %v", err)
		}
		if read.Version != version || read.State != state || read.Status.Activity != activity ||
			read.Status.RunId != agent.Run().Id() || read.WriterSidecarId != env.world.laptop || !read.Trusted {
			t.Fatalf("phone verified v%d %s %q, want v%d %s %q", read.Version, read.State, read.Status.Activity, version, state, activity)
		}
	}
	stepWriter := func(duration time.Duration) {
		env.world.timers.Advance(duration)
		env.writer.signal()
	}
	if err := agent.Prompt(ctx, "Write the reviewed note.", nil); err != nil {
		t.Fatal(err)
	}
	check(AgentStateWorking, "working on a", 1)
	close(first.release)
	// the gate answers pending before the Harness records the wait; until then the call still runs, and a slow timer
	// would note it running, so the writer steps only once the status hook has heard the wait
	select {
	case name := <-slowHook.waitingIds:
		if name != toolCallId {
			t.Fatalf("the wrong call waited: %q", name)
		}
	case <-ctx.Done():
		t.Fatalf("the native outward call did not wait at the gate: %v", ctx.Err())
	}
	if presentations, _ := approval.gate.counts(); presentations != 1 {
		t.Fatalf("the gate saw %d presentations before the wait", presentations)
	}
	stepWriter(env.world.settings.StatusMinInterval)
	check(AgentStateWaiting, "waiting for", 2)
	if approval.effect.count() != 0 {
		t.Fatal("the effect ran while the gate still waited")
	}

	harness.clock.Advance(harness.harness.Settings().ToolCallSlowAfter)
	select {
	case name := <-slowHook.toolCallIds:
		if name != toolCallId {
			t.Fatalf("the wrong tool's slow timer ran: %q", name)
		}
	default:
		t.Fatal("the actual tool's slow timer did not fire")
	}
	stepWriter(env.world.settings.StatusRefreshInterval)
	check(AgentStateWaiting, "waiting for", 3)

	approval.approvals.decide(approval.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	stepWriter(env.world.settings.StatusMinInterval)
	check(AgentStateIdle, "idle", 4)
	if approval.effect.count() != 1 {
		t.Fatal("the effect did not run once after the decision")
	}
}
