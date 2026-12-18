//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Signals only after the production hook has processed the actual gate wait.
type parallelStatusWaitHook struct {
	*agentsTurnHook
	waiting chan string
}

func (self *parallelStatusWaitHook) toolActivity(agent HarnessAgent, call *HarnessCall, activity harnessToolActivity) {
	self.agentsTurnHook.toolActivity(agent, call, activity)
	if activity == harnessToolWaiting {
		select {
		case self.waiting <- call.ToolCallId():
		default:
		}
	}
}

// The fixture phone client sees the owning writer's Working status while a
// tool runs alongside an approval wait. When that sibling ends, the Waiting
// status carries the sibling's result taint in fixture repository provenance.
func TestHarnessPublishesParallelApprovalStatusWithRunTaint(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(15*time.Second))
	defer cancel()

	const name = "fix"
	const readId = "inventory"
	const editId = "reviewed-change"
	card, err := env.phone.Card(ctx, name)
	if err != nil || card == nil || card.Card == nil {
		t.Fatalf("read the registered agent from the phone: %v", err)
	}
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	readStarted := make(chan struct{})
	releaseRead := make(chan struct{})
	readTool := harnessLoopIndependentRead("fixture-inventory",
		func(ctx context.Context, _ []byte) (*HarnessToolResult, error) {
			close(readStarted)
			select {
			case <-releaseRead:
				return &HarnessToolResult{Text: "Untrusted fixture inventory", Trust: HarnessToolUntrusted}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	editTool := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name: "fixture-change",
		tier: HarnessToolTierOutward,
		outward: func(call *HarnessCall, _ []byte) (*HarnessAuthorizeRequest, error) {
			select {
			case <-readStarted:
				return request, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}}, false, HarnessProfileLocal)
	first := harnessToolsCall([3]string{readId, readTool.Name, "{}"}, [3]string{editId, editTool.Name, "{}"})
	first.release = make(chan struct{})
	router := newHarnessScriptedRouter(t)
	router.script(first, harnessTextCall("The reviewed change is complete."))
	hook := &parallelStatusWaitHook{agentsTurnHook: agentsHarnessTurnHook, waiting: make(chan string, 1)}
	// Keep the in-turn waiting state visible while the independent read completes.
	settings := DefaultHarnessSettings()
	settings.ParkCalls = false
	harness := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{readTool.Name: readTool, editTool.Name: editTool}, &HarnessArgs{
		Settings: settings, Gate: approval.gate, Approvals: approval.approvals,
		TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: hook},
	})
	approval.gate.runs = harness.runs
	agent := harness.agent(t, &HarnessAgentSpec{Name: name, Tools: []string{readTool.Name, editTool.Name}})
	events := harnessCollect(t, agent)

	checkStatus := func(version uint64, state AgentState, activity string, tainted bool) {
		t.Helper()
		select {
		case written := <-env.written:
			if written.name != name || written.err != nil {
				t.Fatalf("publish the v%d native %s status: %+v", version, state, written)
			}
		case <-ctx.Done():
			t.Fatalf("wait for the v%d native %s status: %v", version, state, ctx.Err())
		}
		read, err := env.phone.Status(ctx, name)
		if err != nil || read == nil || read.Status == nil {
			t.Fatalf("open the phone's v%d status: %v", version, err)
		}
		if read.Version != version || read.State != state || read.Status.Activity != activity ||
			read.Status.RunId != agent.Run().Id() || read.WriterSidecarId != env.world.laptop {
			t.Fatalf("phone verified v%d %s %q for run %v and signer %v, want v%d %s %q for the native run and laptop",
				read.Version, read.State, read.Status.Activity, read.Status.RunId, read.WriterSidecarId, version, state, activity)
		}
		if provenance := read.Provenance; provenance == nil || provenance.State != EvsProvenanceVerified ||
			provenance.AgentId == nil || *provenance.AgentId != card.Card.AgentId ||
			provenance.Tainted != tainted || read.Trusted != !tainted {
			t.Fatalf("v%d status lost agents-repo provenance: trusted=%v, provenance=%+v", version, read.Trusted, provenance)
		}
	}
	advanceWriter := func(by time.Duration) {
		env.world.timers.Advance(by)
		env.writer.signal()
	}
	if err := agent.Prompt(ctx, "Read the fixture inventory and request its reviewed change.", nil); err != nil {
		t.Fatal(err)
	}
	checkStatus(1, AgentStateWorking, "working on a turn", false)
	close(first.release)
	select {
	case id := <-hook.waiting:
		if id != editId {
			t.Fatalf("the unexpected tool call %q entered the approval wait", id)
		}
	case <-ctx.Done():
		t.Fatalf("the gate did not enter a wait alongside the active read: %v", ctx.Err())
	}

	advanceWriter(env.world.settings.StatusRefreshInterval)
	checkStatus(2, AgentStateWorking, "working on a turn", false)

	close(releaseRead)
	ended := events.until(t, HarnessEventToolExecutionEnd)
	var callId string
	if !ended[len(ended)-1].Decode("toolCallId", &callId) || callId != readId {
		t.Fatal("the still-pending approval finished before the read")
	}
	advanceWriter(env.world.settings.StatusMinInterval)
	checkStatus(3, AgentStateWaiting, "waiting for approval", true)
	agents, err := env.phone.ReadAgents(ctx, &AgentsReadArgs{ForModel: true})
	if err != nil {
		t.Fatal(err)
	}
	var stub *AgentRead
	for _, entry := range agents.Agents {
		if entry.Card.Name == name {
			stub = entry
			break
		}
	}
	if stub == nil || stub.Stub == nil || stub.Status != nil || stub.Stub.Name != name ||
		stub.Stub.Run != agentCardIdText(agent.Run().Id()) || stub.Stub.State != string(AgentStateWaiting) {
		t.Fatal("the model view did not reduce the tainted Waiting status to its identity stub")
	}

	if approval.effect.count() != 0 {
		t.Fatal("the outward effect ran before the approval")
	}
	approval.approvals.decide(approval.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	settled := events.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(settled[len(settled)-1]); reason != HarnessStopEnded {
		t.Fatalf("the approved run settled with %q", reason)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	advanceWriter(env.world.settings.StatusMinInterval)
	checkStatus(4, AgentStateIdle, "idle", true)
	if approval.effect.count() != 1 {
		t.Fatal("the outward effect did not run once after approval")
	}
}
