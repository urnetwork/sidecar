//go:build !ios_extension && !sidecar_http && !js

// The local kind 24 workflow uses synthetic agent cards, settings,
// requests, replies, effects and classifier scores throughout.
package sidecar

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Compose a message for the member's own builder. The actor never
// dispatches it. The gate below counts effects in memory only.
func (self *testSafetyWorkflow) builderMessage(known bool) *StoredCanonicalAction {
	t := self.t
	t.Helper()
	agents := newTestAgentsEnclaveEnv(t)
	id := NewId()
	if known {
		self.known.keys[id.String()] = true
	}
	before := agents.world.writeCount
	send, err := agents.laptop.TaintedSendRequest(t.Context(), &AgentTaintedSendArgs{
		Tool: AgentToolSend, Send: &AgentSendArgs{From: "orchestrator", To: "builder", Body: "ab", Tainted: true},
		TaintReasons: self.runs.TaintReasons(self.runId), ReceiverSidecarId: agents.first,
		Enclave:    &protocol.EnclaveFields{EnclaveId: id.Bytes(), Label: "AP", Incarnation: 1},
		EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), Secrets: &testSafetySecrets{},
	})
	if err != nil {
		t.Fatal(err)
	}
	action := send.Request().Action
	if !bytes.Equal(action.Action.GetSubject(), agents.first.Bytes()) || !bytes.Equal(action.Action.GetSend().GetTargetAgentId(), agents.builder.AgentId.Bytes()) ||
		!bytes.Equal(action.Action.GetEnclave().GetEnclaveId(), id.Bytes()) || agents.world.writeCount != before {
		t.Fatal("message preparation changed the agent or wrote a message")
	}
	return action
}

// A known destination in the same membership may go to the classifier.
func TestSafetyEnclaveKnownAgent(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	env.allow(env.builderMessage(true))
}

// A newly admitted destination is not made known by the action itself.
func TestSafetyEnclaveNewDestination(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	env.ask(env.builderMessage(false), SafetyReasonRule, 0)
}

// An outward reply to a different member is for the person, even
// with a clean score on every input.
func TestSafetyEnclaveOtherMember(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	agents := newTestAgentsCrossEnv(t)
	thread := testAgentsCrossThread(t, agents)
	send, err := agents.a.TaintedSendRequest(t.Context(), &AgentTaintedSendArgs{
		Tool: AgentToolSend, Send: &AgentSendArgs{From: "alice", Thread: thread, Body: "ab", Tainted: true},
		TaintReasons: env.runs.TaintReasons(env.runId), Secrets: &testSafetySecrets{},
	})
	if err != nil {
		t.Fatal(err)
	}
	env.ask(send.Request().Action, 0, SafetyRuleOtherMember)
}

// A caller with no witnessed input history cannot stand in for a
// native turn, even on a destination the member previously used.
func TestSafetyEnclaveUnwitnessedInputs(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	message := env.builderMessage(true)
	env.openInputs()
	env.ask(message, SafetyReasonInputsUnknown, 0)
}

// Each mandatory reason is retained on the action and bypasses the
// classifier on the first presentation of the message.
func TestSafetyEnclavePersonalReview(t *testing.T) {
	cases := []struct {
		facts SafetyAutoFacts
		rule  SafetyRule
	}{
		{facts: SafetyAutoFacts{Interactive: true}, rule: SafetyRuleInteractive},
		{facts: SafetyAutoFacts{ContinueRun: true}, rule: SafetyRuleContinueRun},
		{facts: SafetyAutoFacts{PrivateContainer: true}, rule: SafetyRulePrivateContainer},
		{facts: SafetyAutoFacts{LaunchBudget: &SafetyAutoBudget{AmountNanoUsd: uint64(DefaultSafetySettings().AmountRuleNanoUsd) + 1}}, rule: SafetyRuleAmount},
	}
	for _, item := range cases {
		env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
		action := env.builderMessage(true).Action
		item.facts.Text = action.GetSend().GetText()
		item.facts.Secrets = &testSafetySecrets{}
		action.Auto = SafetyAutoFields(SidecarActionTaintedSend, &item.facts, nil)
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Fatal(item.rule, err)
		}
		env.ask(stored, 0, item.rule)
	}
}
