//go:build !ios_extension && !sidecar_http && !js

// The local kind 24 workflow uses synthetic agent cards, settings,
// requests, replies, effects and classifier scores throughout.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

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
		Tool: AgentToolSend,
		Send: &AgentSendArgs{
			From: "alice", ToAddress: agents.bobAddress(),
			Thread: thread, ThreadRepoId: agents.alice.InboxRepoId,
			Body: "ab", Tainted: true,
		},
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

// The role and destination come from signed configuration. Repeat
// every assertion after a restore, including expiry at the boundary.
func TestSafetyEnclaveLocalAdmission(t *testing.T) {
	net := newTestEnclaveNet(t)
	vault := testConfigId("classifier sponsor vault")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	actor, destination := net.incarnation("classifier"), net.incarnation("local builder")
	enclave := testConfigId("builder machine")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(actor, net.member, testConfigId("classifier machine")))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(destination, net.member, enclave))
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	body := env.builderMessage(true).Action
	body.Subject = destination.sidecarId.Bytes()
	body.Enclave.EnclaveId = enclave.Bytes()
	action, err := NewCanonicalAction(body)
	if err != nil {
		t.Fatal(err)
	}
	card := &AgentCard{Name: AgentName(body.GetSend().GetTargetAgent()), AgentId: recordIdOf(body.GetSend().GetTargetAgentId()), SidecarId: destination.sidecarId}
	file := &EnclaveSettingsFile{Role: "agents", EnclaveId: enclave, Incarnations: []*EnclaveProvisionState{
		{Step: EnclaveStepRunning, Incarnation: body.GetEnclave().GetIncarnation(), SidecarId: &destination.sidecarId},
	}}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		at := time.UnixMilli(phase.state.TimeMs())
		states, err := NewConfigApprovalStates(phase.state, false, nil)
		if err != nil {
			t.Fatal(phase.name, err)
		}
		if _, ok := states.DeviceMember(actor.sidecarId); ok || states.ApprovalCapable(actor.sidecarId, net.member) {
			t.Fatal(phase.name, "given a personal vote")
		}
		if !states.AutoCapable(actor.sidecarId, net.member) || !states.acl.EvsMember(actor.sidecarId, net.member, at) {
			t.Fatal(phase.name, "missing signed admission")
		}
		request, kept := testSafetyEnclaveDecision(t, states, actor, net.member, action, at)
		auth := newConfigRecordAuth(phase.state, at)
		allowed := auth.Reads(vault, actor.sidecarId) && auth.Writes(vault, actor.sidecarId)
		role := approvalEnclaveFor(states, actor.sidecarId, request, at)
		expected := &approvalEnclaveActor{state: phase.state, daemon: actor.sidecarId, member: net.member, vault: vault}
		if !allowed || role == nil || *role != *expected {
			t.Fatal(phase.name, "classification failed to respect the actual vault rights", allowed)
		}
		if !approvalEnclaveSpendable(states, actor.sidecarId, request, kept, at, kept[0].stored) ||
			approvalEnclaveSpendable(states, actor.sidecarId, request, kept, at, nil) ||
			approvalEnclaveSpendable(states, actor.sidecarId, request, kept, at, []byte("different decision")) {
			t.Fatal(phase.name, "decision must match the current signed authority and the rechecked bytes")
		}
		fork, err := NewConfigApprovalStates(phase.state, true, nil)
		if err != nil || approvalEnclaveFor(fork, actor.sidecarId, request, at) != nil ||
			approvalEnclaveFor(states, destination.sidecarId, request, at) != nil ||
			approvalEnclaveFor(states, actor.sidecarId, request, time.UnixMilli(request.Request.GetNotAfterMillis())) != nil {
			t.Fatal(phase.name, "changed authority, actor or expired request", err)
		}
		for _, change := range []func(*protocol.ApprovalRequest){
			func(body *protocol.ApprovalRequest) { body.Tainted = false },
			func(body *protocol.ApprovalRequest) { body.RunId = nil },
			func(body *protocol.ApprovalRequest) { body.AgentId = nil },
			func(body *protocol.ApprovalRequest) { body.Approvers = [][]byte{NewId().Bytes()} },
			func(body *protocol.ApprovalRequest) { body.Approvers = append(body.Approvers, NewId().Bytes()) },
		} {
			other := *request
			other.Request = proto.CloneOf(request.Request)
			change(other.Request)
			if approvalEnclaveFor(states, actor.sidecarId, &other, at) != nil {
				t.Fatal(phase.name, "accepted a request outside its sponsor's authority")
			}
		}
		testSafetyEnclaveDestination(t, expected, body, file, card, at)
	}
}

// One real signature over the exact bytes the classifier would file.
// Neither classifier inference nor an effect is dispatched.
func testSafetyEnclaveDecision(t *testing.T, states *ConfigApprovalStates, daemon testConfigDevice, member Id, action *StoredCanonicalAction, at time.Time) (*StoredApprovalRequest, []*approvalKeptDecision) {
	t.Helper()
	id := NewId()
	actionId, payload := action.ActionId(id), action.PayloadSha256()
	raw, err := proto.Marshal(&protocol.ApprovalRequest{
		ApprovalId: id.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payload[:],
		RequesterSidecarId: daemon.sidecarId.Bytes(), RunId: NewId().Bytes(), AgentId: NewId().Bytes(), Approvers: [][]byte{member.Bytes()},
		NotAfterMillis: at.Add(time.Minute).UnixMilli(), Uses: 1, Version: approvalRequestVersion2, Tainted: true,
		Risk: uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseStoredApprovalRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	verdict := testSafetyDecisionVerdict(&SafetyAutoArgs{Payload: SafetyActionPayload(action.Action)}, SafetyReasonClean)
	entry, err := NewSafetyVerdictEntry(verdict, id, actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := SafetyAutoDecisionBody(request, member, states.Pin(), entry)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION), SignerId: daemon.sidecarId.Bytes(), Body: body,
		Signature: daemon.signingKey().Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body),
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := ParseStoredApprovalDecision(signed)
	if err != nil || spendVerifyDecision(decision, states) != nil || spendAutoSigner(states, daemon.sidecarId, daemon.sidecarId, member) != nil ||
		spendAutoRules(decision, action) != nil {
		t.Fatal("the synthetic signature and canonical action must pass the ordinary automatic approval checks", err)
	}
	return request, []*approvalKeptDecision{{decision: decision, stored: signed}}
}

// A new generation, departed device, personal crossing, other member
// or unreconciled card cannot reuse a previously reviewed message.
func testSafetyEnclaveDestination(t *testing.T, actor *approvalEnclaveActor, action *protocol.CanonicalAction, file *EnclaveSettingsFile, card *AgentCard, at time.Time) {
	t.Helper()
	if !actor.destinationCurrent(action, file, card, at) {
		t.Fatal("current sponsor, card, admission and incarnation must match")
	}
	expired := time.UnixMilli(actor.state.SidecarRow(card.SidecarId).GetNotAfter())
	if actor.destinationCurrent(action, file, card, expired) {
		t.Fatal("expired admission still current")
	}
	changed := *file
	changed.Incarnations = []*EnclaveProvisionState{file.Incarnations[0], {Step: EnclaveStepRunning, Incarnation: 2, SidecarId: &actor.daemon}}
	if actor.destinationCurrent(action, &changed, card, at) {
		t.Fatal("stale destination survived replacement")
	}
	for _, change := range []func(*protocol.CanonicalAction){
		func(a *protocol.CanonicalAction) { a.Enclave.Incarnation++ },
		func(a *protocol.CanonicalAction) { a.Enclave.EnclaveId = NewId().Bytes() },
		func(a *protocol.CanonicalAction) { a.Subject = actor.daemon.Bytes() },
		func(a *protocol.CanonicalAction) { a.Send.TargetMemberId = NewId().Bytes() },
		func(a *protocol.CanonicalAction) { a.Send.TargetAgentId = NewId().Bytes() },
		func(a *protocol.CanonicalAction) { a.Send.Refs = []*protocol.RefFields{{Path: "private"}} },
		func(a *protocol.CanonicalAction) { a.Context = &protocol.ContextFields{} },
		func(a *protocol.CanonicalAction) { a.Tool = "harness_continue" },
	} {
		other := proto.CloneOf(action)
		change(other)
		if actor.destinationCurrent(other, file, card, at) {
			t.Fatal("unverified target or action")
		}
	}
}

// A scheduled or unwitnessed run, another model or a disabled
// manifest is insufficient even with an allowing synthetic score.
func TestSafetyEnclaveOriginAndModel(t *testing.T) {
	file := &RunFile{RunId: NewId(), Harness: HarnessRunHarnessName, NativeHarness: true, Tainted: true}
	if !safetyNativeEnclaveRun(file, file.RunId) {
		t.Fatal("native run missing")
	}
	for _, change := range []func(*RunFile){
		func(run *RunFile) { run.Scheduled = true },
		func(run *RunFile) { run.NativeHarness = false },
		func(run *RunFile) { run.Harness = "container" },
		func(run *RunFile) { run.AutoFlagged = true },
		func(run *RunFile) { run.Marks = []string{"private"} },
		func(run *RunFile) { run.Gaps = []string{"missing"} },
	} {
		other := file.clone()
		change(other)
		if safetyNativeEnclaveRun(other, file.RunId) {
			t.Fatal("unwitnessed turn")
		}
	}
	verdict := testSafetyDecisionVerdict(&SafetyAutoArgs{Payload: "ab"}, SafetyReasonClean)
	entry, err := NewSafetyVerdictEntry(verdict, NewId(), make([]byte, sha256.Size), nil)
	if err != nil {
		t.Fatal(err)
	}
	model := &SafetyManifestModel{Auto: true, Name: verdict.Model, ThresholdBasisPoints: verdict.Threshold}
	scoring := &SafetyScoring{Set: &SafetyModelSet{Model: model, ModelSha256: verdict.ModelSha256, Release: verdict.Release}}
	if !safetyEnclaveModel(scoring, entry.Body) {
		t.Fatal("a release with base switched on")
	}
	model.Auto = false
	if safetyEnclaveModel(scoring, entry.Body) {
		t.Fatal("disabled release")
	}
	model.Auto = true
	model.Name = SafetyModelGuardSmall
	if safetyEnclaveModel(scoring, entry.Body) {
		t.Fatal("wrong model")
	}
	model.Name = verdict.Model
	scoring.Set.Release = "other"
	if safetyEnclaveModel(scoring, entry.Body) {
		t.Fatal("unwitnessed release")
	}
}
