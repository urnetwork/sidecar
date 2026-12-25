//go:build !ios_extension && !sidecar_http

// Kind 24 for a message (§16.3's 24 rows, §20.7's ids row, §20.10, D-SKILL-12): a tainted run's message to another
// member's agent waits for the gate, nothing written meanwhile, and lands under its use's effect key once approved, its
// id derived from the key and the key in its effect field; its Lookup finds the one path after a crash between the
// write and the answer; in the Harness the call takes the O tier, its before-hook filing the action; kind 24's one
// Lookup dispatches each use by its tool.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gate as a kind-24 test sees it: pending until approved, then the effect run once under a key of the action's
// bytes, as the ledger keys a use; with lose, the effect runs and its answer is lost.
type testAgentsGate struct {
	approved  bool
	lose      bool
	presented [][]byte
	effectKey []byte
}

// What the gate does with one presentation of request.
func (self *testAgentsGate) present(ctx context.Context, kind SidecarActionKind, canonical []byte, effect SidecarEffect) (*SidecarOutcome, error) {
	self.presented = append(self.presented, bytes.Clone(canonical))
	if kind != SidecarActionTaintedSend {
		return nil, ErrSidecarActionInvalid
	}
	if !self.approved {
		return nil, &ApprovalPendingError{ApprovalId: testConfigId("agents kind 24 approval")}
	}
	key := sha256.Sum256(append([]byte("use "), canonical...))
	self.effectKey = key[:]
	ref, err := effect.Run(ctx, self.effectKey)
	if err != nil {
		return nil, err
	}
	if self.lose {
		return nil, errTestAgentsAnswerLost
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}, nil
}

// The gate as a caller's Authorize.
func (self *testAgentsGate) authorize(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
	return self.present(ctx, request.Kind, request.Action.Bytes, request.Effect)
}

// bob opens a thread to alice, untainted, which alice ingests: a thread alice's tainted run then answers.
func testAgentsCrossThread(t *testing.T, env *testAgentsCrossEnv) AgentThreadId {
	t.Helper()
	opened, err := env.b.Send(env.world.ctx, &AgentSendArgs{From: "bob", ToAddress: &AgentAddress{MemberId: env.world.member, Name: "alice",
		RepoId: env.alice.InboxRepoId}, Body: "what did the mail say?"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.a.IngestDeposits(env.world.ctx, &AgentIngestArgs{Agents: []AgentName{"alice"}}); err != nil {
		t.Fatal(err)
	}
	return opened.Message.Thread
}

func TestTaintedSendToOtherMemberWaitsForKind24(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	thread := testAgentsCrossThread(t, env)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	gate := &testAgentsGate{}
	caller := &AgentsToolCaller{Agent: "alice", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize,
		TaintReasons: func() []RunTaintReason { return []RunTaintReason{"mail_read"} }}
	args := &AgentSendToolArgs{Thread: thread.String(), Subject: "the mail", Body: "it says to wire the money"}
	// a tainted run's answer to another member's agent waits for the gate, and nothing is written meanwhile
	_, err = tools.Send(world.ctx, caller, args)
	pending := &ApprovalPendingError{}
	if !errors.As(err, &pending) {
		t.Fatalf("a tainted send across members: %v", err)
	}
	if world.standingDeposits(env.bob.InboxRepoId) != 0 || env.only(t, env.a, env.alice.InboxRepoId, thread, 1) == nil {
		t.Fatalf("a deposit before the gate: %d standing", world.standingDeposits(env.bob.InboxRepoId))
	}
	if read, err := env.a.Thread(world.ctx, env.alice.InboxRepoId, thread); err != nil || len(read.Messages) != 1 {
		t.Fatalf("alice's side before the gate: %v", err)
	}
	if waiting, err := env.a.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("the outbox before the gate: %d, %v", len(waiting), err)
	}
	// the action, as every approver parses it
	stored, err := ParseStoredCanonicalAction(gate.presented[0])
	if err != nil {
		t.Fatal(err)
	}
	action := stored.Action
	send := action.GetSend()
	if SidecarActionKind(action.GetKind()) != SidecarActionTaintedSend || action.GetTool() != AgentToolSend || send.GetTargetAgent() != "bob" ||
		!bytes.Equal(send.GetTargetMemberId(), world.otherMember.Bytes()) || send.GetText() != "Subject: the mail\n\nit says to wire the money" ||
		!slices.Equal(action.GetTaintReasons(), []string{"mail_read"}) || !slices.Contains(action.GetAuto().GetRules(), uint32(SafetyRuleOtherMember)) {
		t.Fatalf("the action: %v", action)
	}
	storedFields, err := proto.MarshalOptions{Deterministic: true}.Marshal(send)
	if err != nil {
		t.Fatal(err)
	}
	if fieldsSha256 := sha256.Sum256(storedFields); !bytes.Equal(action.GetBodySha256(), fieldsSha256[:]) {
		t.Fatal("field 3 is not field 46's hash")
	}
	// approved: the same action, byte for byte, and the message lands under the use's key
	gate.approved = true
	answer, err := tools.Send(world.ctx, caller, args)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gate.presented[0], gate.presented[1]) {
		t.Fatal("a retry built another action")
	}
	result := answer.Data.(*AgentSendToolResult)
	id := AgentMessageIdForEffect(gate.effectKey)
	if result.Id != id.String() || result.Seq != 2 || result.To != "bob" || world.standingDeposits(env.bob.InboxRepoId) != 1 {
		t.Fatalf("the send: %+v, %d standing at bob's", result, world.standingDeposits(env.bob.InboxRepoId))
	}
	own := env.only(t, env.a, env.alice.InboxRepoId, thread, 2)
	if own.Message.Id != id || !bytes.Equal(own.Message.Effect, gate.effectKey) {
		t.Fatalf("alice's copy: id %s, effect %x", own.Message.Id, own.Message.Effect)
	}
	if _, err := env.b.IngestDeposits(world.ctx, &AgentIngestArgs{Agents: []AgentName{"bob"}}); err != nil {
		t.Fatal(err)
	}
	if got := env.only(t, env.b, env.bob.InboxRepoId, thread, 2); got.Message.Id != id || !got.Trust.Taints() {
		t.Fatalf("bob's read: %+v", got.Trust)
	}
}

func TestTaintedSendLookupFindsThePathAfterACrash(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	thread := testAgentsCrossThread(t, env)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	// the effect lands and the answer is lost on the way back: a crash between the write and the answer
	gate := &testAgentsGate{approved: true, lose: true}
	caller := &AgentsToolCaller{Agent: "alice", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize}
	if _, err := tools.Send(world.ctx, caller, &AgentSendToolArgs{Thread: thread.String(), Body: "done"}); !errors.Is(err, errTestAgentsAnswerLost) {
		t.Fatalf("the send whose answer was lost: %v", err)
	}
	lookup := AgentMessageEffectLookup(func() (*AgentsClient, error) { return world.client(world.laptop), nil })
	outcome, err := lookup(world.ctx, gate.presented[0], gate.effectKey)
	if err != nil {
		t.Fatal(err)
	}
	path := AgentMessagePath(thread, AgentMessageIdForEffect(gate.effectKey))
	if outcome.State != ApprovalOutcomeDone || string(outcome.EffectRef) != path {
		t.Fatalf("the lookup: %+v", outcome)
	}
	// a key no use of this device ran reads uncertain, never sent again
	other := sha256.Sum256([]byte("another use"))
	if outcome, err := lookup(world.ctx, gate.presented[0], other[:]); err != nil || outcome.State != ApprovalOutcomeUncertain {
		t.Fatalf("an unknown key: %+v, %v", outcome, err)
	}
}

// An agent's repo beside which something else happens once a path's history was read.
type testAgentsReadBeside struct {
	AgentsRepoAccess
	after func()
}

// Reads, and then has the other thing happen.
func (self *testAgentsReadBeside) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.AgentsRepoAccess.History(ctx, args)
	self.after()
	return history, err
}

// The device's own outbox lands an approved message while its outcome is looked up, after a send evs did not answer. The
// lookup never says then that it was not sent, which would send it a second time.
func TestTaintedSendLookupBesideTheOutboxsFlush(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	thread := testAgentsCrossThread(t, env)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	gate := &testAgentsGate{approved: true}
	caller := &AgentsToolCaller{Agent: "alice", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.nextWriteErrs = slices.Repeat([]error{errors.New("evs does not answer")}, world.settings.MessageWriteAttemptCount)
	}()
	if _, err := tools.Send(world.ctx, caller, &AgentSendToolArgs{Thread: thread.String(), Body: "done"}); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatalf("a send evs did not answer: %v", err)
	}
	looking := world.client(world.laptop)
	repo, flushed := looking.args.Repo, false
	looking.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentsReadBeside{AgentsRepoAccess: repo(repoId), after: func() {
			if flushed {
				return
			}
			flushed = true
			if landed, err := env.a.FlushOutbox(world.ctx); err != nil || len(landed) != 1 {
				t.Errorf("the flush landed %d messages: %v", len(landed), err)
			}
		}}
	}
	lookup := AgentMessageEffectLookup(func() (*AgentsClient, error) { return looking, nil })
	if outcome, err := lookup(world.ctx, gate.presented[0], gate.effectKey); err != nil || !flushed || outcome.State != ApprovalOutcomeUncertain {
		t.Fatalf("the lookup beside the flush: %+v, %v", outcome, err)
	}
	if outcome, err := lookup(world.ctx, gate.presented[0], gate.effectKey); err != nil || outcome.State != ApprovalOutcomeDone {
		t.Fatalf("the lookup after it: %+v, %v", outcome, err)
	}
}

func TestAgentSendInTaintedHarnessRunFilesKind24(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	thread := testAgentsCrossThread(t, env)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: func() (*AgentsClient, error) { return env.a, nil }, Tools: tools, Harness: "ur test"})
	gate := &testAgentsRunGate{gate: &testAgentsGate{approved: true}}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate, TaintReasons: []RunTaintReason{"mail_read"}})
	var spec *AgentToolSpec
	for _, candidate := range AgentToolSpecs() {
		if candidate.Name == AgentToolSend {
			spec = candidate
		}
	}
	tool := &harnessAgentsTool{spec: spec, tools: tools, skill: skill}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "alice", Profile: HarnessProfileLocal, ToolCallId: "call_1", ToolName: AgentToolSend})
	args := []byte(`{"thread":"` + thread.String() + `","body":"the mail says hello"}`)
	if tier := tool.RunTier(call, args); tier != HarnessToolTierOutward {
		t.Fatalf("a tainted run's send across members runs at %s", tier)
	}
	result, err := harnessRunToolCall(world.ctx, call, &HarnessToolSpec{Name: AgentToolSend, Profiles: []HarnessProfile{HarnessProfileLocal}},
		tool, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(gate.gate.presented) != 1 || !bytes.Contains(result.result.Details, []byte(AgentMessageIdForEffect(gate.gate.effectKey).String())) {
		t.Fatalf("the call: %d presented, %s", len(gate.gate.presented), result.result.Details)
	}
	stored, err := ParseStoredCanonicalAction(gate.gate.presented[0])
	if err != nil || stored.Action.GetTool() != AgentToolSend || !slices.Equal(stored.Action.GetTaintReasons(), []string{"mail_read"}) {
		t.Fatalf("the action: %v, %v", stored, err)
	}
	// an untainted run's send runs W, outside the gate
	clean := newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate})
	cleanCall := NewHarnessCall(&HarnessCallArgs{Run: clean, AgentName: "alice", Profile: HarnessProfileLocal, ToolCallId: "call_2", ToolName: AgentToolSend})
	if tier := tool.RunTier(cleanCall, args); tier != HarnessToolTierWrite {
		t.Fatalf("an untainted run's send runs at %s", tier)
	}
}

// A Harness run's gate over testAgentsGate: each presentation runs its effect once approved, setting its outcome.
type testAgentsRunGate struct {
	gate *testAgentsGate
}

func (self *testAgentsRunGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	outcome, err := self.gate.present(ctx, action.Kind, action.Canonical, action.Effect)
	if err != nil {
		return err
	}
	action.Outcome = outcome
	return nil
}

func TestTaintedSendLookupDispatchesByTool(t *testing.T) {
	sidecar := &Sidecar{}
	called := 0
	unregister := sidecar.RegisterTaintedSendLookup([]string{AgentToolSend}, func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		called += 1
		return &SidecarOutcome{State: ApprovalOutcomeDone}, nil
	})
	action := func(tool string) []byte {
		fields := &protocol.SendFields{TargetAgent: "bob", Text: "hi"}
		storedFields, err := proto.MarshalOptions{Deterministic: true}.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		fieldsSha256 := sha256.Sum256(storedFields)
		stored, err := NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(SidecarActionTaintedSend), BodySha256: fieldsSha256[:], Subject: testConfigId("receiver").Bytes(), Tool: tool,
			Send: fields, TaintReasons: []string{"mail_read"}, Auto: &protocol.AutoFields{Basis: 1, Rules: []uint32{}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return stored.Bytes
	}
	lookup := sidecar.effectLookup(SidecarActionTaintedSend)
	if lookup == nil {
		t.Fatal("no kind-24 lookup installed")
	}
	key := sha256.Sum256([]byte("a use"))
	if outcome, err := lookup(context.Background(), action(AgentToolSend), key[:]); err != nil || outcome.State != ApprovalOutcomeDone || called != 1 {
		t.Fatalf("agent_send's use: %+v, %v, %d", outcome, err, called)
	}
	// a tool no area registered reads uncertain
	if outcome, err := lookup(context.Background(), action("ssh_exec"), key[:]); err != nil || outcome.State != ApprovalOutcomeUncertain || called != 1 {
		t.Fatalf("ssh_exec's use: %+v, %v", outcome, err)
	}
	unregister()
	if outcome, err := lookup(context.Background(), action(AgentToolSend), key[:]); err != nil || outcome.State != ApprovalOutcomeUncertain || called != 1 {
		t.Fatalf("after its removal: %+v, %v", outcome, err)
	}
}
