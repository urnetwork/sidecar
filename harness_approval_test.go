//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// The requester's approvals as a test steers them: one approval's status, the decisions kept, and the callbacks a
// decision wakes.
type harnessTestApprovals struct {
	stateLock  sync.Mutex
	idStatuses map[Id]*ApprovalStatus
	callbacks  map[int]ApprovalUpdateFunction
	nextId     int
}

func newHarnessTestApprovals() *harnessTestApprovals {
	return &harnessTestApprovals{idStatuses: map[Id]*ApprovalStatus{}, callbacks: map[int]ApprovalUpdateFunction{}}
}

func (self *harnessTestApprovals) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	id := self.nextId
	self.nextId += 1
	self.callbacks[id] = callback
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.callbacks, id)
	}
}

func (self *harnessTestApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	status, ok := self.idStatuses[approvalId]
	if !ok {
		return nil, ErrApprovalUnknown
	}
	copied := *status
	copied.Channels = slices.Clone(status.Channels)
	return &copied, nil
}

func (self *harnessTestApprovals) Render(approvalId Id) (*ApprovalRender, error) {
	return &ApprovalRender{ApprovalId: approvalId, Kind: SidecarActionAliasCreate, KindName: "alias_create",
		Fields: []*ApprovalRenderField{{Name: "alias", Value: "ada"}}}, nil
}

// Files the request a gate waits on.
func (self *harnessTestApprovals) file(approvalId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.idStatuses[approvalId]; !ok {
		self.idStatuses[approvalId] = &ApprovalStatus{ApprovalId: approvalId, State: ApprovalStatusPending}
	}
}

// Keeps a decision on channel, or a denial, and wakes the callbacks as the inbox does.
func (self *harnessTestApprovals) decide(approvalId Id, channel protocol.ApprovalChannel, state ApprovalStatusState) {
	callbacks := func() []ApprovalUpdateFunction {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		status := self.idStatuses[approvalId]
		status.State = state
		if state == ApprovalStatusApproved {
			status.Channels = append(status.Channels, channel)
			status.Uses = 1
		}
		callbacks := []ApprovalUpdateFunction{}
		for _, callback := range self.callbacks {
			callbacks = append(callbacks, callback)
		}
		return callbacks
	}()
	for _, callback := range callbacks {
		callback(approvalId)
	}
}

// §16.6's gate as a test models it: an action passes once a decision it counts is kept, its use reserved and its
// effect run here; until then it answers pending with one approval id. A tainted run's decision counts only from a
// device or a presence key (I-9), any other run's from any channel.
type harnessTestGate struct {
	stateLock     sync.Mutex
	approvals     *harnessTestApprovals
	runs          *RunStore
	approvalId    Id
	presentations int
	reserves      int
	// signaled after each presentation
	presented chan struct{}
}

func (self *harnessTestGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if decision != nil {
		return errors.New("the run presented a decision of its own")
	}
	self.stateLock.Lock()
	self.presentations += 1
	approvalId := self.approvalId
	self.stateLock.Unlock()
	self.approvals.file(approvalId)
	status, _ := self.approvals.Status(approvalId)
	tainted := action.RunId != nil && self.runs.Tainted(*action.RunId)
	counted := slices.ContainsFunc(status.Channels, func(channel protocol.ApprovalChannel) bool {
		if tainted {
			return channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE || channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
		}
		return true
	})
	defer func() {
		if self.presented != nil {
			self.presented <- struct{}{}
		}
	}()
	if status.State != ApprovalStatusApproved || !counted {
		return &ApprovalPendingError{ApprovalId: approvalId}
	}
	// the use is reserved before the effect runs
	self.stateLock.Lock()
	self.reserves += 1
	self.stateLock.Unlock()
	effectRef, err := action.Effect.Run(ctx, []byte("effect-key"))
	if err != nil {
		return err
	}
	action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: effectRef}
	return nil
}

func (self *harnessTestGate) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.presentations, self.reserves
}

// An effect that counts its runs.
type harnessTestEffect struct {
	stateLock sync.Mutex
	runs      int
}

func (self *harnessTestEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runs += 1
	return []byte("done"), nil
}

func (self *harnessTestEffect) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.runs
}

// A world for one run's outward actions.
type harnessApprovalWorld struct {
	runs      *RunStore
	approvals *harnessTestApprovals
	gate      *harnessTestGate
	effect    *harnessTestEffect
	emitter   *harnessUiTestEmitter
	run       *HarnessRun
}

func newHarnessApprovalWorld(t *testing.T, verdicts HarnessAutoVerdicts) *harnessApprovalWorld {
	t.Helper()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	approvals := newHarnessTestApprovals()
	world := &harnessApprovalWorld{
		runs:      runs,
		approvals: approvals,
		gate:      &harnessTestGate{approvals: approvals, runs: runs, approvalId: NewId(), presented: make(chan struct{}, 64)},
		effect:    &harnessTestEffect{},
		emitter:   newHarnessUiTestEmitter(),
	}
	world.run = newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: world.gate, Approvals: approvals, Emit: world.emitter.emit,
		AutoVerdicts: verdicts})
	return world
}

// An alias_create action's request, its effect counted.
func (self *harnessApprovalWorld) request(t *testing.T) *HarnessAuthorizeRequest {
	t.Helper()
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return &HarnessAuthorizeRequest{Kind: SidecarActionAliasCreate, Action: stored, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Summary: "make the alias", Effect: self.effect}
}

// Runs Authorize on its own goroutine.
func (self *harnessApprovalWorld) authorizeAsync(t *testing.T) chan error {
	request := self.request(t)
	done := make(chan error, 1)
	go func() {
		_, err := self.run.Authorize(context.Background(), request)
		done <- err
	}()
	return done
}

// Waits until the gate has seen count presentations.
func (self *harnessApprovalWorld) awaitPresentations(t *testing.T, count int) {
	t.Helper()
	guard := time.After(testScaled(60 * time.Second))
	for {
		if presentations, _ := self.gate.counts(); count <= presentations {
			return
		}
		select {
		case <-self.gate.presented:
		case <-guard:
			t.Fatalf("the gate never saw %d presentations", count)
		}
	}
}

// An O action waits on approval_pending with no polling, wakes at the decision, presents the action to the gate again
// so its use is reserved before the effect runs, and emits approval_resolved; the effect runs once.
func TestHarnessAuthorizeWaitsForDecisionThenReserves(t *testing.T) {
	world := newHarnessApprovalWorld(t, nil)
	done := world.authorizeAsync(t)
	pending := world.emitter.next(t)
	if pending.Type != HarnessEventApprovalPending {
		t.Fatalf("emitted %s", pending.Type)
	}
	text := ""
	pending.Decode("text", &text)
	if !strings.Contains(text, "alias_create") || !strings.Contains(text, "alias: ada") {
		t.Fatalf("approval_pending's text: %q", text)
	}
	evidence := []string{}
	pending.Decode("evidence", &evidence)
	if !slices.Equal(evidence, []string{"device", "presence", "harness"}) {
		t.Fatalf("an untainted run's evidence: %v", evidence)
	}
	if world.effect.count() != 0 {
		t.Fatal("the effect ran before a decision")
	}
	select {
	case err := <-done:
		t.Fatalf("Authorize returned %v before a decision", err)
	default:
	}
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("Authorize did not return after the decision")
	}
	if presentations, reserves := world.gate.counts(); presentations != 2 || reserves != 1 || world.effect.count() != 1 {
		t.Fatalf("%d presentations, %d reserves, %d effects", presentations, reserves, world.effect.count())
	}
	resolved := world.emitter.next(t)
	channels := []string{}
	resolved.Decode("channels", &channels)
	if resolved.Type != HarnessEventApprovalResolved || !slices.Equal(channels, []string{"device"}) || resolved.Field("auto") != nil {
		t.Fatalf("resolved: %s %v", resolved.Type, channels)
	}

	// a denial refuses the action and runs nothing
	denied := newHarnessApprovalWorld(t, nil)
	deniedDone := denied.authorizeAsync(t)
	denied.emitter.next(t)
	denied.approvals.decide(denied.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusDenied)
	if err := <-deniedDone; !errors.Is(err, ErrHarnessApprovalRefused) || denied.effect.count() != 0 {
		t.Fatalf("a denial: %v, %d effects", err, denied.effect.count())
	}
}

// The safety classifier's automatic decision, channel auto, shows as the note with its verdict, never as the person's
// approval.
func TestHarnessAutomaticDecisionShownAsNote(t *testing.T) {
	score := 0.03
	world := newHarnessApprovalWorld(t, harnessTestVerdicts{verdict: &HarnessAutoVerdict{Reason: "nothing_injected", Score: &score}})
	done := world.authorizeAsync(t)
	world.emitter.next(t)
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, ApprovalStatusApproved)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	resolved := world.emitter.next(t)
	note := ""
	resolved.Decode("note", &note)
	verdict := &HarnessAutoVerdict{}
	if !resolved.Decode("auto", verdict) || verdict.Reason != "nothing_injected" || note != HarnessAutomaticDecisionNote {
		t.Fatalf("an automatic decision showed %s", harnessEventJson(t, resolved))
	}
	channels := []string{}
	resolved.Decode("channels", &channels)
	if slices.Contains(channels, "device") || slices.Contains(channels, "presence") || slices.Contains(channels, "harness") {
		t.Fatalf("an automatic decision showed as a person's: %v", channels)
	}
}

// SAFE's verdict, as a test fixes it.
type harnessTestVerdicts struct {
	verdict *HarnessAutoVerdict
}

func (self harnessTestVerdicts) Verdict(approvalId Id) (*HarnessAutoVerdict, error) {
	return self.verdict, nil
}

// A tainted run's outward action waits for a person on another approval-capable device or a presence key (I-9): a
// harness prompt's decision is presented to the gate again and counts for nothing, and the action passes only at a
// device's decision, its effect once.
func TestHarnessTaintedSendWaitsForPerson(t *testing.T) {
	world := newHarnessApprovalWorld(t, nil)
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	done := world.authorizeAsync(t)
	pending := world.emitter.next(t)
	evidence := []string{}
	pending.Decode("evidence", &evidence)
	if !slices.Equal(evidence, []string{"device", "presence"}) {
		t.Fatalf("a tainted run's evidence: %v", evidence)
	}
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, ApprovalStatusApproved)
	world.awaitPresentations(t, 2)
	select {
	case err := <-done:
		t.Fatalf("a harness prompt passed a tainted run's action: %v", err)
	default:
	}
	if world.effect.count() != 0 {
		t.Fatal("the effect ran on a harness prompt in a tainted run")
	}
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("a device's decision did not pass the action")
	}
	if presentations, reserves := world.gate.counts(); presentations != 3 || reserves != 1 || world.effect.count() != 1 {
		t.Fatalf("%d presentations, %d reserves, %d effects", presentations, reserves, world.effect.count())
	}
}

// With no gate every action is refused, and an action the gate holds for a person with no approvals wired is refused
// rather than left waiting; a request whose kind is not its action's is refused before the gate.
func TestHarnessAuthorizeFailsClosed(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	world := &harnessApprovalWorld{effect: &harnessTestEffect{}}
	ungated := newHarnessTestRun(t, runs, nil)
	if _, err := ungated.Authorize(context.Background(), world.request(t)); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("no gate: %v", err)
	}
	gate := &harnessTestGate{approvals: newHarnessTestApprovals(), runs: runs, approvalId: NewId()}
	unwaited := newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate})
	if _, err := unwaited.Authorize(context.Background(), world.request(t)); !errors.Is(err, ErrHarnessApprovalUnavailable) {
		t.Fatalf("no approvals: %v", err)
	}
	request := world.request(t)
	request.Kind = SidecarActionTaintedSend
	if _, err := unwaited.Authorize(context.Background(), request); !errors.Is(err, ErrSidecarActionInvalid) {
		t.Fatalf("a kind that is not its action's: %v", err)
	}
	if world.effect.count() != 0 {
		t.Fatal("a refused action ran its effect")
	}
}

// Witnesses a slow timer without changing native status.
type testStatusSlowHook struct{ toolCallIds chan string }

func (self *testStatusSlowHook) TurnStart(HarnessAgent) {}
func (self *testStatusSlowHook) TurnEnd(HarnessAgent)   {}
func (self *testStatusSlowHook) ToolCallSlow(_ HarnessAgent, id string, _ string) {
	self.toolCallIds <- id
}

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
	slowHook := &testStatusSlowHook{toolCallIds: make(chan string, 1)}
	harness := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{outward.Name: outward}, &HarnessArgs{
		Gate: approval.gate, Approvals: approval.approvals,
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
	select {
	case <-approval.gate.presented:
	case <-ctx.Done():
		t.Fatalf("the native outward call did not reach the gate: %v", ctx.Err())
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

// A wait is per call. A sibling's real work and a stale timer both matter,
// even if the model supplied the same call ID for both.
func TestStatusApprovalWaitKeepsActiveSiblingWorking(t *testing.T) {
	runId := NewId()
	line := &agentStatusLine{}
	outward := &HarnessCall{toolCallId: "same", toolName: "outward"}
	read := &HarnessCall{toolCallId: "same", toolName: "read"}
	note := func(call *HarnessCall, phase harnessToolActivity, state AgentState) {
		t.Helper()
		status := &AgentStatus{RunId: runId, State: AgentStateWorking, Activity: "working on a turn"}
		emits := line.noteToolActivityWithLock(status, call, phase, 200)
		if emits != (state != "") || emits && status.State != state {
			t.Fatalf("tool %q phase %v queued %t (%s), want %s", call.ToolName(), phase, emits, status.State, state)
		}
	}

	note(read, harnessToolStarted, "")
	note(outward, harnessToolStarted, "")
	note(outward, harnessToolWaiting, "")
	note(outward, harnessToolSlow, "")
	note(read, harnessToolSlow, AgentStateWorking)
	note(read, harnessToolFinished, AgentStateWaiting)
	note(read, harnessToolSlow, "")
	note(outward, harnessToolSlow, "")
	note(outward, harnessToolResumed, AgentStateWorking)
	note(outward, harnessToolFinished, "")
	note(outward, harnessToolSlow, "")
}

// Holds the first verified pending snapshot until the enrolled phone's decision
// lands. The subsequent gate presentation reads the actual signed terminal state.
type testHarnessPendingSnapshot struct {
	*harnessGateApprovals
	first     sync.Once
	pendingId chan Id
	resume    chan struct{}
}

func (self *testHarnessPendingSnapshot) Status(id Id) (*ApprovalStatus, error) {
	status, err := self.harnessGateApprovals.Status(id)
	if err == nil && status.State == ApprovalStatusPending {
		self.first.Do(func() {
			self.pendingId <- id
			<-self.resume
		})
	}
	return status, err
}

// The real gate surfaces a phone's denial or cancellation as a typed error
// when the Harness presents its original action again. Its view sees one
// matching resolution and the ledger retains zero reservations and effects.
func TestHarnessResolvesRealGateRefusal(t *testing.T) {
	for _, state := range []ApprovalStatusState{ApprovalStatusDenied, ApprovalStatusCancelled} {
		checkHarnessRealGateRefusal(t, state)
	}
}

// Checks one signed terminal outcome of the native gate.
func checkHarnessRealGateRefusal(t *testing.T, state ApprovalStatusState) {
	t.Helper()
	world := newTestApprovalWorld(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	approvals := &testHarnessPendingSnapshot{
		harnessGateApprovals: &harnessGateApprovals{gate: world.gate},
		pendingId:            make(chan Id, 1), resume: make(chan struct{}),
	}
	release := sync.OnceFunc(func() { close(approvals.resume) })
	defer release()
	emitter := newHarnessUiTestEmitter()
	run := newHarnessTestRun(t, world.runs, &HarnessRunArgs{
		RunId: world.runId, AgentId: world.agentId, Gate: world.gate, Approvals: approvals, Emit: emitter.emit,
	})
	action := world.mailAction("review@example.test")
	request := &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: action, PolicyRisk: SidecarRiskNormal, Effect: world.effect}
	done := make(chan error, 1)
	go func() {
		_, err := run.Authorize(ctx, request)
		done <- err
	}()
	var id Id
	select {
	case id = <-approvals.pendingId:
	case <-ctx.Done():
		t.Fatalf("wait for the real pending approval: %v", ctx.Err())
	}
	stored, err := ParseStoredApprovalRequest(world.state(id).Request)
	if err != nil || stored.ApprovalId() != id || !slices.Equal(stored.Request.GetRunId(), world.runId.Bytes()) ||
		!slices.Equal(stored.Request.GetAgentId(), world.agentId.Bytes()) || !slices.Equal(stored.Action.Bytes, action.Bytes) {
		t.Fatalf("the gate filed a different request or action: %v", err)
	}
	wantErr := ErrApprovalDenied
	verdict, uses := protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, uint32(0)
	if state == ApprovalStatusCancelled {
		wantErr = ErrApprovalCancelled
		verdict, uses = protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1
	}
	signed := world.decision(stored, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, uses)
	world.log.putDecision(id, signed)
	if err := world.inbox.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if state == ApprovalStatusCancelled {
		cancelBytes, err := proto.Marshal(world.signedCancel(world.spend.phone, id))
		if err != nil {
			t.Fatal(err)
		}
		cancelledId, err := world.inbox.ReceiveCancel(ctx, cancelBytes)
		if err != nil || cancelledId != id {
			t.Fatalf("the approver's signed cancellation did not land: %v", err)
		}
	}
	if world.status(id) != state {
		t.Fatalf("the ledger did not accept the phone's %s decision", state)
	}
	release()
	select {
	case err = <-done:
	case <-ctx.Done():
		t.Fatalf("the Harness stayed in the real terminal gate: %v", ctx.Err())
	}
	rows := world.state(id)
	calls, effects := world.effect.counts()
	if calls != 0 || effects != 0 || len(rows.Reserves) != 0 || len(rows.Outcomes) != 0 ||
		len(rows.Decisions) != 1 || !slices.Equal(rows.Decisions[0], signed) || world.log.filedCount() != 1 {
		t.Fatal("the phone's terminal decision lost its signed record, reserved a use, repeated a request or ran an effect")
	}
	if !errors.Is(err, wantErr) || !errors.Is(err, ErrHarnessApprovalRefused) || len(emitter.events) != 2 {
		t.Errorf("terminal gate status %s returned %v with %d native events, want both refusal causes and one pending/resolved pair", state, err, len(emitter.events))
		return
	}
	pending, resolved := emitter.events[0], emitter.events[1]
	var pendingId, resolvedId, resolvedState string
	if pending.Type != HarnessEventApprovalPending || resolved.Type != HarnessEventApprovalResolved ||
		!pending.Decode("approvalId", &pendingId) || !resolved.Decode("approvalId", &resolvedId) ||
		pendingId != id.String() || resolvedId != pendingId || !resolved.Decode("state", &resolvedState) || resolvedState != string(state) {
		t.Fatal("the Harness closed a different approval or reported a different terminal state")
	}
	t.Logf("the signed %s decision closed its exact native approval without a reservation or effect", state)
}
