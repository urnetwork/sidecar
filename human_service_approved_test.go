//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

// A service_call with a stand-in in a run that read outside content waits for its person twice, for its approval and then
// for the private input (DESIGN-COMPUTE 37.15, 37.20): over the native loop of human_park_test.go and the real gate of
// record_approval_state_test.go, with the request alone played.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// The write's own effect with its request played: it keeps each body that would have left.
type testHumanServiceEffect struct {
	*serviceWriteEffect
	sent *[]string
}

// See SidecarEffect.
func (self *testHumanServiceEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	target, err := self.judgment.call.Url()
	if err != nil {
		return nil, serviceNotDone(err)
	}
	body, _, err := self.component.humanBody(ctx, self.judgment.call, target, self.arguments)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		self.err = serviceNotDone(serviceHumanRefusal(err))
		return nil, self.err
	}
	*self.sent = append(*self.sent, string(body))
	self.result = &ServiceWriteResult{Status: 200}
	return []byte("sent"), nil
}

// The call goes once with what the person typed, and its approval is used by that request, not by the wait before it.
func TestHumanInputServiceApprovedThenAnswered(t *testing.T) {
	testHumanInputServiceApproved(t, false)
}

// A person who approved the call and then declines its private input sent nothing, and used no approval.
func TestHumanInputServiceApprovedThenDeclined(t *testing.T) {
	testHumanInputServiceApproved(t, true)
}

// One call from its approval to the end of its private dialog.
func testHumanInputServiceApproved(t *testing.T, declined bool) {
	t.Helper()
	const sample = "synthetic-private-approved-test"
	host := &testHumanWaiting{testHumanHost: testHumanHost{text: sample, declined: declined}, opened: make(chan int64, 1), release: make(chan struct{})}
	approvals := newTestApprovalWorld(t)
	approvals.lookups[SidecarActionServiceWrite] = approvals.effect.lookup
	var input *HumanInput
	var component *ServiceComponent
	call := &ServiceCall{RepoId: NewId(), Label: "registry", Service: "registry", Method: "POST", Host: "first.example", Path: "/login", HasBody: true,
		Body: `{"password":"⟦ask:password:Registry⟧"}`, Class: ServiceRuleWrite}
	sent := []string{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			native, _ := HarnessCallFromContext(ctx)
			native.Run().humanInput.Store(input)
			env := &ServiceToolEnv{
				AgentId: native.AgentId(), RunId: native.Run().Id(), Tainted: func() bool { return true },
				Authorize: func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
					request.Effect = &testHumanServiceEffect{serviceWriteEffect: request.Effect.(*serviceWriteEffect), sent: &sent}
					return native.Run().Authorize(ctx, request)
				},
			}
			return component.writeOutward(ctx, env, &serviceJudgment{call: call}, &serviceCallArguments{env: env, input: input, human: true})
		}),
	}, &HarnessArgs{Gate: approvals.gate, Approvals: &harnessGateApprovals{gate: approvals.gate}})
	// one present time for the approval's and the call's bounds
	world.clock.Advance(approvals.clock.Now().Sub(world.clock.Now()))
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Clock = world.clock
	created, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	input = created
	limits := DefaultOauthSettings()
	component = &ServiceComponent{
		settings: limits, rates: newServiceRates(limits, world.clock), clock: world.clock, safety: DefaultSafetySettings(),
		secrets: func() (*SecretMatcher, error) { return nil, nil },
	}
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"login", "write", `{"path":"a"}`}), harnessTextCall("waiting"), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "sign in to the registry")
	events := log.until(t, HarnessEventCallParked)
	card := events[len(events)-1].ParkedCall()
	if card == nil || card.Row != "K-59" || card.ApprovalId == (Id{}) {
		t.Fatalf("the call waits as %+v, want its approval first", card)
	}
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(host.opened) != 0 {
		t.Fatal("the private dialog opened before the call was approved")
	}

	request, err := ParseStoredApprovalRequest(approvals.state(card.ApprovalId).Request)
	if err != nil {
		t.Fatal(err)
	}
	approvals.log.putDecision(card.ApprovalId, approvals.approve(request))
	if err := approvals.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	events = append(events, log.until(t, HarnessEventCallParked)...)
	if waiting := events[len(events)-1].ParkedCall(); waiting.Id != card.Id || waiting.Row != "K-100" || waiting.ApprovalId != (Id{}) {
		t.Fatalf("the approved call waits as %+v, want its private input", waiting)
	}
	testAwait(t, host.opened, "private dialog")
	if reserves, status := approvals.state(card.ApprovalId).Reserves, approvals.status(card.ApprovalId); len(reserves) != 0 || status != ApprovalStatusApproved {
		t.Fatalf("a call that waits for its private input used its approval: %d uses, %s", len(reserves), status)
	}
	close(host.release)
	events = append(events, log.until(t, HarnessEventCallResumed)...)
	wantOutcome, wantStatus, wantSent := HarnessParkedRan, ApprovalStatusSpent, 1
	if declined {
		wantOutcome, wantStatus, wantSent = HarnessParkedDenied, ApprovalStatusApproved, 0
	}
	if outcome := events[len(events)-1].ParkedCall().Outcome; outcome != wantOutcome {
		t.Fatalf("the call ended %s, want %s", outcome, wantOutcome)
	}
	log.until(t, HarnessEventAgentSettled)
	if len(sent) != wantSent || wantSent == 1 && sent[0] != `{"password":"`+sample+`"}` {
		t.Fatalf("%d requests left as typed, want %d", len(sent), wantSent)
	}
	if reserves, status := approvals.state(card.ApprovalId).Reserves, approvals.status(card.ApprovalId); len(reserves) != wantSent || status != wantStatus {
		t.Fatalf("the approval ends with %d uses, %s, want %d, %s", len(reserves), status, wantSent, wantStatus)
	}

	// the card closes once, as approved, when the call goes on to its private input
	resolved := 0
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil || bytes.Contains(data, []byte(sample)) {
			t.Fatal("the private input reached an event")
		}
		var id, state string
		if event.Type == HarnessEventApprovalResolved && event.Decode("approvalId", &id) && id == card.ApprovalId.String() {
			if !event.Decode("state", &state) || state != string(ApprovalStatusApproved) {
				t.Fatalf("the card closed as %q", state)
			}
			resolved += 1
		}
	}
	if resolved != 1 {
		t.Fatalf("the card closed %d times", resolved)
	}
}

// A call with nothing left to ask, its value kept for the run, is filled once ahead of its approval's use: the request
// takes that body, unless the run read outside content meanwhile, and a body no request took is erased.
func TestHumanInputServiceFilledAhead(t *testing.T) {
	host := &testHumanHost{text: "fictional value", use: HumanInputUseRun}
	input := newTestHuman(t, host)
	tainted := false
	env := &ServiceToolEnv{RunId: NewId(), Tainted: func() bool { return tainted }}
	defer input.EndRun(env.RunId)
	component := &ServiceComponent{settings: DefaultOauthSettings()}
	call := &ServiceCall{RepoId: NewId(), Method: "POST", Host: "first.example", Path: "/login", HasBody: true,
		Body: `{"password":"⟦ask:password:Registry⟧"}`, Class: ServiceRuleWrite}
	target, err := call.Url()
	if err != nil {
		t.Fatal(err)
	}
	arguments := &serviceCallArguments{env: env, input: input, human: true}
	effect := &serviceWriteEffect{component: component, env: env, judgment: &serviceJudgment{call: call}, arguments: arguments}
	for range 2 {
		if err := effect.Ask(t.Context()); err != nil {
			t.Fatal(err)
		}
		body, _, err := component.humanBody(t.Context(), call, target, arguments)
		if err != nil || string(body) != `{"password":"fictional value"}` || arguments.asked != nil {
			t.Fatalf("the request took %d bytes: %v", len(body), err)
		}
	}
	if host.calls != 1 {
		t.Fatalf("the person was asked %d times for a value they kept for the run", host.calls)
	}

	if err := effect.Ask(t.Context()); err != nil {
		t.Fatal(err)
	}
	filled := arguments.asked.filled
	tainted = true
	if _, _, err := component.humanBody(t.Context(), call, target, arguments); !errors.Is(err, ErrHumanInputDeclined) || !bytes.Equal(filled, make([]byte, len(filled))) {
		t.Fatalf("a run that read outside content since sent a value kept before: %v", err)
	}
	tainted = false
	if err := effect.Ask(t.Context()); err != nil {
		t.Fatal(err)
	}
	filled = arguments.asked.filled
	arguments.forgetAsked()
	if arguments.asked != nil || !bytes.Equal(filled, make([]byte, len(filled))) {
		t.Fatal("a filled body that no request took stays")
	}
}

// The approved calls kept in memory; err where the device cannot read them.
type testServiceEffectsKept struct {
	ServiceEffectEntries
	entries map[string]*ServiceEffectEntry
	err     error
}

// See ServiceEffectEntries.
func (self *testServiceEffectsKept) Find(effectKey []byte) (*ServiceEffectEntry, error) {
	return self.entries[string(effectKey)], self.err
}

// A call whose use was reserved before a crash asks for its private input again only where its request never left: one that
// may have left answers what this device kept of it, and what the person typed would go nowhere.
func TestHumanInputServiceAskedAgainWhereNothingLeft(t *testing.T) {
	kept := &testServiceEffectsKept{entries: map[string]*ServiceEffectEntry{
		"sending":  {Format: serviceEffectFormat},
		"answered": {Format: serviceEffectFormat, Result: &ServiceWriteResult{Status: 200}},
	}}
	arguments := &serviceCallArguments{human: true}
	effect := &serviceWriteEffect{component: &ServiceComponent{entries: kept}, arguments: arguments}
	native := harnessCallContext(t.Context(), &HarnessCall{})
	for key, want := range map[string]bool{"": true, "reserved": true, "sending": false, "answered": false} {
		if asks := effect.Asks(native, []byte(key)); asks != want {
			t.Errorf("a call with the use %q asks %t", key, asks)
		}
	}
	kept.err = errors.New("the state does not open")
	if effect.Asks(native, []byte("reserved")) {
		t.Error("a call whose earlier use cannot be read asks the person")
	}
	kept.err, arguments.asked = nil, &serviceAskedBody{}
	if effect.Asks(native, []byte("reserved")) {
		t.Error("a call asks again for what it has")
	}
}
