//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Complete native-loop waits using only a synthetic private host.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Hold a private presence dialog open while the run does other work.
type testHumanWaiting struct {
	testHumanHost
	opened  chan int64
	notHere bool
	release chan struct{}
	// the request's own id, readable once opened answered
	request Id
	// the device lost its standing with the dialog open
	gone bool
}

// A named trigger, without a timer or any ordinary UI response.
func (self *testHumanWaiting) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.request = request.RequestId
	self.opened <- request.NotAfterMs
	select {
	case <-self.release:
		if self.notHere {
			return nil, ErrHumanInputNotHere
		}
		if self.gone {
			return nil, ErrHumanInputUnavailable
		}
		return self.testHumanHost.Prompt(ctx, request)
	case <-ctx.Done():
		return nil, ErrHumanInputDeclined
	}
}

// An independent call must finish before the private prompt is answered.
// The same call must reacquire admission and can consume the proof once
// only. A changed destination, decline or earlier schedule cap runs nothing.
func TestHumanInputParkedNative(t *testing.T) {
	testHumanInputParkedNative(t, "submit")
}

// A changed destination cannot consume the original proof.
func TestHumanInputParkedNativeChanged(t *testing.T) {
	testHumanInputParkedNative(t, "change")
}

// A declined request must leave the effect untouched.
func TestHumanInputParkedNativeDeclined(t *testing.T) {
	testHumanInputParkedNative(t, "decline")
}

// Where the person can't answer, the call is refused and not declined, and
// its events say what it was refused for.
func TestHumanInputParkedNativeNotHere(t *testing.T) {
	testHumanInputParkedNative(t, "not_here")
}

// The earlier schedule cap ends the request.
func TestHumanInputParkedNativeExpired(t *testing.T) {
	testHumanInputParkedNative(t, "expire")
}

// A device that lost its standing with the dialog open answers nothing, and the person declined nothing.
func TestHumanInputParkedNativeGone(t *testing.T) {
	testHumanInputParkedNative(t, "gone")
}

// The broker's run ended with the dialog open, long before the request's own deadline.
func TestHumanInputParkedNativeEnded(t *testing.T) {
	testHumanInputParkedNative(t, "end")
}

// With no schedule cap the prompt waits as an approval does (K-100): it is still open past the eight hours a value may
// be held, and the answer runs the call.
func TestHumanInputParkedNativeOvernight(t *testing.T) {
	testHumanInputParkedNative(t, "overnight")
}

// Give every parked call its own run, host and deadline.
func testHumanInputParkedNative(t *testing.T, action string) {
	t.Helper()
	const sample = "synthetic-private-park-test"
	host := &testHumanWaiting{
		testHumanHost: testHumanHost{text: sample, declined: action == "decline"},
		opened:        make(chan int64, 1), release: make(chan struct{}), notHere: action == "not_here", gone: action == "gone",
	}
	var input *HumanInput
	var checks, effects, other atomic.Int32
	tools := map[string]*HarnessToolSpec{
		"write": harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			call.Run().humanInput.Store(input)
			request := HumanInputRequest{
				RunId: call.Run().Id(), AgentId: call.AgentId(), Tool: "fixture", Call: "stand-in",
				Destination: HumanDestination{Origin: "https://first.example:443"},
			}
			if checks.Add(1) > 1 && action == "change" {
				request.Destination.Origin = "https://second.example:443"
			}
			field := HumanInputField{Kind: "text", Label: "synthetic field"}
			values, err := input.resolve(ctx, request, []HumanInputField{field})
			if err != nil {
				return nil, err
			}
			defer values.close()
			if string(values.byField[field]) != sample {
				return nil, ErrHumanInputField
			}
			effects.Add(1)
			return &HarnessToolResult{Text: "sent", Trust: HarnessToolTrusted}, nil
		}),
		"read": harnessLoopTool("read", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
			other.Add(1)
			return &HarnessToolResult{Text: "independent", Trust: HarnessToolTrusted}, nil
		}),
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Clock = world.clock
	var err error
	input, err = NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	deadline := world.clock.Now().Add(time.Minute)
	if action == "overnight" {
		deadline = world.clock.Now().Add(DefaultHarnessSettings().ParkedCallTimeout)
	} else if err := agent.Run().ParkUnder("K-86", deadline); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessToolsCall([3]string{"secret", "write", `{"path":"a"}`}, [3]string{"other", "read", `{"path":"b"}`}),
		harnessTextCall("waiting"), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "perform two synthetic calls")
	events := log.until(t, HarnessEventCallParked)
	record := events[len(events)-1].ParkedCall()
	if record == nil || record.Row != "K-100" || record.ApprovalId != (Id{}) || record.WaitingOn != harnessHumanWaitingOn ||
		record.Need != HarnessNeedPrivateInput || record.NeedOf != "" || !record.Expires.Equal(deadline) {
		t.Fatal("private wait lost its own row, text or deadline")
	}
	waiting := append(events, log.until(t, HarnessEventAgentSettled)...)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case signedDeadline := <-host.opened:
		if signedDeadline != deadline.UnixMilli() {
			t.Fatal("the secure device saw a different deadline")
		}
	case <-t.Context().Done():
		t.Fatal("secure host was not called")
	}
	receipt := testHarnessAskToolText(t, world.router.made()[1], "secret")
	if effects.Load() != 0 || other.Load() != 1 || !strings.Contains(receipt, harnessHumanWaitingOn) || strings.Contains(receipt, "stand-in") {
		t.Fatal("parking blocked other work or exposed the private request")
	}
	wanted, need := HarnessParkedRan, HarnessNeedPrivateInput
	switch action {
	case "change":
		wanted = HarnessParkedRefused
	case "not_here":
		wanted, need = HarnessParkedRefused, HarnessNeedPrivateInputNotHere
	case "decline":
		wanted = HarnessParkedDenied
	case "expire", "gone", "end":
		wanted = HarnessParkedExpired
	}
	switch action {
	case "expire":
		world.clock.Advance(time.Minute)
	case "overnight":
		world.clock.Advance(settings.RunLifetime + time.Hour)
		close(host.release)
	case "end":
		input.EndRun(agent.Run().Id())
	default:
		close(host.release)
	}
	events = log.until(t, HarnessEventCallResumed)
	resolved := events[len(events)-1].ParkedCall()
	if resolved == nil || resolved.Id != record.Id || resolved.Outcome != wanted || resolved.Need != need {
		t.Fatalf("unexpected outcome for %s", action)
	}
	log.until(t, HarnessEventAgentSettled)
	events = append(waiting, events...)
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil || bytes.Contains(data, []byte(sample)) || bytes.Contains(data, []byte(host.request.String())) {
			t.Fatal("a private response, or what a dialog answers by, reached an event")
		}
		// where the value goes is the dialog's alone to say (DESIGN-COMPUTE 7.6)
		if bytes.Contains(data, []byte("first.example")) {
			t.Fatal("the private request reached an event")
		}
	}
	testHumanInputEnd(t, world, agent, events, action)
	answered := action == "submit" || action == "overnight"
	if (answered && (effects.Load() != 1 || checks.Load() != 2)) || (!answered && effects.Load() != 0) {
		t.Fatal("effect was repeated or authorized by the wrong request")
	}
	if answered && (agent.Name() == "" || host.prompt.AgentName != agent.Name()) {
		t.Fatal("the dialog does not name the agent that asks")
	}
}

// The run's views see one wait and its end, the end before the call resumes, and the record holds the end alone.
func testHumanInputEnd(t *testing.T, world *harnessTestWorld, agent HarnessAgent, events []*HarnessEvent, action string) {
	t.Helper()
	state, filled, why := HarnessHumanInputAnswered, HarnessHumanFilledTyped, ""
	switch action {
	case "change":
		state, filled, why = HarnessHumanInputDeclined, "", harnessHumanWhyChanged
	case "decline":
		state, filled, why = HarnessHumanInputDeclined, "", harnessHumanWhyDeclined
	case "expire":
		state, filled, why = HarnessHumanInputDeclined, "", harnessHumanWhyExpired
	case "gone", "end", "not_here":
		state, filled, why = HarnessHumanInputDeclined, "", harnessHumanWhyEnded
	}
	shown := testHumanInputEvents(events)
	if len(shown) != 2 || shown[0].State != HarnessHumanInputWaiting || shown[0].CallId != "secret" || shown[0].RunId != agent.Run().Id() {
		t.Fatalf("%d private input events for one wait", len(shown))
	}
	entries := testHumanInputEntries(t, world.journal, agent.Run().Id())
	if len(entries) != 1 {
		t.Fatalf("%d record entries for one stand-in", len(entries))
	}
	for _, input := range []*HarnessHumanInput{shown[1], testHumanInputEntry(t, entries[0])} {
		if input.State != state || input.Why != why || input.CallId != "secret" || len(input.Fields) != 1 || input.Fields[0].Filled != filled {
			t.Fatalf("%s ended as %+v", action, input)
		}
	}
	// events ends at call_resumed
	if events[len(events)-1].Type != HarnessEventCallResumed {
		t.Fatal("the stand-in's end came after its call resumed")
	}
}

// Only a no given in time counts toward "declined twice" (HUMAN-1). A host says the same where the request's time ran out
// while it checked the person's presence, which it can see before the call's own end is known.
func TestHumanInputParkedLateNoIsNoDecline(t *testing.T) {
	for _, late := range []bool{false, true} {
		clock := newIdentityTestClock()
		settings := DefaultHumanInputSettings()
		settings.DeviceId = NewId()
		settings.Clock = clock
		settings.Host = &testHumanLateHost{ask: func() {
			if late {
				clock.advance(time.Minute)
			}
		}}
		input, err := NewHumanInput(settings)
		if err != nil {
			t.Fatal(err)
		}
		runId, field := NewId(), HumanInputField{Kind: "token", Label: "Fresh"}
		input.stateLock.Lock()
		run, err := input.runWithLock(runId)
		input.stateLock.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		pending := &harnessHumanPrompt{input: input, run: run, ready: make(chan struct{}), request: HumanInputRequest{
			RequestId: NewId(), DeviceId: settings.DeviceId, RunId: runId, Fields: []HumanInputField{field},
			NotAfterMs: clock.Now().Add(time.Minute).UnixMilli(),
		}}
		pending.ask(t.Context())
		<-pending.ready
		why, count := harnessHumanWhyDeclined, 1
		if late {
			why, count = harnessHumanWhyEnded, 0
		}
		input.stateLock.Lock()
		declined := run.declines[field]
		input.stateLock.Unlock()
		if pending.unanswered != why || declined != count {
			t.Errorf("a no after the deadline %t: %q, and %d declines counted", late, pending.unanswered, declined)
		}
		input.EndRun(runId)
	}
}

// Says no once ask returned.
type testHumanLateHost struct {
	testHumanHost
	ask func()
}

func (self *testHumanLateHost) Prompt(context.Context, *HumanInputRequest) (*HumanInputAnswer, error) {
	self.ask()
	return nil, ErrHumanInputDeclined
}

// A device without a private dialog refuses the call at once, and its result
// says so by an id beside the words.
func TestHumanInputRefusedNotHere(t *testing.T) {
	tools := map[string]*HarnessToolSpec{
		"write": harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			request := HumanInputRequest{RunId: call.Run().Id(), AgentId: call.AgentId(), Tool: "fixture", Call: "stand-in"}
			_, err := (*HumanInput)(nil).resolve(ctx, request, []HumanInputField{{Kind: "text", Label: "synthetic field"}})
			return nil, fmt.Errorf("fixture: %w", err)
		}),
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"secret", "write", `{"path":"a"}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "perform one synthetic call")
	events := log.until(t, HarnessEventToolExecutionEnd)
	result := struct {
		Details struct {
			Need HarnessCallNeed `json:"need"`
		} `json:"details"`
	}{}
	isError := false
	ended := events[len(events)-1]
	if !ended.Decode("result", &result) || !ended.Decode("isError", &isError) || !isError || result.Details.Need != HarnessNeedPrivateInputNotHere {
		t.Fatalf("the refused call ended as %s", ended.Field("result"))
	}
	log.until(t, HarnessEventAgentSettled)
	if details := harnessNeedDetailsOf(ErrHumanInputUnavailable); details != nil {
		t.Fatalf("a failure of another kind names %s", details)
	}
}

// Every kind of parked call has an id of its own, whatever its words say.
func TestHarnessCallNeed(t *testing.T) {
	for _, test := range []struct {
		parked harnessParkedError
		need   HarnessCallNeed
		needOf string
	}{
		{parked: harnessParkedError{HumanId: NewId()}, need: HarnessNeedPrivateInput, needOf: ""},
		{parked: harnessParkedError{ApprovalId: NewId()}, need: HarnessNeedApproval, needOf: ""},
		{parked: harnessParkedError{File: &fileHoldWait{path: "notes.md", reason: "words"}}, need: HarnessNeedFile, needOf: "notes.md"},
		{parked: harnessParkedError{Dialog: &HarnessUiRequest{Method: HarnessUiDisclosure, DisclosureId: "inference:none"}}, need: HarnessNeedDisclosure, needOf: "inference:none"},
		{parked: harnessParkedError{Dialog: &HarnessUiRequest{Method: HarnessUiConnect}}, need: HarnessNeedConnection, needOf: ""},
		{parked: harnessParkedError{Dialog: &HarnessUiRequest{Method: HarnessUiConfirm}}, need: HarnessNeedConfirmation, needOf: ""},
	} {
		if need, needOf := test.parked.need(); need != test.need || needOf != test.needOf {
			t.Errorf("%s has the need %q of %q", test.parked.Error(), need, needOf)
		}
	}
}
