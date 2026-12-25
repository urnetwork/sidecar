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
}

// A named trigger, without a timer or any ordinary UI response.
func (self *testHumanWaiting) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.opened <- request.NotAfterMs
	select {
	case <-self.release:
		if self.notHere {
			return nil, ErrHumanInputNotHere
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

// Give every parked call its own run, host and deadline.
func testHumanInputParkedNative(t *testing.T, action string) {
	t.Helper()
	const sample = "synthetic-private-park-test"
	host := &testHumanWaiting{
		testHumanHost: testHumanHost{text: sample, declined: action == "decline"},
		opened:        make(chan int64, 1), release: make(chan struct{}), notHere: action == "not_here",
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
	if err := agent.Run().ParkUnder("K-86", deadline); err != nil {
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
	log.until(t, HarnessEventAgentSettled)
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
	case "expire":
		wanted = HarnessParkedExpired
	}
	if action == "expire" {
		world.clock.Advance(time.Minute)
	} else {
		close(host.release)
	}
	events = log.until(t, HarnessEventCallResumed)
	resolved := events[len(events)-1].ParkedCall()
	if resolved == nil || resolved.Id != record.Id || resolved.Outcome != wanted || resolved.Need != need {
		t.Fatalf("unexpected outcome for %s", action)
	}
	log.until(t, HarnessEventAgentSettled)
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil || bytes.Contains(data, []byte(sample)) || bytes.Contains(data, []byte("first.example")) {
			t.Fatal("a private response reached an ordinary event")
		}
	}
	if (action == "submit" && (effects.Load() != 1 || checks.Load() != 2)) || (action != "submit" && effects.Load() != 0) {
		t.Fatal("effect was repeated or authorized by the wrong request")
	}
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
