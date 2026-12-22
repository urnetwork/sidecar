//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Complete native-loop waits using only a synthetic private host.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Hold a private presence dialog open while the run does other work.
type testHumanWaiting struct {
	testHumanHost
	opened  chan int64
	release chan struct{}
}

// A named trigger, without a timer or any ordinary UI response.
func (self *testHumanWaiting) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.opened <- request.NotAfterMs
	select {
	case <-self.release:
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

// The earlier schedule cap ends the request.
func TestHumanInputParkedNativeExpired(t *testing.T) {
	testHumanInputParkedNative(t, "expire")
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
		opened:        make(chan int64, 1), release: make(chan struct{}),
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
	if record == nil || record.Row != "K-100" || record.ApprovalId != (Id{}) || record.WaitingOn != harnessHumanWaitingOn || !record.Expires.Equal(deadline) {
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
	wanted := HarnessParkedRan
	switch action {
	case "change":
		wanted = HarnessParkedRefused
	case "decline":
		wanted = HarnessParkedDenied
	case "expire":
		wanted = HarnessParkedExpired
	}
	switch action {
	case "expire":
		world.clock.Advance(time.Minute)
	case "overnight":
		world.clock.Advance(settings.RunLifetime + time.Hour)
		close(host.release)
	default:
		close(host.release)
	}
	events = log.until(t, HarnessEventCallResumed)
	resolved := events[len(events)-1].ParkedCall()
	if resolved == nil || resolved.Id != record.Id || resolved.Outcome != wanted {
		t.Fatalf("unexpected outcome for %s", action)
	}
	log.until(t, HarnessEventAgentSettled)
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil || bytes.Contains(data, []byte(sample)) || bytes.Contains(data, []byte("first.example")) {
			t.Fatal("a private response reached an ordinary event")
		}
	}
	answered := action == "submit" || action == "overnight"
	if (answered && (effects.Load() != 1 || checks.Load() != 2)) || (!answered && effects.Load() != 0) {
		t.Fatal("effect was repeated or authorized by the wrong request")
	}
	if answered && (agent.Name() == "" || host.prompt.AgentName != agent.Name()) {
		t.Fatal("the dialog does not name the agent that asks")
	}
}
