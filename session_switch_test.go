//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// Switch from one device to another (DESIGN-COMPUTE §7.10, §24.7): what it does where the new run doesn't start, and where the old one
// grows meanwhile. External, on session_continue_test.go's hosts.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A laptop whose agent answered once, a phone, and the claim that they share.
func newTestSessionSwitch(t *testing.T) (*testSessionHarnessHost, sidecar.HarnessAgent, *testSessionHarnessHost, *sidecar.SwitchForTest) {
	t.Helper()
	world := newTestRecordWorld(t)
	laptop, phone := newTestSessionHarnessHost(t, world, false), newTestSessionHarnessHost(t, world, false)
	agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
	if err != nil {
		t.Fatal(err)
	}
	laptop.prompt(agent, "Hello.")
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	return laptop, agent, phone, sidecar.NewSwitchForTest(t, phone.continues, agent.Run().Id())
}

// The new run doesn't start: the session is free again at once, for a second try and for the device that had it.
func TestSessionSwitchTriesAgain(t *testing.T) {
	for _, isLeft := range []bool{true, false} {
		t.Run(map[bool]string{true: "the person leaves", false: "the run can't start"}[isLeft], func(t *testing.T) {
			_, agent, phone, session := newTestSessionSwitch(t)
			spec := &sidecar.SessionContinueSpec{RunId: agent.Run().Id()}
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			restore := func() {}
			session.During = func() {
				if isLeft {
					leave()
				} else {
					restore = session.BreakStart(phone.harness)
				}
			}
			continued, err := phone.continues.Continue(ctx, spec)
			restore()
			if err == nil || isLeft && !errors.Is(err, context.Canceled) {
				t.Fatalf("%+v, %v", continued, err)
			}
			if session.TakeCount != 1 || session.WentOn() {
				t.Fatalf("taken %d times, and the laptop reads that the session went on elsewhere", session.TakeCount)
			}

			continued, err = phone.continues.Continue(t.Context(), spec)
			if err != nil {
				t.Fatal("the second try:", err)
			}
			if !session.WentOn() {
				t.Fatal("the laptop doesn't read that the session went on")
			}
			taken, ok := phone.harness.Agent(continued.AgentId)
			if !ok {
				t.Fatal("no agent")
			}
			phone.prompt(taken, "Where were we?")
		})
	}
}

// The laptop's agent answered once more after the phone had read its run: the phone goes on from there.
func TestSessionSwitchTakesWhatCameMeanwhile(t *testing.T) {
	laptop, agent, phone, session := newTestSessionSwitch(t)
	session.During = func() {
		laptop.prompt(agent, "One more thing.")
		if err := laptop.record.Flush(t.Context()); err != nil {
			t.Error(err)
		}
	}
	continued, err := phone.continues.Continue(t.Context(), &sidecar.SessionContinueSpec{RunId: agent.Run().Id()})
	if err != nil {
		t.Fatal(err)
	}
	if session.TakeCount != 2 || !session.WentOn() {
		t.Fatalf("taken %d times", session.TakeCount)
	}
	taken, ok := phone.harness.Agent(continued.AgentId)
	if !ok {
		t.Fatal("no agent")
	}
	phone.prompt(taken, "Where were we?")
	requests := phone.router.made()
	if texts := testSessionContinueTexts(requests[len(requests)-1]); !slices.Contains(texts, "One more thing.") {
		t.Fatalf("the phone's agent reads %q", texts)
	}
}
