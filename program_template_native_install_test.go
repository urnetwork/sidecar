//go:build !ios_extension && !sidecar_http

// How a device that asked for an install waits for the enclave's first run (DESIGN-COMPUTE §41.29).
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A clock whose one wait is over only where the test says so.
type testTemplateWaitClock struct {
	RealClock
	over  bool
	asked []time.Duration
}

// See Clock.
func (self *testTemplateWaitClock) After(timeout time.Duration) <-chan time.Time {
	self.asked = append(self.asked, timeout)
	fired := make(chan time.Time, 1)
	if self.over {
		fired <- time.Time{}
	}
	return fired
}

// The record of one install, which moves on to its next state after each read and says so.
type testTemplateWaitInstalls struct {
	states    []*programTemplateInstallEnd
	reads     int
	changes   chan struct{}
	listening bool
}

// See programTemplateInstalls.
func (self *testTemplateWaitInstalls) templateInstallEnd(context.Context, Id, Id, string) (*programTemplateInstallEnd, error) {
	return nil, nil
}

// See programTemplateInstalls.
func (self *testTemplateWaitInstalls) templateInstallState(context.Context, Id, Id) (*programTemplateInstallEnd, error) {
	state := self.states[min(self.reads, len(self.states)-1)]
	self.reads++
	if self.reads < len(self.states) {
		self.changes <- struct{}{}
	}
	return state, nil
}

// See programTemplateInstalls.
func (self *testTemplateWaitInstalls) templateInstallChanges(changes chan struct{}) (func(), error) {
	self.changes, self.listening = changes, true
	return func() { self.listening = false }, nil
}

// The device answers with what the first run came to once the record holds its end, however late in the settings' wait,
// and only after that wait that the run is still going on.
func TestProgramTemplateDeviceWaitsForTheFirstRun(t *testing.T) {
	const wait = 7 * time.Minute
	entry := NewId()
	state := func(outcome, words string) *programTemplateInstallEnd {
		end := &programTemplateInstallEnd{entry: entry, program: Id{1}, schedule: Id{2}, branch: "ur/guardrails/install", outcome: outcome, words: words}
		if outcome == ProgramScheduleCompleted {
			end.record = &ProgramTemplateInstallRecord{Entry: entry, Branch: end.branch, Findings: 3, Pull: "1"}
		}
		return end
	}
	const installed, refused = "Guardrails: installed in pull request #1, 3 findings recorded", "Guardrails: api/generated.go holds a secret. Nothing was pushed."
	unclaimed, running := state("", ""), state(ProgramScheduleRunning, "")
	for name, test := range map[string]struct {
		states []*programTemplateInstallEnd
		over   bool
		// what the answer holds, or the error and its words
		words string
		err   error
	}{
		"ended before it asked":  {states: []*programTemplateInstallEnd{state(ProgramScheduleCompleted, installed)}, words: installed},
		"ends as it waits":       {states: []*programTemplateInstallEnd{unclaimed, running, running, state(ProgramScheduleCompleted, installed)}, words: installed},
		"stops as it waits":      {states: []*programTemplateInstallEnd{running, state(ProgramScheduleStopped, refused)}, words: refused, err: ErrProgramTemplateInstallStopped},
		"takes too long":         {states: []*programTemplateInstallEnd{running, state(ProgramSchedulePausedTimeout, "")}, err: ErrProgramTemplateInstallStopped},
		"goes on after the wait": {states: []*programTemplateInstallEnd{running}, over: true, err: errTemplateInstallRunning},
	} {
		clock, installs := &testTemplateWaitClock{over: test.over}, &testTemplateWaitInstalls{states: test.states}
		native := &programTemplateNative{device: &Sidecar{settings: &SidecarSettings{Program: &ProgramSettings{scheduleClock: clock}}},
			settings: &ProgramSettings{TemplateInstallWaitTimeout: wait}, installs: installs}
		view := &programTemplateNativeView{programTemplateNativeGuest: programTemplateNativeGuest{native: native, checkout: ProgramTemplateCheckout{InstallEntryId: entry}}}
		result, err := view.Receipt(t.Context())
		if !errors.Is(err, test.err) {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		if test.err != nil && (result != nil || !strings.Contains(err.Error(), test.words)) {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		if test.err == nil && (result == nil || result.Words != test.words || result.Pull != "1" || result.Findings != 3 || result.Branch != "ur/guardrails/install" || result.Running) {
			t.Fatalf("%s: %+v", name, result)
		}
		// one wait for all its looks, no look more than the record moved, and nobody listens afterwards
		if len(clock.asked) != 1 || clock.asked[0] != wait || installs.reads != len(test.states) || installs.listening {
			t.Fatalf("%s: waits of %v, %d reads, listening %t", name, clock.asked, installs.reads, installs.listening)
		}
	}
}
