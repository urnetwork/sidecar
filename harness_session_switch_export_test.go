//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Switch on one device over a real claim, for the external tests of it (session_switch_test.go).
type SwitchForTest struct {
	// called once, as the session is taken
	During func()
	// how often it was taken
	TakeCount int

	t      *testing.T
	runId  Id
	oldOne *harnessSessionClaims
}

// Gives continues the claim of runId, which another device had last.
func NewSwitchForTest(t *testing.T, continues *SessionContinue, runId Id) *SwitchForTest {
	t.Helper()
	_, first, second := testSessionClaimPair(t, runId)
	self := &SwitchForTest{t: t, runId: runId, oldOne: first}
	lease, err := first.acquire(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	lease.release()
	continues.available = func(ctx context.Context, runId Id, writerId Id) (bool, bool, error) {
		return second.available(ctx, runId, lease.claim.Holder)
	}
	continues.takeOver = func(ctx context.Context, runId Id) (*harnessSessionLease, error) {
		held, err := second.acquire(ctx, runId)
		if err != nil {
			return nil, err
		}
		self.TakeCount += 1
		if during := self.During; during != nil {
			self.During = nil
			during()
		}
		return held, nil
	}
	return self
}

// Whether the session went on on the new device, as the old one reads it. It is free where it didn't.
func (self *SwitchForTest) WentOn() bool {
	self.t.Helper()
	deadline := time.Now().Add(ScaledForTest(20 * time.Second))
	for {
		lease, err := self.oldOne.resume(self.t.Context(), self.runId, false)
		if err == nil {
			lease.release()
			return false
		}
		if errors.Is(err, ErrSessionMoved) {
			return true
		}
		// the new device passes it on beside its new run
		if !errors.Is(err, ErrSessionClaimHeld) || deadline.Before(time.Now()) {
			self.t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// No run starts on harness until restore.
func (self *SwitchForTest) BreakStart(harness *Harness) (restore func()) {
	skill := harness.skill
	harness.skill = nil
	return func() { harness.skill = skill }
}
