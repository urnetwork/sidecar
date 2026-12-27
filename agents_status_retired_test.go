//go:build !ios_extension && !sidecar_http

// An agent that works on after its card retired (agents_retire.go): its device was away for the month, or its harness ran no
// session, and another device retired the card meanwhile. Its next status has the card stand again.

package sidecar

import (
	"errors"
	"testing"
)

// Retires fix's card from the phone, as RetireIdle does there, and answers it.
func (self *testAgentStatusEnv) retireFix(t *testing.T) *AgentCard {
	t.Helper()
	view, err := self.phone.Card(self.world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	retired := *view.Card
	retired.Retired = self.world.now()
	self.world.forge(self.world.phone, &retired)
	if view, err := self.phone.Card(self.world.ctx, "fix"); err != nil || !view.Card.IsRetired() {
		t.Fatalf("the phone's retirement: %+v, %v", view, err)
	}
	return &retired
}

// Fails unless fix's card stands as it was before retired, with count statuses of its written.
func (self *testAgentStatusEnv) checkStandsAgain(t *testing.T, retired *AgentCard, count int) {
	t.Helper()
	view, err := self.phone.Card(self.world.ctx, "fix")
	if err != nil || view.Card.IsRetired() || view.Card.AgentId != retired.AgentId || view.Card.AgentRepo != retired.AgentRepo ||
		!view.Card.Started.Equal(retired.Started) || len(view.PassedOver) != 0 {
		t.Fatalf("the card of an agent at work: %+v, %v", view, err)
	}
	if written := self.statusVersions("fix"); written != count {
		t.Fatalf("%d statuses, want %d", written, count)
	}
}

// A session open all along, whose computer was away.
func TestStatusOfAnOpenRunStandsItsRetiredCardAgain(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	runDone := make(chan struct{})
	defer close(runDone)
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("waiting on its inbox"), Done: runDone})
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	retired := env.retireFix(t)
	world.timers.Advance(world.settings.StatusRefreshInterval)
	if written := env.next(t); written.err != nil {
		t.Fatalf("the refresh after the retirement: %v", written.err)
	}
	env.checkStandsAgain(t, retired, 2)
}

// A harness whose sessions the hooks tell of, the first in a month in a daemon that ran on: its registration was made with
// the first status of all. One whose registration ended meanwhile gets no card by it.
func TestStatusOfANewSessionStandsItsRetiredCardAgain(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	note := func(activity string) testAgentStatusWritten {
		t.Helper()
		env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working(activity), Register: &AgentRegisterArgs{Name: "fix", Harness: "codex 0.80"}})
		return env.next(t)
	}
	if written := note("the first session"); written.err != nil {
		t.Fatal(written.err)
	}
	env.writer.Release("fix")
	retired := env.retireFix(t)
	world.timers.Sleep(world.settings.RetireAfterIdle)
	if written := note("a session a month later"); written.err != nil {
		t.Fatalf("the later session's status: %v", written.err)
	}
	env.checkStandsAgain(t, retired, 2)
	env.writer.Release("fix")

	env.retireFix(t)
	world.timers.Sleep(world.settings.RetireAfterIdle)
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.revoked[retired.AgentId] = true
	}()
	if written := note("a session after the registration ended"); !errors.Is(written.err, ErrAgentCardAbsent) {
		t.Fatalf("a status for an ended registration: %v", written.err)
	}
	if view, err := env.phone.Card(world.ctx, "fix"); err != nil || !view.Card.IsRetired() {
		t.Fatalf("an ended registration's card: %+v, %v", view, err)
	}
}
