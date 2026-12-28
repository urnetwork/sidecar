//go:build !ios_extension && !sidecar_http

// How long an evaluation's proof of its authority holds in the enclave's rooms (DESIGN-COMPUTE §41.19).
package sidecar

import (
	"context"
	"errors"
	"maps"
	"sync"
	"testing"
	"time"
)

// A guest whose rooms hold nothing.
type templateEvalProofGuest struct {
	*testTemplateCheckGuest
}

var _ templateEvalRooms = (*templateEvalProofGuest)(nil)

// A tree of one file.
func (self *templateEvalProofGuest) EvalTree(ctx context.Context, commit string) (map[string]string, error) {
	return map[string]string{"api/a.go": "one"}, ctx.Err()
}

// An empty report, passed.
func (self *templateEvalProofGuest) EvalCheck(ctx context.Context, modes templateEvalModes, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	return []byte("{}"), 0, ctx.Err()
}

// A room of the guest's own.
func (self *templateEvalProofGuest) EvalRoom(ctx context.Context, guest Id, slot int, commit string, env map[string]string) (*programTemplateRoom, error) {
	return &programTemplateRoom{guest: guest}, ctx.Err()
}

// Nothing is kept of the write.
func (self *templateEvalProofGuest) EvalWrite(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error {
	return ctx.Err()
}

// Every command ends well and prints nothing.
func (self *templateEvalProofGuest) EvalCommand(ctx context.Context, room *programTemplateRoom, command string) (string, int, bool, error) {
	return "", 0, false, ctx.Err()
}

// One file changed.
func (self *templateEvalProofGuest) EvalLeft(ctx context.Context, room *programTemplateRoom) (map[string]string, error) {
	return map[string]string{"api/a.go": "two"}, ctx.Err()
}

// A fixed name for the commit.
func (self *templateEvalProofGuest) EvalKeep(ctx context.Context, files map[string]string, message string) (string, error) {
	return "commit", ctx.Err()
}

// The scheduler's clock, moved by hand.
type templateEvalProofClock struct {
	RealClock
	now time.Time
}

// The time it was moved to.
func (self *templateEvalProofClock) Now() time.Time { return self.now }

// A room's agents go on under the last proof of the approval until its age is up. A withdrawn approval keeps no report
// and ends them with that proof.
func TestProgramTemplateEvalProofAge(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	run, tools := testTemplateRepair("clean")
	target := ProgramTemplateCheckout{Scope: ProgramTemplateRunScope{RunId: NewId()}, Template: "evals", Revision: NewId()}
	guest := &templateEvalProofGuest{testTemplateCheckGuest: &testTemplateCheckGuest{testTemplateGuest: &testTemplateGuest{templateTestRunWork: tools, target: target}}}
	clock := &templateEvalProofClock{now: time.UnixMilli(1_790_000_000_000)}
	proofs, withdrawn := 0, false
	// what happens while a proof is read, nil for nothing
	var reading func()
	work := &programTemplateRun{private: guest, guard: &run.guard, clock: clock,
		programTemplateGuest: programTemplateGuest{target: target, guest: guest, settings: run.settings, pins: run.pins, verified: maps.Clone(run.pins), checks: run.checks,
			recheck: func(ctx context.Context, observed Id) error {
				proofs++
				if reading != nil {
					reading()
				}
				if withdrawn {
					return ErrProgramStandingNotCovered
				}
				return ctx.Err()
			}}}
	// one agent's whole way through a room
	agent := func() error {
		if _, err := work.EvalTree(ctx, "base"); err != nil {
			return err
		}
		room, err := work.EvalRoom(ctx, NewId(), 0, "base", nil)
		if err != nil {
			return err
		}
		if err := work.EvalWrite(ctx, room, "AGENTS.md", "Run make.", true); err != nil {
			return err
		}
		tree, err := work.EvalLeft(ctx, room)
		if err != nil {
			return err
		}
		_, _, err = work.EvalCheck(ctx, templateEvalModes{commit: "base"}, tree, run.checks[1], run.pins["suite@1"], templateCheckEnvironment())
		return err
	}
	proved := func(what string, want int, refused bool, step func() error) {
		t.Helper()
		before := proofs
		if err := step(); refused != errors.Is(err, ErrProgramStandingNotCovered) || !refused && err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if proofs-before != want {
			t.Fatalf("%s took %d proofs, want %d", what, proofs-before, want)
		}
	}
	keep := func() error {
		_, err := work.EvalKeep(ctx, map[string]string{templateEvalFolder + "a.json": "{}"}, "Report")
		return err
	}
	age := run.settings.templateEval().ProofMaxAge
	proved("the first agent", 1, false, agent)
	clock.now = clock.now.Add(age/2 - time.Nanosecond)
	proved("an agent before half the proof's age", 0, false, agent)
	clock.now = clock.now.Add(time.Nanosecond)
	proved("an agent from half the proof's age on", 1, false, agent)
	proved("the next one", 0, false, agent)
	// the last proof covers the others until the next is read, and to its last moment
	clock.now = clock.now.Add(age - time.Nanosecond)
	reading = func() {
		reading = nil
		proved("an agent while a proof is read", 0, false, agent)
		clock.now = clock.now.Add(time.Nanosecond)
	}
	proved("the agent that reads it", 1, false, agent)
	clock.now = clock.now.Add(age/2 - 2*time.Nanosecond)
	proved("a report kept meanwhile", 1, false, keep)
	clock.now = clock.now.Add(age)
	proved("an agent once the proof is too old", 1, false, agent)
	clock.now = clock.now.Add(age)
	proved("eight agents at once", 1, false, func() error {
		errs := make([]error, 8)
		var asks sync.WaitGroup
		for i := range errs {
			asks.Go(func() { _, errs[i] = work.EvalTree(ctx, "base") })
		}
		asks.Wait()
		return errors.Join(errs...)
	})
	clock.now = clock.now.Add(-time.Second)
	proved("an agent after the clock went back", 1, false, agent)

	// a withdrawn approval keeps no report, and ends the agents with the proof's age
	withdrawn = true
	proved("a report after the withdrawal", 1, true, keep)
	clock.now = clock.now.Add(age)
	proved("an agent after the withdrawal", 1, true, agent)
	proved("the next one", 1, true, agent)
	withdrawn = false

	settings := *run.settings.templateEval()
	settings.ProofMaxAge = 0
	run.settings.TemplateEval = &settings
	proved("an agent whose every step is proved", 6, false, agent)
	settings.ProofMaxAge = age
	proved("an agent with the age back", 0, false, agent)
	if err := work.Close(); err != nil {
		t.Fatal(err)
	}
	if err := agent(); err == nil {
		t.Fatal("a closed run opened a room on its last proof")
	}
}
