//go:build !ios_extension && !sidecar_http

// Check imported program budgets before accepting a version.
package sidecar

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A verified month’s machine and model charges together stop this turn.
// A proposed raise never counts. Only an applicable settled agent decision
// releases the next wake, and that wake still needs its own approval.
func TestProgramImportMonthlyCharges(t *testing.T) {
	ctx := t.Context()
	f := &importTransitionFixture{t: t}
	s := f.stopped()
	c := f.charges
	*c.RunningNanoUsd, *c.ModelNanoUsd = 600_000_000, 399_999_999
	if err := s.Begin(ctx, true); err != nil {
		t.Fatal(err)
	}
	*c.ModelNanoUsd++
	if err := s.CheckBudget(ctx); !errors.Is(err, ErrProgramImportBudget) || s.Phase() != "stopped" {
		t.Fatal(err, s.Phase())
	}
	if err := s.Begin(ctx, true); !errors.Is(err, ErrProgramImportBudget) ||
		!slices.Equal(f.events, []string{"capacity", "start", "restore", "stop", "capacity"}) {
		t.Fatal(err, f.events)
	}
	b, err := c.budget(f.Now(), s.id, s.snapshot, s.approved)
	if err != nil || b.BillingAgentId != c.BillingAgentId.String() || b.SpentNanoUsd != s.approved || b.LimitNanoUsd != s.approved {
		t.Fatal(b, err)
	}
	if !b.reached() {
		t.Fatal("an import at its budget goes on between two turns")
	}
	raise := &protocol.BudgetFields{AgentId: NewId().Bytes(), Period: 2, Current: s.approved, Amount: s.approved + 1}
	c.Raises = []*protocol.BudgetFields{raise}
	if err := s.Begin(ctx, true); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("another agent's increase was accepted", err)
	}
	raise.AgentId = c.BillingAgentId.Bytes()
	c.Community = true
	if err := s.Begin(ctx, true); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("applied a broker raise on Community", err)
	}
	c.Community = false
	f.denied = true
	if err := s.Begin(ctx, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal("a raise was used as wake approval", err)
	}
	if err := s.Begin(ctx, true); err != nil {
		t.Fatal(err)
	}
	s.Finish()
	if b, err = c.budget(f.Now(), s.id, s.snapshot, s.approved); err != nil || b.reached() {
		t.Fatal("a raised budget is still reached", b, err)
	}
	c.HeldNanoUsd = 1
	if c.admits(b) || b.reached() {
		t.Fatal("what a call holds refuses the next one and stops no import")
	}
	if err := s.Begin(ctx, true); !errors.Is(err, ErrProgramImportBudget) || s.Phase() != "stopped" {
		t.Fatal("an existing reservation was lost", err, s.Phase())
	}
}

// Incomplete, stale or contradictory authority never gets a first start.
func TestProgramImportChargesRequireCurrentIdentity(t *testing.T) {
	for name, change := range map[string]func(*ProgramImportCharges){
		"agent":       func(c *ProgramImportCharges) { c.BillingAgentId = Id{} },
		"month":       func(c *ProgramImportCharges) { c.Period = "1969-12" },
		"replacement": func(c *ProgramImportCharges) { c.EnclaveId = NewId() },
		"snapshot":    func(c *ProgramImportCharges) { c.Snapshot[4]++ },
		"model":       func(c *ProgramImportCharges) { c.ModelNanoUsd = nil },
		"running":     func(c *ProgramImportCharges) { c.RunningNanoUsd = nil },
		"overflow":    func(c *ProgramImportCharges) { *c.RunningNanoUsd, *c.ModelNanoUsd = math.MaxUint64, 1 },
	} {
		testProgramImportChargesRequireCurrentIdentity(t, name, change)
	}
}

// Each start uses a separate charge authority and request lifetime.
func testProgramImportChargesRequireCurrentIdentity(t *testing.T, name string, change func(*ProgramImportCharges)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &importTransitionFixture{t: t}
	s := f.stopped()
	change(f.charges)
	if err := s.Begin(ctx, true); !errors.Is(err, ErrProgramImportChanged) ||
		s.Phase() != "stopped" || !slices.Equal(f.events, []string{"capacity"}) {
		t.Fatal(name, err, s.Phase(), f.events)
	}
}

// A restored VM remains unavailable if the budget closed or the subject
// changed while the provider was starting it.
func TestProgramImportWakeChargesRechecked(t *testing.T) {
	for _, subject := range []bool{false, true} {
		f := &importTransitionFixture{t: t}
		s := f.stopped()
		f.afterRestore = func() {
			if subject {
				f.charges.BillingAgentId = NewId()
			} else {
				*f.charges.RunningNanoUsd = s.approved
			}
		}
		err := s.Begin(t.Context(), true)
		if err == nil || s.Phase() != "stopped" || !slices.Equal(f.events, []string{"capacity", "start", "restore", "stop"}) {
			t.Fatal(err, s.Phase(), f.events)
		}
	}
}
