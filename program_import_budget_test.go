//go:build !ios_extension && !sidecar_http

// Check imported program budgets before accepting a version.
package sidecar

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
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
	if !errors.Is(c.admits(b), ErrProgramImportBudgetHeld) || b.reached() {
		t.Fatal("what a call holds refuses the next one and stops no import")
	}
	if err := s.Begin(ctx, true); !errors.Is(err, ErrProgramImportBudget) || s.Phase() != "stopped" {
		t.Fatal("an existing reservation was lost", err, s.Phase())
	}
}

// A message its month does not pay for goes nowhere, and only charges that came to the budget stop the import's machine
// with it: a stop throws away what the import has not pushed yet. The answer says which of these it was, and only a month
// that is spent is said to be.
func TestProgramImportMessageStopsAtItsBudgetAlone(t *testing.T) {
	const limit = 20_000_000_000
	unread, unstopped := errors.New("the month's statement could not be read"), errors.New("the stop failed")
	for name, test := range map[string]struct {
		spent   uint64
		held    uint64
		limited error
		err     error
		stop    error
		stops   int
		want    []error
	}{
		"paid":                      {spent: 15_000_000_000, held: 4_999_999_999},
		"statement not read":        {err: unread, want: []error{unread}},
		"import moved":              {err: importMoved("its card", nil), want: []error{ErrProgramImportChanged}},
		"a call under way holds it": {spent: 15_000_000_000, held: 6_000_000_000, want: []error{ErrProgramImportBudget, ErrProgramImportBudgetHeld}},
		"another cap":               {spent: 1, limited: ErrProgramImportBudgetOther, want: []error{ErrProgramImportBudget, ErrProgramImportBudgetOther}},
		"held under another cap":    {spent: 15_000_000_000, held: 5_000_000_000, limited: ErrProgramImportBudgetOther, want: []error{ErrProgramImportBudgetHeld}},
		"its enclave is silent":     {spent: 1, limited: ErrProgramImportUnavailable, want: []error{ErrProgramImportUnavailable}},
		"spent":                     {spent: limit, stops: 1, want: []error{ErrProgramImportBudget}},
		"spent under another cap":   {spent: limit, limited: ErrProgramImportBudgetOther, stops: 1, want: []error{ErrProgramImportBudget}},
		"spent and its stop fails":  {spent: limit, stop: unstopped, stops: 1, want: []error{ErrProgramImportBudget, unstopped}},
	} {
		charges, budget := &ProgramImportCharges{HeldNanoUsd: test.held, limited: test.limited}, &ProgramImportBudget{LimitNanoUsd: limit, SpentNanoUsd: test.spent}
		if test.err != nil {
			charges, budget = nil, nil
		}
		stops := 0
		err := charges.admitMessage(budget, test.err, func() error {
			stops++
			return test.stop
		})
		if stops != test.stops || (err == nil) != (len(test.want) == 0) {
			t.Errorf("%s: the message was answered %v and stopped the import %d times, want %d", name, err, stops, test.stops)
		}
		for _, want := range test.want {
			if !errors.Is(err, want) {
				t.Errorf("%s: the message was answered %v without %q", name, err, want)
			}
		}
		if err != nil && strings.Contains(err.Error(), ErrProgramImportBudget.Error()) != (limit <= test.spent) {
			t.Errorf("%s: with %d of %d charged the person reads %q", name, test.spent, uint64(limit), err)
		}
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
