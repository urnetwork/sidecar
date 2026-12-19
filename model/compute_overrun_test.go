// The provider-specific transition table, with an explicit UTC clock.
package model

import (
	"errors"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One unanswered question keeps lifetime amounts across stale windows.
// A pause has no expiry and Keep stands across subsequent overruns.
func TestComputeOverrunWindowAndAnswer(t *testing.T) {
	window := DefaultComputeLedgerSettings().DirectMismatchWindow
	start := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	q := &ComputeOverrunQuestion{Provider: 3}
	first := q.add(start, 4, window)
	if !first.Notify || first.Paused || !q.Open() || q.Revision != 1 {
		t.Fatalf("first %+v %+v", first, q)
	}
	stale := start.Add(window + time.Second)
	if change := q.add(stale, 6, window); change.Paused || !change.Notify {
		t.Fatalf("stale %+v", change)
	}
	if change := q.add(stale.Add(window), 7, window); !change.Paused || !q.Paused || !change.Notify || q.Revision != 2 {
		t.Fatalf("boundary %+v %+v", change, q)
	}
	later := stale.Add(10 * window)
	if change := q.add(later, 8, window); change.Paused || !q.Paused || q.Revision != 2 || q.OverrunCount != 4 || q.OverrunNanoUsd != 25 {
		t.Fatalf("still paused %+v %+v", change, q)
	}
	keep := &ComputeOverrunDecision{Provider: 3, Answer: "keep", SidecarId: operator.Id{1}, Revision: 1}
	if changed, err := q.decide(keep, later); changed || !errors.Is(err, ErrComputeOverrunConflict) {
		t.Fatalf("stale keep %v %v", changed, err)
	}
	keep.Revision = 2
	if changed, err := q.decide(keep, later); err != nil || !changed || q.Paused || q.Open() {
		t.Fatalf("keep %+v %v", q, err)
	}
	if !q.add(later.Add(time.Minute), 5, window).Notify || q.add(later.Add(2*time.Minute), 5, window).Notify || !q.add(later.Add(24*time.Hour), 5, window).Notify || q.SinceAnswer != 3 || q.Paused {
		t.Fatalf("throttle %+v", q)
	}
	if changed, err := q.decide(keep, later); changed || err != nil || q.SinceAnswer != 3 {
		t.Fatalf("retry %+v %v", q, err)
	}
	keep.SidecarId = operator.Id{2}
	if changed, err := q.decide(keep, later); changed || !errors.Is(err, ErrComputeOverrunConflict) {
		t.Fatalf("foreign retry %+v %v", q, err)
	}
}

// Already authorized calls still settle after a stop. Resume makes the next
// overrun ask again without dropping the earlier totals.
func TestComputeOverrunStopResume(t *testing.T) {
	now := time.Date(2026, time.August, 1, 12, 0, 0, 0, time.UTC)
	window := DefaultComputeLedgerSettings().DirectMismatchWindow
	q := &ComputeOverrunQuestion{Provider: 2}
	decision := &ComputeOverrunDecision{Provider: 2, Answer: "stop", SidecarId: operator.Id{1}}
	if changed, err := q.decide(decision, now); !changed || err != nil {
		t.Fatal(err)
	}
	if change := q.add(now, 7, window); change.Notify || q.Open() || q.Paused || q.OverrunCount != 1 {
		t.Fatalf("late settlement %+v", q)
	}
	decision.Answer = "resume"
	decision.Revision = q.Revision
	if changed, err := q.decide(decision, now); !changed || err != nil {
		t.Fatal(err)
	}
	if change := q.add(now, 8, window); !change.Notify || !q.Open() || q.Paused || q.OverrunCount != 2 || q.OverrunNanoUsd != 15 || q.SidecarId != nil {
		t.Fatalf("after resume %+v", q)
	}
}

// Only the fixed vocabulary follows the operation into an overrun charge.
func TestComputeOverrunBindingBudget(t *testing.T) {
	for _, test := range []struct {
		budget string
		period ComputeBudgetPeriod
		want   string
	}{
		{budget: ComputeBudgetAgent, period: ComputeBudgetPeriodDay, want: "agent_day"},
		{budget: ComputeBudgetAgent, period: ComputeBudgetPeriodMonth, want: "agent_month"},
		{budget: ComputeBudgetCeiling, period: ComputeBudgetPeriodDay, want: "ceiling_day"},
		{budget: "custom", period: ComputeBudgetPeriodMonth, want: "policy_month"},
	} {
		line := ComputeBudgetLine{Budget: test.budget, Period: test.period}
		binding := line.BindingBudget()
		if binding == nil || *binding != test.want {
			t.Fatalf("budget %q period %v produced %v", test.budget, test.period, binding)
		}
	}
	costliest := int64(100)
	binding := "agent_day"
	op := &ComputeOp{BindingBudget: &binding, CostliestNanoUsd: &costliest, ReserveNanoUsd: 10, Outcome: &ComputeOpOutcome{AmountNanoUsd: 11}}
	if charge, err := ComputeChargeOf(op); err != nil || charge.BindingBudget == nil || *charge.BindingBudget != binding {
		t.Fatalf("overrun %+v %v", charge, err)
	}
	op.Outcome.AmountNanoUsd = 10
	if charge, err := ComputeChargeOf(op); err != nil || charge.BindingBudget != nil {
		t.Fatalf("ordinary %+v %v", charge, err)
	}
	op.BindingBudget = nil
	op.Outcome.AmountNanoUsd = 11
	if charge, err := ComputeChargeOf(op); err != nil || charge.BindingBudget != nil {
		t.Fatalf("historical %+v %v", charge, err)
	}
}
