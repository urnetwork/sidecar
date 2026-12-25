//go:build !ios_extension && !sidecar_http && !js

// An agent's own budget for a day and a month (harness_run_budget.go; DESIGN-COMPUTE §7.4, §7.9, §16.4).

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// The own budget of agent for period at cap, as the ledger keys it.
func harnessPeriodTestBudget(agent HarnessAgent, period ComputeBudgetPeriod, capNanoUsd uint64) *ComputeBudget {
	return &ComputeBudget{Name: ComputeBudgetNameOwn, SubjectId: agent.Id(), Period: period, CapNanoUsd: capNanoUsd, DeviceCounts: true}
}

// An agent opened with a budget for a day or a month is held to it, though the default every agent is held to has room:
// the call that would pass it is refused before the router sees it, naming the period, and is allowed again once the
// period ends or a person raised the budget for it. Nothing held it once: an agent given a dollar a day spent the
// default's five.
func TestHarnessPeriodBudgetHoldsTheAgent(t *testing.T) {
	const capNanoUsd = harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge + harnessRunBudgetTestCharge/2
	for _, c := range []struct {
		period ComputeBudgetPeriod
		budget HarnessBudget
	}{
		{period: ComputeBudgetPeriodDay, budget: HarnessBudget{DayNanoUsd: capNanoUsd}},
		{period: ComputeBudgetPeriodMonth, budget: HarnessBudget{MonthNanoUsd: capNanoUsd}},
	} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		c.budget.Id = NewId()
		agent := world.agent(t, &HarnessAgentSpec{Budget: &c.budget})
		inner := agent.(*harnessAgent)
		log := harnessCollect(t, agent)
		own := harnessPeriodTestBudget(agent, c.period, capNanoUsd)
		prompt := func(refused bool) {
			t.Helper()
			before := len(world.router.made())
			if !refused {
				world.router.script(harnessRunBudgetTextCall("done", harnessRunBudgetTestCharge))
			}
			stop, message := harnessRunBudgetPrompt(t, agent, log, "go")
			switch {
			case refused && (stop != HarnessStopError || !strings.Contains(message, "the agent's own budget for the "+c.period.String()) ||
				len(world.router.made()) != before):
				t.Fatalf("a call past the %s's budget stopped %q: %s", c.period, stop, message)
			case !refused && stop != HarnessStopEnded:
				t.Fatalf("a call within the %s's budget stopped %q: %s", c.period, stop, message)
			}
			if world.runBudgets.holds() != 0 {
				t.Fatalf("%d holds are left", world.runBudgets.holds())
			}
		}
		prompt(false)
		prompt(false)
		left := capNanoUsd - 2*harnessRunBudgetTestCharge
		if room := world.runBudgets.ledger.Room(own); room != left {
			t.Fatalf("the %s has %d left, want %d", c.period, room, left)
		}
		if shown := inner.observedMeterBudget(t.Context()); shown == nil ||
			c.period == ComputeBudgetPeriodDay && (shown.dayNanoUsd == nil || *shown.dayNanoUsd != int64(left)) ||
			c.period == ComputeBudgetPeriodMonth && (shown.monthNanoUsd == nil || *shown.monthNanoUsd != int64(left)) {
			t.Fatalf("the meter shows %+v", shown)
		}
		prompt(true)

		// a restart forgets nothing the agent spent
		reopened := world.runBudgets.reopen(t)
		if room := reopened.ledger.Room(own); room != left {
			t.Fatalf("a restart left the %s %d, want %d", c.period, room, left)
		}

		// a person's raise lifts it for this period, and the next period starts whole at the agent's own cap
		inner.takeBudgetRaise(c.period, 4*capNanoUsd, world.clock.Now().AddDate(0, -1, -1)) // of a period that is over
		inner.takeBudgetRaise(c.period, 2*capNanoUsd, world.clock.Now())
		if held := inner.currentBudget(); max(held.DayNanoUsd, held.MonthNanoUsd) != 2*capNanoUsd || held.Id != c.budget.Id {
			t.Fatalf("after the raise the budget is %+v", held)
		}
		prompt(false)
		world.clock.Advance(computeBudgetPeriodEnd(c.period, world.clock.Now()).Sub(world.clock.Now()))
		if held := inner.currentBudget(); max(held.DayNanoUsd, held.MonthNanoUsd) != capNanoUsd {
			t.Fatalf("the raise outlived its %s: %+v", c.period, held)
		}
		prompt(false)
		if room := world.runBudgets.ledger.Room(own); room != capNanoUsd-harnessRunBudgetTestCharge {
			t.Fatalf("a new %s has %d left", c.period, room)
		}
	}
}

// What a child spends comes out of its parent's own day too, and the child is refused where its parent's day is spent,
// though its own is not; the refusal says so without the parent's figures. A sibling's day is its own.
func TestHarnessPeriodBudgetCountsChildren(t *testing.T) {
	const capNanoUsd = harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	world := newHarnessTestWorld(t, nil, nil, nil)
	parent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), DayNanoUsd: capNanoUsd}}).(*harnessAgent)
	child := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), DayNanoUsd: capNanoUsd}}).(*harnessAgent)
	child.parent = parent
	selection, err := world.harness.modelEntry(t.Context(), child.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	hold, refused := child.admitRunBudget(selection)
	if refused != nil {
		t.Fatal(refused)
	}
	// another call at once finds the room the first one holds taken
	if second, refused := parent.admitRunBudget(selection); second != nil || refused == nil || refused.Budget != ComputeBudgetNameAgent ||
		refused.Period != "day" || refused.Reason != InferQuotaReasonBudget {
		t.Fatalf("a call beside a held one: %+v %+v", second, refused)
	}
	hold.end(&InferUsage{ChargeNanoUsd: harnessRunBudgetTestCharge}, nil, true)
	for _, agent := range []*harnessAgent{parent, child} {
		if room := world.runBudgets.ledger.Room(harnessPeriodTestBudget(agent, ComputeBudgetPeriodDay, capNanoUsd)); room != capNanoUsd-harnessRunBudgetTestCharge {
			t.Fatalf("an agent's day has %d left", room)
		}
	}
	child.takeBudgetRaise(ComputeBudgetPeriodDay, 4*capNanoUsd, world.clock.Now())
	_, refused = child.admitRunBudget(selection)
	if refused == nil || refused.Budget != ComputeBudgetNameOwn || refused.Period != "day" || !strings.Contains(refused.Message, "launched from") ||
		strings.ContainsAny(refused.Message, "0123456789") {
		t.Fatalf("a child whose parent's day is spent: %+v", refused)
	}
	if world.runBudgets.holds() != 0 {
		t.Fatal("a refused call holds room")
	}
}

// A call whose charge never came counts at the most it could cost, one refused before it was sent at nothing.
func TestHarnessPeriodBudgetCountsUnknownCharges(t *testing.T) {
	const capNanoUsd = 2 * harnessRunBudgetTestWorstCase
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), DayNanoUsd: capNanoUsd}}).(*harnessAgent)
	selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	own := harnessPeriodTestBudget(agent, ComputeBudgetPeriodDay, capNanoUsd)
	for _, c := range []struct {
		failure *InferError
		started bool
		left    uint64
	}{
		{failure: newInferError(InferErrorModelRefused, "refused"), left: capNanoUsd},
		{failure: newInferError(InferErrorEngineFailed, "the stream ended"), started: true, left: capNanoUsd - harnessRunBudgetTestWorstCase},
	} {
		hold, refused := agent.admitRunBudget(selection)
		if refused != nil {
			t.Fatal(refused)
		}
		hold.end(nil, c.failure, c.started)
		if room := world.runBudgets.ledger.Room(own); room != c.left {
			t.Fatalf("after %s the day has %d left, want %d", c.failure.Code, room, c.left)
		}
	}
}

// With no ledger to hold it in, an agent with a budget of its own sends no priced call, and one with none is not held.
func TestHarnessPeriodBudgetFailsClosed(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	capped := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), DayNanoUsd: 5_000_000_000}}).(*harnessAgent)
	free := world.agent(t, nil).(*harnessAgent)
	selection, err := world.harness.modelEntry(t.Context(), capped.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	world.harness.runBudgets = nil
	if hold, refused := capped.admitRunBudget(selection); hold != nil || refused == nil || refused.Code != InferErrorInsufficientQuota {
		t.Fatalf("a budget no ledger holds: %+v %+v", hold, refused)
	}
	if hold, refused := free.admitRunBudget(selection); hold != nil || refused != nil {
		t.Fatalf("an agent with no budget: %+v %+v", hold, refused)
	}
	local := &InferCatalogResolution{Entry: &InferCatalogEntry{Kind: InferCatalogKindLocal}}
	if hold, refused := capped.admitRunBudget(local); hold != nil || refused != nil {
		t.Fatalf("a local call spends no budget: %+v %+v", hold, refused)
	}
}

// A period ends at its UTC day's or month's end, across a month's and a year's; a run's never does.
func TestComputeBudgetPeriodEnd(t *testing.T) {
	last := time.Date(2026, time.December, 31, 23, 59, 59, 999, time.UTC)
	year := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		period ComputeBudgetPeriod
		at     time.Time
		want   time.Time
	}{
		{period: ComputeBudgetPeriodDay, at: last, want: year},
		{period: ComputeBudgetPeriodMonth, at: last, want: year},
		{period: ComputeBudgetPeriodDay, at: year, want: year.AddDate(0, 0, 1)},
		// 1 January in UTC is still 31 December to the west
		{period: ComputeBudgetPeriodMonth, at: year.In(time.FixedZone("west", -8*3600)), want: year.AddDate(0, 1, 0)},
		{period: ComputeBudgetPeriodRun, at: last},
	} {
		if got := computeBudgetPeriodEnd(c.period, c.at); !got.Equal(c.want) {
			t.Errorf("the %s of %s ends %s, want %s", c.period, c.at, got, c.want)
		}
		if _, endsMs := budgetLedgerWindow(&ComputeBudget{Period: c.period}, c.at); c.period != ComputeBudgetPeriodRun && endsMs != c.want.UnixMilli() {
			t.Errorf("the ledger ends the %s of %s at %d", c.period, c.at, endsMs)
		}
	}
}

// The budget with less left stands for its period in compute_balance's view.
func TestComputeBudgetLeftHoldsTheSmaller(t *testing.T) {
	amount := func(nanoUsd int64) *int64 { return &nanoUsd }
	left := &ComputeBudgetLeft{Day: &ComputeBudgetPeriodLeft{CapNanoUsd: amount(5_000), LeftNanoUsd: amount(4_000)},
		Month: &ComputeBudgetPeriodLeft{CapNanoUsd: amount(50_000), LeftNanoUsd: amount(100)}}
	left.holdTo(ComputeBudgetPeriodDay, 1_000, 300)
	left.holdTo(ComputeBudgetPeriodMonth, 2_000, 900)
	left.holdTo(ComputeBudgetPeriodRun, 700, 0)
	for period, want := range map[*ComputeBudgetPeriodLeft][2]int64{left.Day: {1_000, 300}, left.Month: {50_000, 100}, left.Run: {700, 0}} {
		if period == nil || *period.CapNanoUsd != want[0] || *period.LeftNanoUsd != want[1] {
			t.Errorf("a period shows %+v, want %v", period, want)
		}
	}
}
