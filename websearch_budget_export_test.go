//go:build !ios_extension && !sidecar_http && !js

// A web search's hold in the budgets of the run that asks (websearch_budget.go; DESIGN-COMPUTE's R-SRCH-2, §16.4,
// §21.9), on an enrolled local test net's real ledger.
package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Holds searches of a run and of one it launched as web_search does, against device's own budgets: each search counts in
// both runs and in its agent's day, a search either run has no room for is refused with nothing held, the refusal states
// no other run's room, and a later step's search leaves what the final checks keep.
func VerifySearchRunBudgetForTest(t *testing.T, device *Sidecar) {
	t.Helper()
	ledger, err := device.BudgetLedger()
	if err != nil {
		t.Fatal(err)
	}
	harness := &Harness{settings: DefaultHarnessSettings(), clock: device.clock}
	agent := func(parent *harnessAgent, spec *HarnessAgentSpec) *harnessAgent {
		agentId := NewId()
		return &harnessAgent{harness: harness, id: agentId, parent: parent, spec: spec, run: &HarnessRun{runId: NewId(), agentId: agentId}}
	}
	capped := func(dollars float64) *HarnessBudget {
		return &HarnessBudget{Id: NewId(), RunNanoUsd: testBudgetUsd(dollars)}
	}
	room := func(agent *harnessAgent, dollars float64) uint64 {
		return ledger.Room(&ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: agent.run.Id(), Period: ComputeBudgetPeriodRun,
			CapNanoUsd: testBudgetUsd(dollars), DeviceCounts: true})
	}
	day := func(agent *harnessAgent) uint64 {
		return ledger.Room(&ComputeBudget{Name: ComputeBudgetNameAgent, SubjectId: agent.id, Period: ComputeBudgetPeriodDay,
			CapNanoUsd: testBudgetUsd(5), DeviceCounts: true})
	}
	budget := &webSearchSidecarBudget{sidecar: device}
	price := testBudgetUsd(.20)
	search := func(agent *harnessAgent) error {
		holdId := NewId()
		if err := budget.Hold(t.Context(), holdId, &agent.id, agent.searchBudgets(), int64(price)); err != nil {
			return err
		}
		return budget.Settle(holdId, int64(price))
	}
	parent := agent(nil, &HarnessAgentSpec{Budget: capped(.50)})
	child := agent(parent, &HarnessAgentSpec{Budget: capped(.30)})
	if err := search(child); err != nil {
		t.Fatal(err)
	}
	if room(child, .30) != testBudgetUsd(.10) || room(parent, .50) != testBudgetUsd(.30) || day(child) != testBudgetUsd(4.80) {
		t.Fatalf("one search left the run %d, its parent %d and its agent's day %d", room(child, .30), room(parent, .50), day(child))
	}
	// the run has room for half a search
	if err := search(child); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("a search past its run's budget: %v", err)
	}
	if room(parent, .50) != testBudgetUsd(.30) || day(child) != testBudgetUsd(4.80) {
		t.Fatalf("a refused search left the parent %d and the agent's day %d", room(parent, .50), day(child))
	}
	// a sibling with no cap of its own still spends its parent's
	sibling := agent(parent, &HarnessAgentSpec{})
	if err := search(sibling); err != nil {
		t.Fatal(err)
	}
	err = search(sibling)
	if !errors.Is(err, ErrBudgetExceeded) || strings.ContainsAny(err.Error(), "0123456789") {
		t.Fatalf("a search past its parent run's budget: %v", err)
	}
	// a search no agent's loop makes spends its agent's and its device's budgets alone
	var none *harnessAgent
	loose := NewId()
	if err := budget.Hold(t.Context(), NewId(), &loose, none.searchBudgets(), int64(price)); err != nil {
		t.Fatal(err)
	}
	// a search by MCP or from a shell spends the budgets of the run it is bound to, and where it can't be told which run
	// asks, those that all of the open ones spend: a run's own while a sub-agent of it works, none of two apart
	asked, other := agent(parent, &HarnessAgentSpec{Budget: capped(.30)}), agent(nil, &HarnessAgentSpec{Budget: capped(.30)})
	harness.agents = map[Id]*harnessAgent{parent.id: parent, sibling.id: sibling, asked.id: asked, other.id: other}
	ended := NewId()
	for _, row := range []struct {
		runIds []Id
		want   int
	}{{runIds: []Id{asked.run.Id()}, want: 2}, {runIds: []Id{ended, other.run.Id()}, want: 1}, {runIds: []Id{ended}}, {runIds: []Id{asked.run.Id(), other.run.Id()}},
		{runIds: []Id{asked.run.Id(), parent.run.Id()}, want: 1}, {runIds: []Id{asked.run.Id(), parent.run.Id(), other.run.Id()}}} {
		if budgets := harness.searchBudgetsOf(row.runIds); len(budgets) != row.want || 0 < row.want && !slices.Contains(row.runIds, budgets[0].SubjectId) {
			t.Fatalf("a search bound to %v spends %+v", row.runIds, budgets)
		}
	}
	if budgets := harness.searchBudgetsOf([]Id{asked.run.Id(), sibling.run.Id()}); len(budgets) != 1 || budgets[0].SubjectId != parent.run.Id() || budgets[0].CapNanoUsd != testBudgetUsd(.50) {
		t.Fatalf("a search of one of two sub-agents spends %+v", budgets)
	}
	other.closed = true
	if budgets := harness.searchBudgetsOf([]Id{other.run.Id()}); len(budgets) != 0 {
		t.Fatalf("a search spends an ended run's %+v", budgets)
	}
	// $0.21 pays for one search, and for none once a tenth is kept for the final checks
	if err := search(agent(nil, &HarnessAgentSpec{Budget: capped(.21)})); err != nil {
		t.Fatal(err)
	}
	if err := search(agent(nil, &HarnessAgentSpec{laterStep: true, Budget: capped(.21)})); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("a later step's search spent what the final checks keep: %v", err)
	}
	// an agent with a budget of its own for a day spends it on searches as on model calls, a child's among them
	daily := agent(nil, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), DayNanoUsd: testBudgetUsd(.30)}})
	if err := search(agent(daily, &HarnessAgentSpec{})); err != nil {
		t.Fatal(err)
	}
	if err := search(daily); !errors.Is(err, ErrBudgetExceeded) || !strings.Contains(err.Error(), "this agent's budget for the day") ||
		strings.ContainsAny(err.Error(), "0123456789") {
		t.Fatalf("a search past its agent's own day: %v", err)
	}
}
