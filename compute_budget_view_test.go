//go:build !ios_extension && !sidecar_http && !js

// `ur compute budget`'s view on a real device, beside what the device admits.
package sidecar

import (
	"slices"
	"testing"
	"time"
)

// On an enrolled device: `ur compute budget`'s view beside what the device's own check then admits, before and after a
// raise that the person approved. device follows its network's signed config.
func VerifyDeviceBudgetsForTest(t *testing.T, device *Sidecar) {
	t.Helper()
	ledger, err := device.BudgetLedger()
	if err != nil {
		t.Fatal(err)
	}
	budgetOf := func(views []*ComputeBudgetRow, subject string, period ComputeBudgetPeriod) *ComputeBudgetRow {
		t.Helper()
		found := (*ComputeBudgetRow)(nil)
		for _, view := range views {
			if view.Subject == subject && view.Period == period.String() {
				if found != nil {
					t.Fatalf("two %s budgets of a %s", subject, period)
				}
				found = view
			}
		}
		if found == nil || found.LeftNanoUsd == nil {
			t.Fatalf("no %s budget of a %s, or not what is left of it", subject, period)
		}
		return found
	}
	views, err := device.ComputeBudgets(nil)
	if err != nil {
		t.Fatal(err)
	}
	if day := budgetOf(views, ComputeBudgetNameDevice, ComputeBudgetPeriodDay); uint64(day.CapNanoUsd) != testBudgetUsd(20) || *day.LeftNanoUsd != day.CapNanoUsd {
		t.Errorf("the device's day: %+v", day)
	}
	agentId := NewId()
	day := &ComputeBudget{Name: ComputeBudgetNameAgent, SubjectId: agentId, Period: ComputeBudgetPeriodDay, CapNanoUsd: testBudgetUsd(5), DeviceCounts: true}
	testBudgetReviewSpend(t, ledger, []*ComputeBudget{day}, testBudgetUsd(4.90))
	if views, err = device.ComputeBudgets(nil); err != nil {
		t.Fatal(err)
	}
	if view := budgetOf(views, ComputeBudgetNameAgent, ComputeBudgetPeriodDay); view.SubjectId != agentId || uint64(view.CapNanoUsd) != testBudgetUsd(5) ||
		uint64(*view.LeftNanoUsd) != testBudgetUsd(.10) || view.RaisedUntilMs != 0 {
		t.Errorf("the agent's day: %+v", view)
	}
	selection := testBudgetReviewSelection(t)
	gate := &sidecarBudgetGate{sidecar: device}
	admit := func() error {
		request := &InferRequest{Model: selection.Name, ToolChoice: "none", AgentId: &agentId}
		return gate.Admit(t.Context(), &InferCall{Request: request, Entry: selection.Entry, Name: selection.Name, Effort: selection.Effort})
	}
	if admit() == nil {
		t.Fatal("a call past what is left was admitted")
	}
	expire := device.clock.Now().Add(100 * 365 * 24 * time.Hour).Truncate(time.Millisecond)
	world, request := testBudgetRaised(t, agentId, ComputeBudgetPeriodDay, testBudgetUsd(12), expire, func(*testApprovalWorld, Id) {})
	// the gate that the device's daemon installs at its start
	approvals, uninstall, err := device.InstallApprovalGate(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(uninstall)
	// the same approval as this device would hold it: its request, its use and the broker's answer
	state := world.state(request.ApprovalId())
	for _, row := range []ApprovalLedgerRowBody{&ApprovalRequestRow{Request: state.Request}, state.Reserves[0], state.Outcomes[len(state.Outcomes)-1]} {
		if err := approvals.args.Ledger.appendRow(request.ApprovalId(), row); err != nil {
			t.Fatal(err)
		}
	}
	kept, err := approvals.args.Ledger.State(request.ApprovalId())
	if err != nil {
		t.Fatal(err)
	}
	approvals.inbox.index(newApprovalIndexed(request, kept))
	// as the use's effect tells it when the broker answers
	answer, err := ParseComputeBudgetRaiseReference(state.Outcomes[len(state.Outcomes)-1].EffectRef)
	if err != nil {
		t.Fatal(err)
	}
	device.noteComputeBudgetRaise(answer)
	_, dayEndsMs := budgetLedgerWindow(day, device.clock.Now())
	named, err := device.computeBudgetAgent(agentId.String())
	if err != nil || named != agentId {
		t.Fatalf("the agent by its id: %s, %v", named, err)
	}
	if views, err = device.ComputeBudgets(&named); err != nil {
		t.Fatal(err)
	}
	if count := len(slices.DeleteFunc(slices.Clone(views), func(view *ComputeBudgetRow) bool { return view.Subject != ComputeBudgetNameAgent })); count != 2 {
		t.Fatalf("the agent's budgets: %d", count)
	}
	if view := budgetOf(views, ComputeBudgetNameAgent, ComputeBudgetPeriodDay); uint64(view.CapNanoUsd) != testBudgetUsd(12) || uint64(*view.LeftNanoUsd) != testBudgetUsd(7.10) || view.RaisedUntilMs != dayEndsMs {
		t.Errorf("the raised day: %+v", view)
	}
	if month := budgetOf(views, ComputeBudgetNameAgent, ComputeBudgetPeriodMonth); uint64(month.CapNanoUsd) != testBudgetUsd(50) || month.RaisedUntilMs != 0 {
		t.Errorf("the month beside it: %+v", month)
	}
	if err := admit(); err != nil {
		t.Errorf("the device refuses a call within the raised budget: %v", err)
	}
	if _, err := device.computeBudgetAgent("nobody-here"); err != errComputeBudgetAgent {
		t.Errorf("an agent nobody has: %v", err)
	}
}
