//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A gateway grant's calls come off its own budget and its agent's on this device, ur compute budget lists what is left of
// each grant, and a raise lifts both, as soon as the broker took it and until its day ends. A grant's own amount bound
// nothing and no listing named a grant (IREV-10, QD-1436).
func VerifyGatewayGrantBudgetsForTest(t *testing.T, device *Sidecar) {
	t.Helper()
	selection := testBudgetReviewSelection(t)
	gate := &sidecarBudgetGate{sidecar: device}
	store, err := device.GatewayGrants()
	if err != nil {
		t.Fatal(err)
	}
	agentId, own := NewId(), int64(testBudgetUsd(2))
	narrow, _, err := store.Make(t.Context(), &GatewayGrantArgs{Harness: "codex", AgentLabel: "builder", AgentId: agentId, DayNanoUsd: &own})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := store.Make(t.Context(), &GatewayGrantArgs{Harness: "claude", AgentLabel: "builder", AgentId: agentId})
	if err != nil {
		t.Fatal(err)
	}
	call := func(grant *GatewayGrant) *InferCall {
		return &InferCall{Request: &InferRequest{Model: selection.Name, AgentId: &agentId, Budget: &InferBudgetRef{Kind: InferBudgetGrant, Id: grant.GrantId}},
			Entry: selection.Entry, Name: selection.Name, Effort: selection.Effort}
	}
	listed := func(label string, want ...string) {
		t.Helper()
		rows, err := device.ComputeBudgets(nil)
		if err != nil {
			t.Fatal(err)
		}
		shown := []string{}
		for _, row := range rows {
			if row.Subject == ComputeBudgetNameGrant && row.Period == "day" {
				shown = append(shown, fmt.Sprintf("%s: %s of %s", row.Name, approvalComputeUsd(uint64(*row.LeftNanoUsd)), approvalComputeUsd(uint64(row.CapNanoUsd))))
			}
		}
		slices.Sort(shown)
		if !slices.Equal(shown, want) {
			t.Fatalf("%s: the grants' days are %q, want %q", label, shown, want)
		}
	}
	listed("before any call", "claude, agent builder: $5.00 of $5.00", "codex, agent builder: $2.00 of $2.00")
	if err := gate.Admit(t.Context(), call(narrow)); err != nil {
		t.Fatal(err)
	}
	(&inferSourceChecker{sources: &InferCheckSources{Budgets: gate}}).charging(t.Context(), call(narrow)).record(testBudgetUsd(1.90))
	listed("after a call", "claude, agent builder: $3.10 of $5.00", "codex, agent builder: $0.10 of $2.00")
	refusal, ok := gate.Admit(t.Context(), call(narrow)).(*InferError)
	if !ok || refusal.Reason != InferQuotaReasonBudget || refusal.Budget != ComputeBudgetNameGrant || refusal.Period != "day" {
		t.Fatalf("a call past the grant's day: %+v", refusal)
	}
	if err := gate.Admit(t.Context(), call(plain)); err != nil {
		t.Fatalf("the agent's other grant: %v", err)
	}
	if rows, err := device.ComputeBudgets(&agentId); err != nil || slices.ContainsFunc(rows, func(row *ComputeBudgetRow) bool { return row.Subject == ComputeBudgetNameGrant }) {
		t.Fatalf("one agent's budgets hold a grant's: %v", err)
	}

	// a raise of each, which waits on its approval and then lifts the agent's day with the grant's
	if named, err := device.gatewayGrantAgentId(narrow.GrantId); err != nil || named != agentId {
		t.Fatalf("the grant's raise names agent %s, %v", named, err)
	}
	approvalId := NewId()
	args := &ComputeBudgetRaiseArgs{GrantId: &narrow.GrantId, Period: "day", AmountNanoUsd: int64(testBudgetUsd(10)), CurrentNanoUsd: own}
	if err := store.noteBudgetRaise(t.Context(), args, &ComputeBudgetRaiseResult{Outcome: ComputeBudgetRaisePending, ApprovalId: &approvalId}); err != nil {
		t.Fatal(err)
	}
	if waiting, err := store.Grant(narrow.GrantId); err != nil || len(waiting.PendingRaises) != 1 || waiting.PendingRaises[0].ApprovalId != approvalId || *waiting.DayNanoUsd != own {
		t.Fatalf("while the person decides: %+v, %v", waiting, err)
	}
	device.noteComputeBudgetRaise(&protocol.ComputeBudgetRaiseAnswer{ApprovalId: approvalId.Bytes(), SubjectId: agentId.Bytes(), Period: uint32(ComputeBudgetPeriodDay),
		Amount: testBudgetUsd(10), ExpireMs: device.clock.Now().AddDate(0, 2, 0).UnixMilli()})
	listed("approved with nobody left who asked", "claude, agent builder: $8.10 of $10.00", "codex, agent builder: $8.10 of $10.00")
	views, err := store.Views(Id{})
	if err != nil {
		t.Fatal(err)
	}
	settleGatewayViews(device, views)
	for _, view := range views {
		if raises := view.Grant.Raises; len(view.Grant.PendingRaises) != 0 || view.Grant.GrantId == narrow.GrantId && (len(raises) != 1 ||
			raises[0].ApprovalId != approvalId || raises[0].UntilMillis <= device.clock.Now().UnixMilli()) {
			t.Fatalf("a raise made with nobody left who asked is listed as %+v, waiting %+v", raises, view.Grant.PendingRaises)
		}
	}
	other := *args
	other.GrantId = &plain.GrantId
	for _, raised := range []*ComputeBudgetRaiseArgs{args, &other} {
		if err := store.noteBudgetRaise(t.Context(), raised, &ComputeBudgetRaiseResult{Outcome: ComputeBudgetRaiseDone}); err != nil {
			t.Fatal(err)
		}
	}
	listed("after the raise", "claude, agent builder: $8.10 of $10.00", "codex, agent builder: $8.10 of $10.00")
	if raised, err := store.Grant(narrow.GrantId); err != nil || len(raised.PendingRaises) != 0 || len(raised.Raises) != 1 || raised.Raises[0].ApprovalId != approvalId {
		t.Fatalf("the approved raise still waits: %+v, %v", raised, err)
	} else if *raised.DayNanoUsd != own {
		t.Fatalf("a raise of one day set the grant's amount to %d for good", *raised.DayNanoUsd)
	}
	if followed, err := store.Grant(plain.GrantId); err != nil || followed.DayNanoUsd != nil || len(followed.Raises) != 0 {
		t.Fatalf("a grant held to its agent's budget got one of its own: %+v, %v", followed, err)
	}

	// a call under a grant revoked meanwhile is refused
	if revoked, err := store.Revoke(t.Context(), plain.GrantId); err != nil || !revoked {
		t.Fatal(revoked, err)
	}
	if err := gate.Admit(t.Context(), call(plain)); err == nil {
		t.Fatal("a revoked grant's call was admitted")
	}
}
