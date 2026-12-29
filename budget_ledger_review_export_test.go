//go:build !ios_extension && !sidecar_http

// Exercise the real device budget sources on an enrolled local test net.
package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A $0.15 worst case through a covered synthetic model in the signed test policy.
func testBudgetReviewSelection(t *testing.T) *InferCatalogResolution {
	t.Helper()
	policy, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	model := testInferCatalogAnswerModel("teetest", "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1")
	model.ContextWindow = 8192
	model.MaxOutput = 512
	model.InputNanoUsdPerMillion = 17_000_000_000
	model.OutputNanoUsdPerMillion = 20_968_750_000
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{model}}
	catalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, policy, newTestInferCatalogClock(testAttestNow))
	entries, err := catalog.Entries(t.Context())
	if err != nil || len(entries) != 1 || !entries[0].matchesPolicyModel() {
		t.Fatalf("signed model: %v, %d entries", err, len(entries))
	}
	selection := &InferCatalogResolution{Entry: entries[0], Name: entries[0].Name("off"), Effort: "off"}
	if worst, ok := computeBudgetWorstCase(selection.Entry); !ok || worst != testBudgetUsd(.15) {
		t.Fatalf("price %d", worst)
	}
	return selection
}

// Turn a known amount of synthetic headroom into a settled ledger charge.
func testBudgetReviewSpend(t *testing.T, ledger *BudgetLedger, limits []*ComputeBudget, amount uint64) {
	t.Helper()
	call := NewId()
	if err := ledger.Hold(call, limits, amount); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Settle(call, amount); err != nil {
		t.Fatal(err)
	}
}

// What the person reads before the budget and what is left of it.
const testBudgetReviewRefusal = "independent review needs more room. Raise the budget or turn off independent review: compute budget exceeded: "

// Use a distinct registered billing subject, the real budget gate and
// ordinary signed config follower. No inference provider is opened.
func VerifyReviewDeviceBudgetForTest(t *testing.T, device *Sidecar) {
	t.Helper()
	selection := testBudgetReviewSelection(t)
	ledger, err := device.BudgetLedger()
	if err != nil {
		t.Fatal(err)
	}
	active, billing := NewId(), NewId()
	run := &HarnessRun{runId: NewId(), agentId: active, billingAgentId: &billing}
	agent := &harnessAgent{harness: &Harness{runBudgets: &sidecarRunBudgets{sidecar: device}}, id: active, spec: &HarnessAgentSpec{}, run: run}
	day := &ComputeBudget{Name: ComputeBudgetNameAgent, SubjectId: billing, Period: ComputeBudgetPeriodDay, CapNanoUsd: testBudgetUsd(5), DeviceCounts: true}
	// First prove the ordinary cap without an explicitly supplied run limit.
	testBudgetReviewSpend(t, ledger, []*ComputeBudget{day}, testBudgetUsd(4.90))
	low, err := agent.reserveReview(selection)
	err = harnessReviewReservationError(err)
	if low != nil || !errors.Is(err, ErrBudgetExceeded) ||
		err.Error() != testBudgetReviewRefusal+"the agent budget for the day has $0.10 left" || ledger.Room(day) != testBudgetUsd(.10) {
		t.Fatalf("short day: %v, %d left", err, ledger.Room(day))
	}
	// the check before the hold, which reads whether a model can be asked at all, refuses in the same words
	gate := &sidecarBudgetGate{sidecar: device}
	check := &InferRequest{Model: selection.Name}
	run.bindInferRequest(check)
	refused := gate.Admit(t.Context(), &InferCall{Request: check, Entry: selection.Entry, Name: selection.Name, Effort: selection.Effort})
	offer := harnessReviewOffer{selection: selection}
	if !offer.lacksRoom(refused) || offer.exceeded == nil || harnessReviewReservationError(offer.exceeded).Error() != err.Error() {
		t.Fatalf("short day before the hold: %v, kept %v", refused, offer.exceeded)
	}
	// room for one check of two: the first one's hold is back, and is counted as left
	billing = NewId()
	day.SubjectId = billing
	testBudgetReviewSpend(t, ledger, []*ComputeBudget{day}, testBudgetUsd(4.80))
	if low, err := agent.reserveReview(selection); low != nil || err == nil ||
		harnessReviewReservationError(err).Error() != testBudgetReviewRefusal+"the agent budget for the day has $0.20 left" || ledger.Room(day) != testBudgetUsd(.20) {
		t.Fatalf("room for one check: %v, %d left", err, ledger.Room(day))
	}
	// the run's own limit
	agent.spec.Budget = &HarnessBudget{Id: NewId(), RunNanoUsd: testBudgetUsd(.25)}
	if low, err := agent.reserveReview(selection); low != nil || err == nil ||
		harnessReviewReservationError(err).Error() != testBudgetReviewRefusal+"the run budget for the run has $0.25 left" {
		t.Fatalf("short run: %v", err)
	}
	billing = NewId()
	day.SubjectId = billing
	testBudgetReviewSpend(t, ledger, []*ComputeBudget{day}, testBudgetUsd(3))
	agent.spec.Budget = &HarnessBudget{Id: NewId(), RunNanoUsd: testBudgetUsd(2), DayNanoUsd: testBudgetUsd(7), MonthNanoUsd: testBudgetUsd(9)}
	reserve, err := agent.reserveReview(selection)
	if err != nil {
		t.Fatal(err)
	}
	defer reserve.close()
	if reserve.initial == nil || reserve.revised == nil || reserve.initial.callId == reserve.revised.callId || ledger.Room(day) != testBudgetUsd(1.70) {
		t.Fatalf("missing reservations, day left %d", ledger.Room(day))
	}
	periods := map[ComputeBudgetPeriod]uint64{}
	for _, budget := range reserve.budgets {
		if budget.Name == ComputeBudgetNameAgent {
			if budget.SubjectId != billing || periods[budget.Period] != 0 {
				t.Fatal("transient or duplicate agent budget")
			}
			periods[budget.Period] = budget.CapNanoUsd
		}
	}
	if periods[ComputeBudgetPeriodDay] != testBudgetUsd(5) || periods[ComputeBudgetPeriodMonth] != testBudgetUsd(9) {
		t.Fatalf("merged caps %v", periods)
	}
	testBudgetReviewSpend(t, ledger, reserve.budgets, testBudgetUsd(1.70))
	for index := range 2 {
		charge, err := reserve.start()
		if err != nil {
			t.Fatal(err)
		}
		request := &InferRequest{Model: selection.Name, ToolChoice: "none"}
		run.bindInferRequest(request)
		call := &InferCall{Request: request, Entry: selection.Entry, Name: selection.Name, Effort: selection.Effort}
		if gate.Admit(t.Context(), call) == nil {
			t.Fatal("unbound buyer spent the check's reservation")
		}
		ctx, err := reserve.bind(t.Context(), charge, request)
		if err != nil {
			t.Fatal(err)
		}
		if err := gate.Admit(ctx, call); err != nil {
			t.Fatalf("check %d: %v", index, err)
		}
		if gate.Admit(ctx, call) == nil {
			t.Fatal("duplicate dispatch")
		}
		if call.recheckRemoteAdmission == nil {
			t.Fatal("lost final check")
		}
		if refused := call.confirmRemoteAdmission(ctx); refused != nil {
			t.Fatal(refused)
		}
		charge.record(testBudgetUsd(.15))
		charge.finish()
	}
	if ledger.Room(day) != 0 || reserve.cost != testBudgetUsd(.30) || reserve.calls != 2 {
		t.Fatalf("day left %d, %s", ledger.Room(day), reserve.line())
	}
}

// The admission context and its router input for one check, made through
// the same private binding as a masked production request.
func testBoundBudgetReview(t *testing.T, scope *reviewBudgetScope, charge *harnessReviewCharge) (context.Context, *InferCall, *reviewBudgetInvocation) {
	t.Helper()
	run, active, billing := scope.run, scope.active, scope.billing
	request := &InferRequest{RunId: &run, AgentId: &active, billingAgentId: &billing, Model: scope.model.Name, ToolChoice: "none"}
	ctx, err := scope.bind(t.Context(), charge, request)
	if err != nil {
		t.Fatal(err)
	}
	call := &InferCall{Request: request, Name: scope.model.Name, Entry: scope.model.Entry.clone(), Effort: scope.model.Effort}
	return ctx, call, ctx.Value(reviewBudgetInvocationKey{}).(*reviewBudgetInvocation)
}
