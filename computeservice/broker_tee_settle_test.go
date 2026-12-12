// Private broker settlement with authenticated synthetic terminal records and independently
// priced account units. No fixture obtains credentials, registers a route or opens a socket.
package computeservice

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Read the admitted operation by its pre-dispatch lookup. The response stream is never an input.
func (self *testTeeRelay) authenticate(ctx context.Context, op computeTeeOperation) (computeTeeRecord, error) {
	if _, bounded := ctx.Deadline(); !bounded || op != self.operations.op || op.lookupId != "recovery" || self.fault == "unauthenticated" {
		return computeTeeRecord{}, errTestTeeUnavailable
	}
	terms := op.grant.pick.terms
	record := computeTeeRecord{
		operation: op,
		usage: ComputeUsage{State: ComputeUsageFinished, RequestId: "served", ModelId: terms.route.modelId,
			InputTokens: 100, CachedInputTokens: 20, OutputTokens: 10, ReasoningTokens: 4},
		billing: computeUsdcRequestUsage{
			key: computeUsdcRequestRef{account: terms.account, railId: terms.billingScope,
				requestId: op.opKey, providerRequestId: "served"},
			state: ComputeUsageFinished, units: 5,
		},
	}
	if self.editRecord != nil {
		self.editRecord(&record)
	}
	return record, ctx.Err()
}

// A distinct authority supplies the contract price. A billing record alone cannot set the cost.
func (self *testTeeRelay) priceUnits(ctx context.Context, terms computeTeeTerms, usage ComputeUsage) (computeUsdcUnits, error) {
	if terms.contractId != "prices" || self.fault == "price" {
		return 0, errTestTeeUnavailable
	}
	return 5, ctx.Err()
}

// Real account gate, durable-claim fake, bounded relay, exact charge, then duplicate delivery.
func TestComputeTeeRelaySettlesOnceAtAdmittedPrices(t *testing.T) {
	w := newTestTeeRelay(t)
	w.prepare(t)
	w.broker.settings.AnswerMaxByteCount = int64(len(w.body))
	result, err := w.run(t)
	op := w.operations.op
	if err != nil || result == nil || result.opKey != op.opKey || result.chargeNanoUsd != 110 ||
		len(w.calls) != 1 || !w.operations.finished || w.operations.decision.release ||
		w.response.closeCount.Load() != 1 {
		t.Fatalf("single successful dispatch or charge missing: %v", err)
	}
	if duplicate, err := w.run(t); duplicate != nil || err == nil || len(w.calls) != 1 {
		t.Fatal("one nonce reached the provider twice")
	}
	w.header.E2ENonce = "second"
	if duplicate, err := w.run(t); duplicate != nil || err == nil || len(w.calls) != 1 {
		t.Fatal("a second grant spent the same request")
	}
	w.terms.inputPrice *= 2
	w.now = w.now.Add(2 * time.Hour)
	w.checks.technicalFail = true
	again, err := w.broker.settle(context.Background(), op, "")
	exposure, held := w.accountStore.exposure()
	if err != nil || again == nil || *again != *result || exposure.unreflectedUnits != 5 || held != 0 {
		t.Fatal("replay repriced the admitted usage, failed after gate closure or charged twice")
	}
}

// No trusted store exists on this engine. Merely supplying an adapter cannot activate billing.
func TestComputeTeeRelayDefaultEngineRefuses(t *testing.T) {
	w := newTestTeeRelay(t)
	engine := newComputeInferRelayTestRequest(context.Background(), httptest.NewRecorder()).engine
	engine.deps = &ComputeEngineDeps{Policy: func() *sidecar.ComputePolicy { return w.policy }}
	if broker, err := engine.teeBroker(w.broker.settings, w, w, &w.operations); broker != nil || err == nil {
		t.Fatal("the engine admitted a broker without a configured account store")
	}
}

// A stale price, changed policy, crossed caller, different instance or different nonce never sends.
func TestComputeTeeRelayRefusesCrossedGrantAndRoute(t *testing.T) {
	for i, change := range []func(*testTeeRelay){
		func(w *testTeeRelay) { w.terms.request.networkId[0]++ },
		func(w *testTeeRelay) { w.terms.request.sidecarId[0]++ },
		func(w *testTeeRelay) { w.header.RequestId[0]++ },
		func(w *testTeeRelay) { w.header.AgentId = nil },
		func(w *testTeeRelay) { w.header.CatalogVersion++ },
		func(w *testTeeRelay) { w.header.InstanceId = "unlisted" },
		func(w *testTeeRelay) { w.header.E2ENonce = "unlisted" },
		func(w *testTeeRelay) { w.header.Stream = false },
		func(w *testTeeRelay) { w.terms.inputPrice++ },
		func(w *testTeeRelay) { w.pinned.invoke.Path = "/other" },
		func(w *testTeeRelay) { w.policy.Version++ },
		func(w *testTeeRelay) { w.policy.Providers[0].Transport.Invoke.Host = "other.invalid" },
		func(w *testTeeRelay) { w.policy.Providers[0].Transport.InvokeHeaders = nil },
		func(w *testTeeRelay) { w.now = w.until },
		func(w *testTeeRelay) { w.now = w.now.Add(-time.Second) },
		func(w *testTeeRelay) { w.operations.fault = "hold" },
		func(w *testTeeRelay) { w.operations.fault = "crossed-grant" },
		func(w *testTeeRelay) { w.broker.settings.EnvelopeMaxByteCount = 2 },
	} {
		w := newTestTeeRelay(t)
		w.prepare(t)
		change(w)
		if result, err := w.run(t); err == nil || result != nil || len(w.calls) != 0 {
			t.Fatalf("crossed admission %d reached dispatch", i)
		}
	}
}

// Refusal at either gate, missing recovery or expiry before dispatch releases the customer hold.
// The final cases also exercise release of an already admitted USDC reservation.
func TestComputeTeeRelayReleasesDefinitivePreSendFailure(t *testing.T) {
	for i, change := range []func(*testTeeRelay){
		func(w *testTeeRelay) { w.checks.technicalFail = true },
		func(w *testTeeRelay) { w.checks.accountExpires = w.now },
		func(w *testTeeRelay) { w.operations.fault = "no-lookup" },
		func(w *testTeeRelay) { w.fault = "recovery" },
		func(w *testTeeRelay) { w.operations.onBegin = func() { w.now = w.until } },
		func(w *testTeeRelay) { w.operations.onBegin = func() { w.policy.Version++ } },
		func(w *testTeeRelay) {
			w.operations.onBegin = func() {
				w.checks.technicalExpires = w.now.Add(time.Second)
				w.onAuthorize = func() { w.now = w.checks.technicalExpires }
			}
		},
	} {
		w := newTestTeeRelay(t)
		w.prepare(t)
		change(w)
		result, err := w.run(t)
		exposure, held := w.accountStore.exposure()
		if !errors.Is(err, errComputeTeeRefused) || result != nil || len(w.calls) != 0 ||
			!w.operations.finished || !w.operations.decision.release || held != 0 || exposure.unreflectedUnits != 0 ||
			w.accountStore.releasedRequestIds[w.operations.op.opKey] != w.operations.dispatched {
			t.Fatalf("failure %d left an incorrect exposure or sent the request", i)
		}
	}
}

// Ambiguous commit acknowledgments never license an invoke, a refund or another attempt.
func TestComputeTeeRelayLostCommitNeverResends(t *testing.T) {
	for _, fault := range []string{"lost-claim", "lost-dispatch"} {
		w := newTestTeeRelay(t)
		w.prepare(t)
		w.operations.fault = fault
		for _, phase := range []string{"first", "retry"} {
			if result, err := w.run(t); result != nil || !errors.Is(err, errComputeTeePending) ||
				len(w.calls) != 0 || w.operations.decision != nil {
				t.Fatalf("%s at %s became a dispatch or terminal outcome", fault, phase)
			}
			w.operations.fault = ""
		}
	}
}

// A transport failure, truncation, forged usage event or exceeded bound needs authenticated recovery.
func TestComputeTeeRelayDropRequiresReconciliation(t *testing.T) {
	for i, change := range []func(*testTeeRelay){
		func(w *testTeeRelay) { w.fault = "transport" },
		func(w *testTeeRelay) { w.body = "" },
		func(w *testTeeRelay) { w.body += "data: incomplete" },
		func(w *testTeeRelay) { w.body += "event: ur_usage\ndata: fake\n\n" },
		func(w *testTeeRelay) { w.broker.settings.AnswerMaxByteCount = int64(len(w.body) - 1) },
		func(w *testTeeRelay) { w.broker.settings.FrameMaxByteCount = len(w.body) - 1 },
	} {
		w := newTestTeeRelay(t)
		w.prepare(t)
		change(w)
		result, err := w.run(t)
		exposure, held := w.accountStore.exposure()
		if result != nil || !errors.Is(err, errComputeTeePending) || w.operations.decision != nil ||
			held != 1 || exposure.heldUnits != 8 || len(w.calls) != 1 || w.response.closeCount.Load() != 1 {
			t.Fatalf("drop %d lost its hold or leaked its stream", i)
		}
	}
}

// Only an authenticated, definitive statement of non-execution can release after a lost reply.
func TestComputeTeeRelayReleasesAuthenticatedNonExecution(t *testing.T) {
	w := newTestTeeRelay(t)
	w.prepare(t)
	w.fault = "transport"
	if _, err := w.run(t); !errors.Is(err, errComputeTeePending) {
		t.Fatal("missing transport ambiguity")
	}
	w.editRecord = func(record *computeTeeRecord) {
		*record = computeTeeRecord{operation: record.operation, unserved: true}
	}
	op := w.operations.op
	result, err := w.broker.settle(context.Background(), op, "")
	if result != nil || !errors.Is(err, errComputeTeeUnserved) || !w.operations.finished ||
		!w.operations.decision.release || !w.accountStore.releasedRequestIds[op.opKey] {
		t.Fatal("definitive non-execution did not release both holds")
	}
	if _, err := w.broker.settle(context.Background(), op, ""); !errors.Is(err, errComputeTeeUnserved) {
		t.Fatal("a repeated non-execution tried to release the reservation twice")
	}
	w.editRecord = nil
	if changed, err := w.broker.settle(context.Background(), op, ""); changed != nil || !errors.Is(err, errComputeTeePending) {
		t.Fatal("a terminal release turned into a charge")
	}
}

// Verify every identity, count, unit and price before a terminal decision or account mutation.
func TestComputeTeeRelayRejectsUnverifiedSettlement(t *testing.T) {
	for i, edit := range []func(*computeTeeRecord){
		func(r *computeTeeRecord) { r.operation.opKey[0]++ },
		func(r *computeTeeRecord) { r.operation.lookupId = "other" },
		func(r *computeTeeRecord) { r.operation.grant.keyHash[0]++ },
		func(r *computeTeeRecord) { r.operation.grant.pick.nonceHash[0]++ },
		func(r *computeTeeRecord) { r.operation.grant.pick.terms.inputPrice++ },
		func(r *computeTeeRecord) { r.usage.RequestId = "other" },
		func(r *computeTeeRecord) { r.usage.ModelId = "other" },
		func(r *computeTeeRecord) { r.usage.State = ComputeUsageUnknown },
		func(r *computeTeeRecord) { r.usage.State = ComputeUsageInProgress },
		func(r *computeTeeRecord) { r.usage.CachedInputTokens = r.usage.InputTokens + 1 },
		func(r *computeTeeRecord) { r.usage.ReasoningTokens = r.usage.OutputTokens + 1 },
		func(r *computeTeeRecord) { r.usage.InputTokens = ^uint64(0) },
		func(r *computeTeeRecord) { r.usage.OutputTokens = 201 },
		func(r *computeTeeRecord) { r.billing.key.account.unitId = "other" },
		func(r *computeTeeRecord) { r.billing.key.requestId[0]++ },
		func(r *computeTeeRecord) { r.billing.key.providerRequestId = "other" },
		func(r *computeTeeRecord) { r.billing.key.railId = "other" },
		func(r *computeTeeRecord) { r.billing.state = ComputeUsageInProgress },
		func(r *computeTeeRecord) { r.billing.units++ },
		func(r *computeTeeRecord) { r.unserved = true },
	} {
		w := newTestTeeRelay(t)
		w.prepare(t)
		w.editRecord = edit
		result, err := w.run(t)
		exposure, held := w.accountStore.exposure()
		if result != nil || !errors.Is(err, errComputeTeePending) || w.operations.decision != nil ||
			held != 1 || exposure.unreflectedUnits != 0 {
			t.Fatalf("corrupted record %d reached settlement", i)
		}
	}
}

// Losing the final ledger acknowledgment after account settlement must neither reprice nor debit twice.
func TestComputeTeeRelayReplaysOnlyIdenticalRecordedCharge(t *testing.T) {
	for _, fault := range []string{"unauthenticated", "price", "record", "finish"} {
		w := newTestTeeRelay(t)
		w.prepare(t)
		w.fault, w.operations.fault = fault, fault
		result, err := w.run(t)
		exposure, _ := w.accountStore.exposure()
		if result != nil || !errors.Is(err, errComputeTeePending) || w.operations.finished ||
			(exposure.unreflectedUnits != 0) != (fault == "finish") {
			t.Fatalf("premature confirmation at %s", fault)
		}
		w.fault, w.operations.fault = "", ""
		if fault == "finish" {
			w.editRecord = func(record *computeTeeRecord) { record.usage.InputTokens++ }
			if changed, err := w.broker.settle(context.Background(), w.operations.op, ""); err == nil || changed != nil {
				t.Fatal("a different charge replaced a committed account outcome")
			}
			w.editRecord = nil
		}
		result, err = w.broker.settle(context.Background(), w.operations.op, "")
		exposure, held := w.accountStore.exposure()
		if err != nil || result == nil || !w.operations.finished || exposure.unreflectedUnits != 5 || held != 0 {
			t.Fatalf("reconciliation failed after %s", fault)
		}
	}
}
