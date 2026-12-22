// A payment pause applies to new work only. These calls exercise the normal authorizers and their ledger seams.
package computeservice

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// A budget's refusal names the budget and its period, which the device's offer to raise it needs (§6.6, §44.4), and
// never its subject or cap. A refusal of the balance, or of holds, names none.
func TestLedgerRefusalNamesItsBudgetAndPeriod(t *testing.T) {
	line := &model.ComputeBudgetLine{SubjectId: sidecar.NewId(), Budget: model.ComputeBudgetAgent, Period: model.ComputeBudgetPeriodDay, CapNanoUsd: 5_000_000_000}
	for _, c := range []struct {
		refusal *controller.ComputeRefusal
		want    string
	}{
		{refusal: &controller.ComputeRefusal{Reason: controller.ComputeRefusalBudget, Line: line},
			want: `{"code":"insufficient_quota","reason":"budget","budget":"agent","period":"day"}`},
		{refusal: &controller.ComputeRefusal{Reason: controller.ComputeRefusalBalance}, want: `{"code":"insufficient_quota","reason":"balance"}`},
		{refusal: &controller.ComputeRefusal{Reason: controller.ComputeRefusalHeld, RetryAfter: time.Second},
			want: `{"code":"insufficient_quota","reason":"held","retry_after_ms":1000}`},
	} {
		if body := string(computeLedgerRefusal(c.refusal).body()); body != c.want {
			t.Errorf("%s answers %s, want %s", c.refusal.Reason, body, c.want)
		}
	}
}

// No reason, amount or other balance hint belongs in this response.
func TestPausedSaysNoBalance(t *testing.T) {
	fixture := newComputeFixture(t, nil)
	fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) { return false, errors.New("private store unavailable") }
	refusal := fixture.engine.paymentPause(t.Context())
	if refusal == nil || string(refusal.body()) != `{"code":"paused","retry_after_ms":900000}` {
		t.Fatalf("refusal %+v", refusal)
	}
}

// The direct and search brokers cannot reserve, sign or charge while the operator stop stands.
func TestPausedRefusesNewPaidCalls(t *testing.T) {
	stopped := func(context.Context) (bool, error) { return true, nil }
	direct := newTestDirectWorld(t, nil)
	direct.fixture.engine.deps.testPaymentStopped = stopped
	recorder := direct.authorize(direct.request(testComputeId("request-1"), "{}"))
	requireDirectRefusal(t, recorder, ComputeRefusalPaused, "")
	if holds, released, open := direct.ledger.state(); len(holds)+len(released)+open+len(direct.signer.signed()) != 0 {
		t.Fatal("a paused direct call moved the ledger or signed")
	}
	search := newComputeSearchFixture(t, nil)
	search.engine.deps.testPaymentStopped = stopped
	recorder, _ = search.authorize(search.request(testSearchRequestId("paused"), 1))
	requireComputeRefusal(t, recorder, http.StatusServiceUnavailable, ComputeRefusalPaused)
	if recorder.Header().Get("Retry-After") != "900" || search.ledger.openCount() != 0 || len(search.signer.signList())+len(search.ledger.eventList()) != 0 {
		t.Fatal("paused search lost the retry interval, moved the ledger or signed")
	}
}

// Exercise both TEE routes. A grant issued while running cannot start work after a stop.
func TestPausedBalanceUnchanged(t *testing.T) {
	routes := newTestTeeRoutes(t)
	var paused atomic.Bool
	routes.fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) { return paused.Load(), nil }
	paused.Store(true)
	if code, _, body := routes.prepare(routes.prepareRequest()); code != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"paused"`) || len(routes.relay.operations.grants) != 0 {
		t.Fatalf("paused prepare %d %s", code, body)
	}
	paused.Store(false)
	if code, _, body := routes.prepare(routes.prepareRequest()); code != http.StatusOK {
		t.Fatalf("prepare %d %s", code, body)
	}
	paused.Store(true)
	if code, _, body := routes.invoke(routes.invokeRequest()); code != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"paused"`) || len(routes.relay.calls) != 0 || len(routes.relay.operations.grants) != 3 {
		t.Fatalf("paused invoke %d %s", code, body)
	}
}

// Stop after a hold, at the last read before asking a signer. Both authorizers release without signing.
func TestPausedReleasesHolds(t *testing.T) {
	direct := newTestDirectWorld(t, nil)
	direct.fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) {
		_, _, open := direct.ledger.state()
		return open != 0, nil
	}
	requireDirectRefusal(t, direct.authorize(direct.request(testComputeId("request-1"), "{}")), ComputeRefusalPaused, "")
	if holds, released, open := direct.ledger.state(); len(holds) != 1 || len(released) != 1 || open != 0 || len(direct.signer.signed()) != 0 {
		t.Fatal("a direct call left its hold or signed")
	}
	search := newComputeSearchFixture(t, nil)
	search.engine.deps.testPaymentStopped = func(context.Context) (bool, error) { return search.ledger.openCount() != 0, nil }
	recorder, _ := search.authorize(search.request(testSearchRequestId("paused"), 1))
	requireComputeRefusal(t, recorder, http.StatusServiceUnavailable, ComputeRefusalPaused)
	if search.ledger.openCount() != 0 || len(search.signer.signList()) != 0 || len(search.ledger.eventList()) != 2 {
		t.Fatal("a search left its hold or signed")
	}
}

// A signature already made remains valid. Settlement does not ask for a new authorization.
func TestPausedLetsRunningCallsEnd(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, answer := world.admit(testComputeId("request-1"), "{}", 1)
	world.fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) { return true, nil }
	world.adapter.answer(request.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 2000, OutputTokens: 1000})
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.run()
	if settled, charge := world.settled(answer.GetOpKey()); settled == nil || charge.AmountNanoUsd != 2000*600+1000*2400 {
		t.Fatalf("running call settled %+v %+v", settled, charge)
	}
}

// Clearing the same reader admits the original request once. A pause consumes neither ticket nor nonce.
func TestUnpausedWorksAgain(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	paused := true
	world.fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) { return paused, nil }
	request := world.request(testComputeId("request-1"), "{}")
	requireDirectRefusal(t, world.authorize(request), ComputeRefusalPaused, "")
	paused = false
	world.requireSigned(request, world.answer(world.authorize(request)))
}
