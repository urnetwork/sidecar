// Refuse an unfunded relay before opening the response, including when a stop arrives during admission.
package computeservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
)

// Both response modes must report the retry interval without opening a successful stream. A spent
// grant stays spent even though the customer's hold was released before dispatch.
func TestComputeTeeRoutesShortAccountBeforeOpening(t *testing.T) {
	for _, stream := range []bool{false, true} {
		routes := newTestTeeRoutes(t)
		relay := routes.relay
		relay.accountStore.ledger.readBalance(relay.now, relay.terms.reserveUnits-1)
		if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
			t.Fatalf("prepare %d %s", status, body)
		}
		call := routes.invokeRequest()
		call.header.Stream = stream
		status, frames, body := routes.invoke(call)
		if status != http.StatusServiceUnavailable || frames != "" || body != string(relay.broker.capacity().body()) {
			t.Fatalf("stream %v, expected capacity with retry time, got %d %q %q", stream, status, frames, body)
		}
		if len(relay.calls) != 0 || !relay.operations.finished || relay.operations.decision == nil ||
			!relay.operations.decision.release || relay.operations.decision.accountHeld || relay.operations.dispatched {
			t.Fatal("a short account dispatched the call or kept its customer hold")
		}
		relay.accountStore.ledger.readBalance(relay.now, relay.terms.reserveUnits)
		_, frames, _ = routes.invoke(call)
		if len(relay.calls) != 0 || frames != "" {
			t.Fatal("replenishing the account revived a spent grant")
		}
	}
}

// Calls that arrive together wait for the provider account's one row. A call whose wait runs out has reserved nothing: it
// is told when to come again and its customer hold is released, never sent an empty answer over a hold left open.
func TestComputeTeeRoutesBusyAccountBeforeOpening(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("prepare %d %s", status, body)
	}
	relay.accountStore.busy = true
	status, frames, body := routes.invoke(routes.invokeRequest())
	if status != http.StatusServiceUnavailable || frames != "" || body != string(relay.broker.capacity().body()) {
		t.Fatalf("expected capacity with retry time, got %d %q %q", status, frames, body)
	}
	if _, held := relay.accountStore.exposure(); len(relay.calls) != 0 || held != 0 || !relay.operations.finished ||
		relay.operations.decision == nil || !relay.operations.decision.release || relay.operations.decision.accountHeld {
		t.Fatal("a busy account dispatched the call or kept a hold")
	}
}

// The operator stop can arrive while the provider reservation blocks. The next read must release
// both holds before any stream opens or the provider is contacted.
func TestPausedTeeAfterAccountHold(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("prepare %d %s", status, body)
	}
	routes.fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) {
		_, held := relay.accountStore.exposure()
		return held > 0, nil
	}
	status, frames, body := routes.invoke(routes.invokeRequest())
	if status != http.StatusServiceUnavailable || frames != "" || !strings.Contains(body, `"code":"paused"`) {
		t.Fatalf("expected a pause after the hold, got %d %q %q", status, frames, body)
	}
	exposure, held := relay.accountStore.exposure()
	if len(relay.calls) != 0 || held != 0 || exposure.unreflectedUnits != 0 || !relay.operations.finished ||
		relay.operations.decision == nil || !relay.operations.decision.release || !relay.operations.decision.accountHeld {
		t.Fatal("a pause during admission left a hold or dispatched the request")
	}
}

// Failure during the opening flush leaves the route responsible for both reservations.
func TestComputeTeeRoutesOpeningFailureReleasesBothHolds(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("prepare %d %s", status, body)
	}
	call := routes.invokeRequest()
	body, err := proto.Marshal(call.body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://compute.example/v1/infer", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+routes.fixture.token())
	request.Header.Set("Content-Type", computeContentTypeProtobuf)
	request.Header.Set(computeForwardedForHeader, "192.0.2.10")
	request.Header.Set(ComputeInferHeaderName, base64.RawURLEncoding.EncodeToString(call.encodedHeader(t)))
	heldAtFlush := 0
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder(), onFlush: func() error {
		_, heldAtFlush = relay.accountStore.exposure()
		return io.ErrClosedPipe
	}}
	routes.fixture.engine.Handler().ServeHTTP(&computeInferTestDeadlineWriter{ResponseWriter: response}, request)
	exposure, held := relay.accountStore.exposure()
	if heldAtFlush != 1 || len(relay.calls) != 0 || held != 0 || exposure.unreflectedUnits != 0 ||
		!relay.operations.finished || relay.operations.decision == nil || !relay.operations.decision.release ||
		!relay.operations.decision.accountHeld || relay.operations.dispatched {
		t.Fatalf("opening flush saw %d holds, left %d, dispatch %t, HTTP %d", heldAtFlush, held, relay.operations.dispatched, response.Code)
	}
}

// Even with the stream open, a stop during the final grant check must prevent the actual provider call.
func TestPausedTeeBeforeDispatch(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("prepare %d %s", status, body)
	}
	stopped := false
	relay.operations.onBegin = func() { stopped = true }
	routes.fixture.engine.deps.testPaymentStopped = func(context.Context) (bool, error) { return stopped, nil }
	status, frames, _ := routes.invoke(routes.invokeRequest())
	exposure, held := relay.accountStore.exposure()
	// nothing ran, which the open stream says in place of an answer
	if status != http.StatusOK || frames != "event: ur_refused\ndata: 503\n\n" || !stopped || len(relay.calls) != 0 || held != 0 ||
		exposure.unreflectedUnits != 0 || !relay.operations.finished || relay.operations.decision == nil ||
		!relay.operations.decision.release || !relay.operations.decision.accountHeld {
		t.Fatalf("late stop, status %d, frames %q, held %d, provider calls %d", status, frames, held, len(relay.calls))
	}
}

// An adapter whose signer refuses every call's cost.
type testTeeSpendLimit struct {
	*testTeeRelay
	refusal error
	asked   []computeTeeDispatch
}

// See computeTeeSpendAdapter.
func (self *testTeeSpendLimit) permitSpend(ctx context.Context, dispatch computeTeeDispatch) error {
	self.asked = append(self.asked, dispatch)
	return self.refusal
}

// A call past the signer's limit answers capacity before any stream opens, reaches no provider and releases both holds,
// so nobody is charged. The log says which limit; the answer to the device doesn't.
func TestComputeTeeRoutesRefuseACallPastTheSignersLimit(t *testing.T) {
	for _, stream := range []bool{false, true} {
		routes := newTestTeeRoutes(t)
		relay := routes.relay
		relay.terms.nanoUsdPerUnit = 1
		limit := &testTeeSpendLimit{testTeeRelay: relay, refusal: errors.New("past day_max_usd")}
		relay.broker.adapter = limit
		log := &testComputeLog{}
		routes.fixture.engine.log = log
		if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
			t.Fatalf("prepare %d %s", status, body)
		}
		call := routes.invokeRequest()
		call.header.Stream = stream
		status, frames, body := routes.invoke(call)
		if status != http.StatusServiceUnavailable || frames != "" || body != string(relay.broker.capacity().body()) || strings.Contains(body, "day_max_usd") {
			t.Fatalf("stream %v: %d %q %q", stream, status, frames, body)
		}
		exposure, held := relay.accountStore.exposure()
		if len(relay.calls) != 0 || held != 0 || exposure.unreflectedUnits != 0 || relay.operations.dispatched || !relay.operations.finished ||
			relay.operations.decision == nil || !relay.operations.decision.release || !relay.operations.decision.accountHeld {
			t.Fatalf("stream %v: a refused call kept a hold or was sent", stream)
		}
		want := &ComputeHotkeySpend{RequestId: limit.asked[0].opKey, NanoUsd: int64(relay.terms.reserveUnits) * relay.terms.nanoUsdPerUnit}
		if spend := limit.asked[0].spend(); len(limit.asked) != 1 || spend == nil || *spend != *want {
			t.Fatalf("asked %d times for %+v, want %+v", len(limit.asked), spend, want)
		}
		if !strings.Contains(log.text(), "past day_max_usd") {
			t.Fatalf("the log does not say why: %q", log.text())
		}
	}
}

// The open calls of one network hold at most its share at their worst case, and one of its calls always goes through,
// whatever it costs. A network at its share does not hold up another's, and gets its next call once one has ended. The
// refusal carries a time to try again.
func TestComputeChutesNetworkShareHoldsOneNetworkAlone(t *testing.T) {
	relay := newTestTeeRelay(t)
	relay.accountStore.ledger.readBalance(relay.now, 1000)
	account := relay.broker.account
	account.settings.NetworkOpenUnits = 20
	busy, other := sidecar.NewId(), sidecar.NewId()
	admit := func(networkId sidecar.Id, units computeUsdcUnits) (sidecar.Id, *ComputeRefusal) {
		requestId := sidecar.NewId()
		waits := account.waits(t.Context(), networkId, units)
		refusal := account.admit(t.Context(), networkId, requestId, units)
		if (waits == nil) != (refusal == nil) {
			t.Fatalf("prepare's answer %+v and the admission's %+v differ", waits, refusal)
		}
		return requestId, refusal
	}
	var opened []sidecar.Id
	for i := 0; i < 10; i += 1 {
		requestId, refusal := admit(busy, 8)
		if refusal == nil {
			opened = append(opened, requestId)
		} else if refusal.Code != ComputeRefusalHeld || refusal.Reason != sidecar.InferHeldNetworkCalls || refusal.RetryAfter != account.settings.NetworkRetryAfter {
			t.Fatalf("call %d: %+v", i, refusal)
		}
	}
	if len(opened) != 2 {
		t.Fatalf("a share of 20 took %d calls of 8", len(opened))
	}
	if _, refusal := admit(other, 8); refusal != nil {
		t.Fatalf("another network beside the busy one: %+v", refusal)
	}
	if err := relay.accountStore.release(t.Context(), account.account(), opened[0]); err != nil {
		t.Fatal(err)
	}
	if _, refusal := admit(busy, 8); refusal != nil {
		t.Fatalf("the busy network once a call ended: %+v", refusal)
	}
	wide := sidecar.NewId()
	if _, refusal := admit(wide, 30); refusal != nil {
		t.Fatalf("a network's one call past its share: %+v", refusal)
	}
	if _, refusal := admit(wide, 1); refusal == nil || refusal.Code != ComputeRefusalHeld {
		t.Fatalf("a second call beside it: %+v", refusal)
	}
}

// A call past its network's share is told at prepare, before a nonce is granted, and at the invoke where another of the
// network's was admitted meanwhile: held, in both response modes, nothing sent and both holds released.
func TestComputeTeeRoutesHoldACallPastItsNetworksShare(t *testing.T) {
	for _, stream := range []bool{false, true} {
		routes := newTestTeeRoutes(t)
		relay := routes.relay
		account := relay.broker.account
		account.settings.NetworkOpenUnits = int64(relay.terms.reserveUnits)
		relay.accountStore.ledger.readBalance(relay.now, 1000)
		want := string(account.networkHeld().body())
		if !strings.Contains(want, `"code":"held"`) || !strings.Contains(want, `"reason":"network_calls"`) {
			t.Fatalf("the refusal reads %s", want)
		}
		open := func() sidecar.Id {
			requestId := sidecar.NewId()
			if refusal := account.admit(t.Context(), routes.fixture.networkId, requestId, 1); refusal != nil {
				t.Fatalf("the network's other call: %+v", refusal)
			}
			return requestId
		}
		first := open()
		if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusTooManyRequests || body != want || len(relay.operations.grants) != 0 {
			t.Fatalf("stream %v: prepare past the share: %d %q, %d grants", stream, status, body, len(relay.operations.grants))
		}
		if err := relay.accountStore.release(t.Context(), account.account(), first); err != nil {
			t.Fatal(err)
		}
		if status, _, body := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
			t.Fatalf("stream %v: prepare once the other ended: %d %s", stream, status, body)
		}
		open()
		call := routes.invokeRequest()
		call.header.Stream = stream
		if status, frames, body := routes.invoke(call); status != http.StatusTooManyRequests || frames != "" || body != want {
			t.Fatalf("stream %v: invoke past the share: %d %q %q", stream, status, frames, body)
		}
		if _, held := relay.accountStore.exposure(); held != 1 || len(relay.calls) != 0 || relay.operations.dispatched || !relay.operations.finished ||
			relay.operations.decision == nil || !relay.operations.decision.release || relay.operations.decision.accountHeld {
			t.Fatalf("stream %v: a held call was sent or kept a hold, %d stand", stream, held)
		}
	}
}
