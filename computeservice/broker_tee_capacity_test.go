// Refuse an unfunded relay before opening the response, including when a stop arrives during admission.
package computeservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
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
	if status != http.StatusOK || frames != "" || !stopped || len(relay.calls) != 0 || held != 0 ||
		exposure.unreflectedUnits != 0 || !relay.operations.finished || relay.operations.decision == nil ||
		!relay.operations.decision.release || !relay.operations.decision.accountHeld {
		t.Fatalf("late stop, status %d, frames %q, held %d, provider calls %d", status, frames, held, len(relay.calls))
	}
}
