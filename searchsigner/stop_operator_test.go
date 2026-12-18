// The signer is durable and independent. A restart, a repeated request or an out-of-order update must
// not resume signatures accidentally.
package searchsigner

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A stop reaches another already-running host and a restarted host. Neither Restart nor a stale clear can erase it.
func TestSearchSignerOperatorStopDurable(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	other := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{sharedWith: world})
	revision := int64(1)
	post := func(value int64) {
		t.Helper()
		recorder := world.serve(http.MethodPost, SearchSignerOperatorStopPath, testSearchSignerMarshal(t, &protocol.SearchSignerOperatorStop{Revision: &value}))
		if recorder.Code != http.StatusOK {
			t.Fatalf("operator stop %d returned %d", value, recorder.Code)
		}
	}
	if recorder := world.serve(http.MethodPost, SearchSignerOperatorStopPath, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing revision returned %d", recorder.Code)
	}
	post(revision)
	post(revision)
	if err := world.signer.Restart(world.ctx); err != nil {
		t.Fatal(err)
	}
	restarted := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{sharedWith: world})
	for _, host := range []*testSearchSignerWorld{world, other, restarted} {
		if !host.signer.Stopped() {
			t.Fatal("a signer host resumed on its own")
		}
		sealed, _ := host.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("stopped"), 10_000)
		answer, err := host.sign(testSearchSignerTicket("stopped"), 10_000, sealed)
		requireSearchSignRefusal(t, answer, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)
	}
	if world.store.NonceCount() != 0 {
		t.Fatal("a stopped signer issued a nonce")
	}
	post(3)
	post(2)
	if !other.signer.Stopped() {
		t.Fatal("a delayed clear reopened a later stop")
	}
	post(4)
	if other.signer.Stopped() {
		t.Fatal("current clear did not reach existing replicas")
	}
	sealed, key := other.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("running"), 10_000)
	other.mustSign(testSearchSignerTicket("running"), 10_000, sealed, key)
}

// A completed signature is not recalled. An operator clear never overrides the watcher's independent incident.
func TestStopRacesASignatureAlreadyMade(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	sealed, key := world.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("before"), 10_000)
	world.mustSign(testSearchSignerTicket("before"), 10_000, sealed, key)
	if _, err := world.signer.OperatorStop(world.ctx, 1); err != nil {
		t.Fatal(err)
	}
	if world.store.NonceCount() != 1 {
		t.Fatal("lost a completed authorization")
	}
	world.signer.raiseStop(world.ctx, searchSignerStopForeignTransfer, &searchSignerPosition{blockNumber: 2, blockTime: world.clock.Now()})
	answer, err := world.signer.OperatorStop(world.ctx, 2)
	if err != nil || !answer.GetAutomaticStop() || !world.signer.Stopped() {
		t.Fatalf("lost an independent stop %v %v", answer, err)
	}
}
