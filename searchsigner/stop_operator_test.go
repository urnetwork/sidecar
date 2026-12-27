// The signer is durable and independent. A restart, a repeated request or an out-of-order update must
// not resume signatures accidentally.
package searchsigner

import (
	"net/http"
	"slices"
	"testing"
	"time"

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

// A watcher can run on another live host between broker polls. Its durable decision must block a new
// signature and refill on every replica, including after an operator clear reaches that replica.
func TestSearchSignerWatcherStopsLiveReplica(t *testing.T) {
	watcher := newTestSearchSignerWorld(t, nil)
	other := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{sharedWith: watcher})
	if other.signer.Stopped() {
		t.Fatal("the second host started stopped")
	}
	watcher.signer.raiseStop(watcher.ctx, searchSignerStopForeignTransfer, &searchSignerPosition{blockNumber: 2, blockTime: watcher.clock.Now()})
	for _, label := range []string{"before delivery", "after clear"} {
		sealed, _ := other.seal(testSearchSignerAddress("payee"), testSearchSignerNonce(label), 10_000)
		answer, err := other.sign(testSearchSignerTicket(label), 10_000, sealed)
		requireSearchSignRefusal(t, answer, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)
		if !other.signer.Stopped() || watcher.store.NonceCount() != 0 {
			t.Fatalf("%s allowed a refill or issued a nonce", label)
		}
		status, err := other.signer.OperatorStop(other.ctx, 2)
		if err != nil || !status.GetAutomaticStop() || status.GetRevision() != 2 {
			t.Fatalf("watcher incident lost in delivery, status %v, error %v", status, err)
		}
	}
	if err := watcher.signer.Restart(watcher.ctx); err != nil || other.signer.Stopped() {
		t.Fatalf("the watcher's authorized restart did not clear its incident: %v", err)
	}
}

// QD-2147. The last field of a repeated scalar must not silently override
// an earlier stop. No malformed command may advance the durable revision.
func TestSearchSignerOperatorWireRefusesAmbiguousUpdates(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	if answer, err := world.signer.OperatorStop(t.Context(), 1); err != nil || answer.GetRevision() != 1 {
		t.Fatal("could not set the initial stop")
	}
	negative := int64(-1)
	for _, body := range [][]byte{nil, {8}, {8, 2, 8, 4}, {8, 2, 16, 1}, testSearchSignerMarshal(t, &protocol.SearchSignerOperatorStop{Revision: &negative})} {
		recorder := world.serve(http.MethodPost, SearchSignerOperatorStopPath, body)
		if recorder.Code != http.StatusBadRequest || !world.signer.Stopped() {
			t.Fatalf("command %x returned %d or reopened payment", body, recorder.Code)
		}
	}
	// A delayed explicit initial revision must return the actual stored stop.
	recorder := world.serve(http.MethodPost, SearchSignerOperatorStopPath, []byte{8, 0})
	if recorder.Code != http.StatusOK || !slices.Equal(recorder.Body.Bytes(), []byte{8, 1}) || !world.signer.Stopped() {
		t.Fatal("the delayed initial decision advanced the isolated revision")
	}
}

// A later incident takes the place of the one that stands, so that whoever clears the first is shown it; the first one
// read again at finality, at a lower block, changes nothing.
func TestSearchSignerLatestStopStands(t *testing.T) {
	store := newMemorySearchSignerStore()
	for _, step := range []struct {
		reason searchSignerStopReason
		block  uint64
		reads  uint64
	}{
		{reason: searchSignerStopForeignTransfer, block: 100, reads: 100},
		{reason: searchSignerStopUnknownNonce, block: 200, reads: 200},
		{reason: searchSignerStopForeignTransfer, block: 99, reads: 200},
	} {
		if err := store.recordStop(t.Context(), &searchSignerPosition{blockNumber: step.block, reason: step.reason}, time.Now()); err != nil {
			t.Fatal(err)
		}
		stood, err := store.position(t.Context(), searchSignerCursorStop)
		if err != nil || stood.blockNumber != step.reads {
			t.Fatalf("after block %d the stop reads %+v (%v)", step.block, stood, err)
		}
	}
	if store.StopReason() != TestStopUnknownNonce {
		t.Fatalf("the stop reads reason %d", store.StopReason())
	}
}
