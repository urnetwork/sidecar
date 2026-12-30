// A network's searches of path maps are held to its slots, and hold back no other network's (read_older_epochs_slots.go).

package evsservice

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
)

// More reads that need a cut-over's map than their network has slots: no more of its parts than that are at the store at
// once, and every read answers.
func TestReadByNumberSearchesMapsInItsNetworksSlots(t *testing.T) {
	const bound, readCount = 2, 6
	fixture := newPushFixture(t, func(settings *EvsSettings) { settings.ReadPathMapConcurrency = bound })
	commitment := fixture.committedEpochTwo()
	fixture.awaitStepEights()
	for base := uint64(2); base < 7; base += 1 {
		fixture.commitInEpoch(commitment, 2, base, "a")
	}
	fixture.foldAndCopy(2)
	token := fixture.token(fixture.check.signerId)
	parked := parkStoreReads(t, fixture, pathMapKeyPrefix)
	codes := make(chan int, readCount)
	done := make(chan struct{})
	for range readCount {
		go func() {
			codes <- fixture.call(token, http.MethodPost, "/read", fixture.epochRead(2, 1, "a")).Code
		}()
	}
	parked.deliverInTurns(bound, readCount, done)
	for range readCount {
		if code := <-codes; code != http.StatusOK {
			t.Errorf("a read that waited for a slot: status %d", code)
		}
	}
	if left := len(fixture.engine.pathMapSlots.networks); left != 0 {
		t.Errorf("%d networks keep slots that no read uses", left)
	}
}

// A network whose slots are all taken holds back its own searches alone, and one that waits ends with its ctx.
func TestPathMapSlotsAreEachNetworksOwn(t *testing.T) {
	const bound = 2
	slots := &pathMapSlots{}
	busy, other := testId("busy network"), testId("other network")
	take := func(ctx context.Context, networkId sidecar.Id) (func(), error) {
		return slots.take(ctx, networkId, bound)
	}
	gives := []func(){}
	for range bound {
		give, err := take(t.Context(), busy)
		if err != nil {
			t.Fatal(err)
		}
		gives = append(gives, give)
	}
	give, err := take(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	gives = append(gives, give)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := take(ended, busy); !errors.Is(err, context.Canceled) {
		t.Fatalf("a search past its network's %d: %v", bound, err)
	}
	gives[0]()
	if gives[0], err = take(t.Context(), busy); err != nil {
		t.Fatal(err)
	}
	for _, give := range gives {
		give()
	}
	if len(slots.networks) != 0 {
		t.Fatalf("%d networks keep slots", len(slots.networks))
	}
}
