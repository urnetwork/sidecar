//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A waiting review woken by another device's write.

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A store that hears of the person's other devices, by the hand of a test.
type threadArrivalTestStore struct {
	*ThreadStore
	arrivals chan func()
}

// Hands arrived to the test.
func (self *threadArrivalTestStore) threadArrivals(arrived func()) (func(), error) {
	self.arrivals <- arrived
	return func() {}, nil
}

// What another device writes wakes a review that waits, once it gathered what came with it. An arrival that is no
// thread leaves it waiting, and nothing at all ends the wait at its bound.
func TestThreadReviewWaitHearsAnotherDevice(t *testing.T) {
	for _, hears := range []bool{true, false} {
		base, log := newThreadTestStore(nil)
		store := &threadArrivalTestStore{ThreadStore: base, arrivals: make(chan func(), 1)}
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		first, err := world.harness.WatchThreads(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		idle := world.clock.TimerCount()
		type watched struct {
			review *ThreadReview
			err    error
		}
		answers := make(chan watched, 1)
		go func() {
			review, err := world.harness.WatchThreads(ctx, first.Cursor)
			answers <- watched{review: review, err: err}
		}()
		var arrived func()
		select {
		case arrived = <-store.arrivals:
		case <-ctx.Done():
			t.Fatal("the wait does not listen to the vault")
		}
		if err := world.clock.AwaitTimers(ctx, idle+1); err != nil {
			t.Fatal(err)
		}
		// written on another device, so this store's own listeners hear nothing
		write := func() {
			t.Helper()
			if _, err := newThreadStoreOn(log, nil, nil).File(ctx, &ThreadFileArgs{Source: RecordSourceObserved, Thread: &Thread{Kind: ThreadKindWork,
				What: ThreadWhatUnmerged, Title: "shed-door", WaitsOn: ThreadWaitsOnPerson, Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/shed"},
				Where: ThreadWhere{Repository: "/shed", Branch: "shed-door"}}}); err != nil {
				t.Fatal(err)
			}
		}
		if hears {
			for _, entry := range []func(){func() {}, write} {
				arrived()
				// the bound's timer and the gathering's: while it gathers, the wait reads nothing
				if err := world.clock.AwaitTimers(ctx, idle+2); err != nil {
					t.Fatalf("an arrival does not wake the wait: %v", err)
				}
				entry()
				world.clock.Advance(store.Settings().ArrivalDelay)
			}
		} else {
			write()
			world.clock.Advance(world.harness.settings.DaemonViewWait)
		}
		select {
		case answer := <-answers:
			if answer.err != nil || answer.review.Cursor == first.Cursor || answer.review.Work != 1 ||
				!slices.ContainsFunc(answer.review.Groups, func(group ThreadReviewGroup) bool {
					return slices.ContainsFunc(group.Rows, func(row *ThreadReviewRow) bool { return row.Title == "shed-door" })
				}) {
				t.Errorf("hears %v: the wait answered %+v, %v", hears, answer.review, answer.err)
			}
		case <-ctx.Done():
			t.Fatalf("hears %v: the wait did not end", hears)
		}
	}
}
