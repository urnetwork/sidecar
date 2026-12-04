//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// A sample held between its answer and the deletion view (storage_clock.deletion.before) while the check closes: its
// answer, sure, changes nothing, so no DELETE starts on a clock nothing watches any more.

package sidecar_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestStorageClockASamplePastItsAnswerAtTheCloseChangesNothing(t *testing.T) {
	reached := make(chan struct{}, 1)
	release := make(chan struct{})
	var holdNext atomic.Bool
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "storage_clock.deletion.before" && holdNext.CompareAndSwap(true, false) {
			reached <- struct{}{}
			<-release
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	check := sidecar.NewStorageClockCheck(context.Background(), clock, newStorageTestOsClock(clock), nil)
	t.Cleanup(check.Close)
	holdNext.Store(true)
	advanced := make(chan struct{}, 1)
	go func() {
		// the second sample, whose answer is sure
		clock.Advance(time.Second)
		advanced <- struct{}{}
	}()
	storageTestReceive(t, reached)
	check.Close()
	close(release)
	storageTestReceive(t, advanced)
	storageTestExpectDeletion(t, check.DeletionCheck(), false, 0, false)
	if timers := clock.PendingTimers(); len(timers) != 0 {
		t.Fatalf("%d timers after the close", len(timers))
	}
}
