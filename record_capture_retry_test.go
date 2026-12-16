//go:build !sidecar_http && !ios_extension && !js

// RECORD's push loop on the fake clock while a capture blocks all of its queues.

package sidecar_test

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Fail the directory sync after every capture removal until the test releases the fault.
type testRecordCaptureRetryStore struct {
	sidecar.SidecarStore
	failSync func()
	held     atomic.Bool
	failures atomic.Int32
}

func (self *testRecordCaptureRetryStore) Remove(name string) error {
	if name == "capture" && self.held.Load() {
		self.failures.Add(1)
		self.failSync()
	}
	return self.SidecarStore.Remove(name)
}

// Nothing appends, drains or flushes after the loop starts. The timer alone must recover and push
// the original vault entries. An already due queue cannot bypass the capture's retry interval.
func TestRecordWriterRetriesIdleCapture(t *testing.T) {
	for _, mode := range []string{"idle", "overdue", "cancel"} {
		func(t *testing.T) {
			t.Logf("case %v", mode)
			world := newTestTeamWorld(t)
			device := world.memberDevice(true)
			store, failSync, _ := sidecar.RecordCaptureStoreForTest(t)
			medium := &testRecordCaptureRetryStore{SidecarStore: store, failSync: failSync}
			device.store = medium
			interval := device.settings.PushCoalesce
			device.settings.DepositInterval = 3 * interval
			device.settings.PushEntryCount = 2 // one vault source and its copy per push
			record := device.open()
			runId := sidecar.NewId()
			world.runs.StartRun(runId)
			drafts := testTeamRunDrafts(&runId)
			wantPushes := 1
			if mode == "overdue" {
				if refs, err := record.Writer().Append(drafts[0]); err != nil || len(refs) != 3 {
					t.Fatalf("initial capture: %v, %v", refs, err)
				}
				world.clock.Advance(device.settings.DepositInterval)
				wantPushes++
			}
			medium.held.Store(true)
			refs, err := record.Writer().Append(drafts[1])
			if err != nil || len(refs) != 3 || medium.failures.Load() == 0 {
				t.Fatalf("durable capture before removal retry: %v, %v", refs, err)
			}
			commits := make(chan struct{}, wantPushes)
			unsubscribe := world.streams.For(world.readerId).Subscribe(world.vaultId, func(sidecar.Id) {
				select {
				case commits <- struct{}{}:
				default:
				}
			})
			defer unsubscribe()
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				record.Run(ctx)
			}()
			stop := func() {
				cancel()
				<-done
			}
			defer stop()
			await := func(delay time.Duration) {
				t.Helper()
				if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
					t.Fatal(err)
				}
				want := world.clock.Now().Add(delay)
				if timers := world.clock.PendingTimers(); len(timers) != 1 || !timers[0].Equal(want) {
					t.Fatalf("expected one capture retry at %v, got %v", want, timers)
				}
			}
			previous := int32(1)
			for _, delay := range []time.Duration{interval, 2 * interval, 3 * interval} {
				await(delay)
				attempts := medium.failures.Load()
				if attempts <= previous {
					t.Fatal("idle timer made no recovery attempt")
				}
				previous = attempts
				world.clock.Advance(delay - time.Nanosecond)
				if medium.failures.Load() != attempts || device.tap.pushCount() != 0 {
					t.Fatal("a stale wake retried or delivered before the capture deadline")
				}
				world.clock.Advance(time.Nanosecond)
			}
			await(device.settings.DepositInterval)
			if mode == "cancel" {
				stop()
				count := medium.failures.Load()
				world.clock.Advance(device.settings.DepositInterval)
				if len(world.clock.PendingTimers()) != 0 || medium.failures.Load() != count || device.tap.pushCount() != 0 {
					t.Fatal("a capture retry outlived the writer")
				}
				return
			}
			medium.held.Store(false)
			world.clock.Advance(device.settings.DepositInterval)
			for range wantPushes {
				testRecordAwaitCommit(t, commits)
			}
			stop()
			vault := world.storedEntries(device.sidecarId)
			if len(vault) != 2*wantPushes || device.tap.pushCount() != wantPushes ||
				!bytes.Equal(vault[len(vault)-2].header.GetEntryId(), refs[0].EntryId[:]) ||
				!bytes.Equal(vault[len(vault)-1].header.GetEntryId(), refs[2].EntryId[:]) {
				t.Fatalf("recovery changed or repeated a vault destination: %d entries", len(vault))
			}
		}(t)
	}
}
