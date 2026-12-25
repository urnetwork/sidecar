//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The record's waiting entries as a Sidecar stops (record_index_flush.go).

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// An online app role whose record owes one log's index files, and a build that answers release, telling entered first the
// generation it runs in.
func openTestRecordIndexFlush(t *testing.T, policy SidecarForegroundSettings) (local *Sidecar, clock *testConfigClock, entered chan int64, release chan struct{}, built chan error) {
	t.Helper()
	local, _, _, clock = openForegroundTestSidecar(t, policy)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	schedule := newTestRecordIndexSchedule(t)
	entered, release, built = make(chan int64, 4), make(chan struct{}), make(chan error, 4)
	schedule.host.build = func(ctx context.Context, logId Id) (bool, bool, error) {
		generation, _ := local.runningGenerationNumber.Get()
		entered <- int64(generation)
		select {
		case <-release:
		case <-ctx.Done():
		}
		built <- ctx.Err()
		return true, false, ctx.Err()
	}
	schedule.push(RecordKindToolCall, "a")
	record := &SidecarRecord{writer: &recordWriter{}}
	record.setIndexing(schedule.host)
	setTestSidecarRecord(local, record)
	return local, clock, entered, release, built
}

// Makes record the one local runs.
func setTestSidecarRecord(local *Sidecar, record *SidecarRecord) {
	local.records.stateLock.Lock()
	defer local.records.stateLock.Unlock()
	local.records.record = record
}

// A daemon that stops, and an app that leaves the foreground, send the entries that wait (RECORD.md 5.3's deposits row):
// no loop runs here to send them later.
func TestSidecarStopSendsTheRecordsWaitingEntries(t *testing.T) {
	for _, leaves := range []bool{false, true} {
		local, _, _, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: leaves})
		awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
		world := newTestRecordIngestWorld(t, 1024)
		record := world.record(t, newEvsTestStore(t))
		if err := record.Ingester().Ingest(t.Context(), world.logId); err != nil {
			t.Fatal(err)
		}
		if count := len(world.streams.pushes); count != 0 {
			t.Fatalf("%d pushes went before the stop", count)
		}
		setTestSidecarRecord(local, record)
		if leaves {
			local.SetForeground(false)
			awaitForegroundGenerationStopped(t, local)
		} else {
			ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
			defer cancel()
			if err := local.CloseAndWait(ctx); err != nil {
				t.Fatal(err)
			}
		}
		world.checkPushed(t, 0)
	}
}

// A push of the record's loop that gets no answer holds the stop for FlushTimeout and no longer, and its entries wait.
func TestSidecarStopGivesUpOnTheRecordsWaitingEntries(t *testing.T) {
	local, _, _, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{})
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	world := newTestRecordIngestWorld(t, 1024)
	record := world.record(t, newEvsTestStore(t))
	if err := record.Ingester().Ingest(t.Context(), world.logId); err != nil {
		t.Fatal(err)
	}
	setTestSidecarRecord(local, record)
	record.writer.pumpLock.Lock()
	defer record.writer.pumpLock.Unlock()
	closed := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	flushTimeout := DefaultRecordIndexSettings().FlushTimeout
	go func() { closed <- local.CloseAndWait(ctx) }()
	for testAwait(t, clock.armed, "the stop to stay for the push") != flushTimeout {
	}
	clock.Advance(flushTimeout)
	if err := testAwait(t, closed, "the sidecar to close"); err != nil {
		t.Fatal(err)
	}
	if count := len(world.streams.pushes); count != 0 {
		t.Errorf("%d pushes went under the loop's lock", count)
	}
}

// The stop stays for the push until the last nanosecond of FlushTimeout, and an answer that comes then still sends every
// entry. In a bubble, whose Wait returns once nothing in it can run on, so a stop that gave the push up is over by then.
// Wait does not count a goroutine that waits for the loop's lock as at rest, so a held callback, which the stop's send
// calls first, stands for the push that gets no answer.
func TestSidecarStopStaysForTheRecordsWaitingEntries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _, _, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{})
		awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
		world := newTestRecordIngestWorld(t, 1024)
		record := world.record(t, newEvsTestStore(t))
		if err := record.Ingester().Ingest(t.Context(), world.logId); err != nil {
			t.Fatal(err)
		}
		setTestSidecarRecord(local, record)
		answers := make(chan struct{})
		answer := sync.OnceFunc(func() { close(answers) })
		defer answer()
		entered := make(chan struct{})
		record.writer.heldCallbacks.Add(func() {
			close(entered)
			<-answers
		})
		closed := make(chan error, 1)
		ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
		defer cancel()
		go func() { closed <- local.CloseAndWait(ctx) }()
		testAwait(t, entered, "the stop to send the entries")
		clock.Advance(DefaultRecordIndexSettings().FlushTimeout - time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-closed:
			t.Fatalf("the stop gave the push up before its time: %v", err)
		default:
		}
		answer()
		if err := testAwait(t, closed, "the sidecar to close"); err != nil {
			t.Fatal(err)
		}
		world.checkPushed(t, 0)
	})
}

// A daemon that stops pushes the index files its record owes first, in the generation it stops (15.2.9's when row).
func TestSidecarStopPushesTheRecordIndex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _, entered, release, built := openTestRecordIndexFlush(t, SidecarForegroundSettings{})
		closed := make(chan error, 1)
		ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
		defer cancel()
		go func() { closed <- local.CloseAndWait(ctx) }()
		if generation := testAwait(t, entered, "the stop to push the index"); generation == 0 {
			t.Error("the index is pushed after the generation it needs ended")
		}
		// everything has come to rest: a stop that did not stay is over
		synctest.Wait()
		select {
		case err := <-closed:
			t.Fatalf("the stop did not stay for the push: %v", err)
		default:
		}
		close(release)
		if err := testAwait(t, built, "the push to end"); err != nil {
			t.Errorf("the push was cut off: %v", err)
		}
		if err := testAwait(t, closed, "the sidecar to close"); err != nil {
			t.Fatal(err)
		}
	})
}

// A push that gets no answer holds the stop for FlushTimeout and no longer, and a Close ends it at once.
func TestSidecarStopGivesUpOnTheRecordIndex(t *testing.T) {
	for _, closes := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			local, clock, entered, _, built := openTestRecordIndexFlush(t, SidecarForegroundSettings{})
			closed := make(chan error, 1)
			ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
			defer cancel()
			go func() { closed <- local.CloseAndWait(ctx) }()
			testAwait(t, entered, "the stop to push the index")
			if closes {
				local.Close()
			} else {
				clock.Advance(DefaultRecordIndexSettings().FlushTimeout - time.Nanosecond)
				synctest.Wait()
				select {
				case <-built:
					t.Fatal("the push was cut off before its time")
				default:
				}
				clock.Advance(time.Nanosecond)
			}
			if err := testAwait(t, built, "the push to be given up"); err == nil {
				t.Error("the push was not cut off")
			}
			if err := testAwait(t, closed, "the sidecar to close"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A phone's app that leaves the foreground pushes them too, and its generation ends once they are in. A second report of
// the background pushes nothing more, and neither does one that leaves again with nothing owed.
func TestSidecarAppPushesTheRecordIndexAsItLeaves(t *testing.T) {
	local, _, entered, release, built := openTestRecordIndexFlush(t, SidecarForegroundSettings{ForegroundOnly: true})
	local.SetForeground(false)
	if generation := testAwait(t, entered, "the app to push the index"); generation == 0 {
		t.Error("the index is pushed after the generation it needs ended")
	}
	local.SetForeground(false)
	if generation, _ := local.runningGenerationNumber.Get(); generation == 0 {
		t.Error("the generation ended under the push")
	}
	close(release)
	if err := testAwait(t, built, "the push to end"); err != nil {
		t.Errorf("the push was cut off: %v", err)
	}
	awaitForegroundGenerationStopped(t, local)
	local.SetForeground(true)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	local.SetForeground(false)
	awaitForegroundGenerationStopped(t, local)
	if len(entered) != 0 {
		t.Errorf("%d more pushes with nothing owed", len(entered))
	}
}
