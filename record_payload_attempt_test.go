//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"
	"time"
)

func testRecordAttemptGuard(t *testing.T, host *Sidecar, want <-chan struct{}) {
	t.Helper()
	host.records.stateLock.Lock()
	current := host.records.recordAttempt
	host.records.stateLock.Unlock()
	if current != want {
		t.Fatal("unexpected host reservation")
	}
	if want != nil {
		testEvsReceiptDrained(t, want, false)
	}
}

func testRecordAttemptJoin(t *testing.T, a *recordPayloadAttempt) {
	t.Helper()
	select {
	case <-a.stop():
		testEvsReceiptDrained(t, a.writerDone, true)
		testEvsReceiptDrained(t, a.claim.done, true)
	case <-time.After(10 * time.Second):
		t.Fatal("private attempt did not finish")
	}
}

func testRecordAttemptOpen(t *testing.T, f *testPayloadEnrollmentFixture) *recordPayloadAttempt {
	t.Helper()
	a, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Observe the first attempt before pin installation, then retire it and
// try the old completion against a fresh attempt in the same enrollment.
func TestRecordAttemptGuard(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host := f.follower.sidecar
	f.config.configLog.Store(f.world.net.log)
	other := &SidecarRecord{writer: newRecordWriter(f.args)}
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	var guard <-chan struct{}
	clock.hook = func() {
		clock.hook = nil
		guard = host.records.recordAttempt
		if guard == nil || host.records.pinSession != nil {
			t.Fatal("reservation did not precede the first clock call")
		}
		if record, err := host.Record(); record != nil || err != errRecordPayloadMode {
			t.Fatalf("ordinary constructor entered an attempt, error %v", err)
		}
		if got, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits); got != nil || err != errRecordPayloadMode {
			t.Fatalf("competing attempt entered, error %v", err)
		}
		if got, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, other, f.limits); got != nil || err != errRecordPayloadMode ||
			other.writer.privateQueue != nil {
			t.Fatalf("unscoped reservation touched the queue, error %v", err)
		}
		testRecordAttemptGuard(t, host, guard)
	}
	f.args.Clock = &clock
	first := testRecordAttemptOpen(t, f)
	defer testRecordAttemptJoin(t, first)
	if first.done != guard || first.binding.owner.writerQueue.queue.recordWriter.Load() != nil ||
		host.records.record != nil || host.records.recordPublished {
		t.Fatal("attempt published a writer or changed identity")
	}
	testRecordAttemptJoin(t, first)
	testRecordAttemptGuard(t, host, nil)
	next := testRecordAttemptOpen(t, f)
	defer testRecordAttemptJoin(t, next)
	host.finishRecordAttempt(first.done)
	testRecordAttemptGuard(t, host, next.done)
	if first.stop() != first.done || host.records.pinSession != next.binding.owner.pinHost {
		t.Fatal("previous release disturbed its successor")
	}
}

// Exercise both rollback boundaries using an independent prior claim
// and the existing constructor's stale config check after the clock.
func TestRecordAttemptRollback(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host := f.follower.sidecar
	f.config.configLog.Store(f.world.net.log)
	stale := *f.enrollment
	if a, err := f.follower.openRecordAttempt(&stale, f.config, f.evs, f.args, f.limits); a != nil || err != ErrSidecarClosed {
		t.Fatalf("accepted a different enrollment, error %v", err)
	}
	release := make(chan struct{})
	claim, err := host.instance.claimRecordStore(f.args.Store, f.evs, release)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits); a != nil || err != errRecordStoreClaimed {
		t.Fatalf("competing store claim returned %v", err)
	}
	testRecordAttemptGuard(t, host, nil)
	testEvsReceiptDrained(t, claim.done, false)
	close(release)
	testRecordClaimReleased(t, claim)
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	var guard, storeDone <-chan struct{}
	clock.hook = func() {
		clock.hook = nil
		guard = host.records.recordAttempt
		host.instance.stateLock.Lock()
		storeDone = host.instance.recordStoreClaims[*f.enrollment]
		host.instance.stateLock.Unlock()
		f.config.configLog.Store(nil)
	}
	f.args.Clock = &clock
	if a, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits); a != nil || err != ErrEvsNoConfig {
		t.Fatalf("changed config returned %v", err)
	}
	if guard == nil || storeDone == nil || host.records.pinSession != nil || f.evs.writeQueue().recordOwner != nil {
		t.Fatal("missing ownership or incomplete rollback")
	}
	testEvsReceiptDrained(t, storeDone, true)
	testEvsReceiptDrained(t, guard, true)
	testRecordAttemptGuard(t, host, nil)
	f.config.configLog.Store(f.world.net.log)
	testRecordAttemptJoin(t, testRecordAttemptOpen(t, f))
}

type testRecordAttemptStreams struct {
	testRunEntriesStreams
	onList func()
}

func (self *testRecordAttemptStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.onList()
	return self.testRunEntriesStreams.Streams(ctx, logId)
}

// A stop from inside the list callback cannot wait for the caller.
// Later authorization still runs inside the same admission.
func TestRecordAttemptSync(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	f.config.configLog.Store(f.world.net.log)
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	f.args.Clock = &clock
	a := testRecordAttemptOpen(t, f)
	defer testRecordAttemptJoin(t, a)
	post := false
	streams := &testRecordAttemptStreams{onList: func() {
		if a.stop() != a.done || a.sync(t.Context()) != ErrSidecarClosed {
			t.Fatal("stop accepted another root")
		}
		clock.hook = func() {
			owner := a.binding.owner
			owner.lock.Lock()
			refreshing := owner.refreshing
			owner.lock.Unlock()
			if refreshing {
				return
			}
			post = true
			testRecordAttemptGuard(t, a.host, a.done)
			testEvsReceiptDrained(t, a.writerDone, false)
		}
	}}
	a.binding.record.Bind(streams, nil)
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	if err := a.sync(t.Context()); err != nil || streams.calls != 1 || !post {
		t.Fatalf("admitted refresh did not finish, calls %d, post %v, error %v", streams.calls, post, err)
	}
	testRecordAttemptJoin(t, a)
	erasing := a.binding.record.erasingState()
	erasing.stateLock.Lock()
	marked := erasing.lateLogIds[f.world.VaultId]
	erasing.stateLock.Unlock()
	if !marked {
		t.Fatal("admitted sync lost its publication marker")
	}
	testRecordAttemptGuard(t, a.host, nil)
}

func TestRecordAttemptRetirement(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	f.config.configLog.Store(f.world.net.log)
	a := testRecordAttemptOpen(t, f)
	defer testRecordAttemptJoin(t, a)
	streams := &testRunEntriesStreams{}
	a.binding.record.Bind(streams, nil)
	if err := a.sync(t.Context()); err != ErrEvsNoConfig {
		t.Fatalf("pending sync returned %v", err)
	}
	testRecordAttemptGuard(t, a.host, a.done)
	f.follower.moveTo(SidecarConfigFollowerClosed, "")
	if err := a.sync(t.Context()); err != ErrEvsNoConfig || streams.calls != 0 {
		t.Fatalf("retired sync returned %v after %d calls", err, streams.calls)
	}
	select {
	case <-a.done:
	case <-time.After(10 * time.Second):
		t.Fatal("terminal route loss did not stop the attempt")
	}
	testRecordAttemptGuard(t, a.host, nil)
}

// Clearing the cache cannot withdraw ordinary writer aliases.
func TestRecordAttemptResident(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	host := f.follower.sidecar
	f.config.configLog.Store(f.world.net.log)
	first, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	host.closeRecordPinSession()
	if first == nil || host.records.record != nil || host.records.pinSession != nil || !host.records.recordPublished {
		t.Fatal("previous publication was forgotten")
	}
	if a, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits); a != nil || err != errRecordPayloadMode {
		t.Fatalf("attempt reused a previously published host, error %v", err)
	}
	testRecordAttemptGuard(t, host, nil)
	again, err := host.Record()
	if err != nil || again == nil || again == first {
		t.Fatalf("ordinary replacement failed, error %v", err)
	}
	if cached, err := host.Record(); err != nil || cached != again {
		t.Fatalf("ordinary cache changed, error %v", err)
	}
}
