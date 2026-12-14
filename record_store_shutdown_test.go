//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Hold the real reach flush at its final Append, without a journal or signer.
type testRecordShutdownWriter struct {
	ctx     context.Context
	entered chan *RecordDraft
	resume  <-chan struct{}
}

func (self *testRecordShutdownWriter) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	select {
	case self.entered <- draft:
	case <-self.ctx.Done():
		return nil, self.ctx.Err()
	}
	select {
	case <-self.resume:
		return nil, nil
	case <-self.ctx.Done():
		return nil, self.ctx.Err()
	}
}

// The private attempt owns admission and finalization. The simulated
// reach flush and receipt activation below belong only to this test.
func TestRecordStoreShutdown(t *testing.T) {
	world := NewDirectoryAuthTestNetwork(t)
	synctest.Test(t, func(t *testing.T) {
		testRecordStoreShutdown(t, testPayloadEnrollmentFor(t, world))
	})
}

func testRecordStoreShutdown(t *testing.T, f *testPayloadEnrollmentFixture) {
	t.Helper()
	host := f.follower.sidecar
	instance := host.instance
	alias := testRecordClaimStore(t, instance, *f.enrollment)
	f.config.configLog.Store(f.world.net.log)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	a, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer testRecordAttemptJoin(t, a)
	claim, binding, writerDone := a.claim, a.binding, a.writerDone
	record := binding.record
	record.Bind(&testRunEntriesStreams{}, nil)
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	if err := a.sync(ctx); err != nil {
		t.Fatal(err)
	}
	owner := binding.owner
	pin := owner.pinHost
	if pin == nil || pin != host.records.pinSession || owner.reader != record.reader || record.receipts.writer != record.writer {
		t.Fatal("the reservation and claim must cover the same local writer and reader")
	}
	if err := claim.lifetime.prepare(record.receipts); err != nil {
		t.Fatal(err)
	}
	if err := claim.lifetime.activate(); err != nil {
		t.Fatal(err)
	}

	resume := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	writer := &testRecordShutdownWriter{ctx: ctx, entered: make(chan *RecordDraft, 1), resume: resume}
	record.reach = NewRecordReach(&RecordReachArgs{
		Writer: writer, RecordSettings: f.args.Settings, Clock: fixedClock{at: time.Unix(123456, 0)},
	})
	// Exercise Close without the ordinary constructor's hooks or Attach.
	component := &recordComponent{record: record}
	grant := [32]byte{1}
	if err := record.Reach().Note(&RecordReachNote{
		Kind: RecordReachKindForward, GrantId: grant[:], Owner: []byte{1}, Peers: [][]byte{{2}}, StreamCount: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if record.Reach().Stats().OpenCount != 1 {
		t.Fatal("expected one pending reach receipt")
	}

	// The test alone orders the flush after the first local call. Keep
	// a second admission through that entire controlled flush.
	first := a.begin()
	if first == nil {
		t.Fatal("the open owner refused its first call")
	}
	defer first()
	leave := a.begin()
	if leave == nil {
		t.Fatal("the open owner refused the synthetic flush")
	}
	start := make(chan struct{})
	componentDone := make(chan struct{})
	finish := sync.OnceFunc(func() {
		first()
		close(start)
	})
	defer finish()
	go func() {
		defer leave()
		<-start
		component.Close()
		close(componentDone)
	}()
	if err := owner.acquire(); err != nil {
		t.Fatal(err)
	}
	drop := sync.OnceValue(owner.release)
	defer drop()
	if err := pin.enter(); err != nil {
		t.Fatal(err)
	}
	leavePin := sync.OnceFunc(pin.leave)
	defer leavePin()
	// Count an admitted receipt without invoking the depositor.
	token := claim.lifetime.token
	if !token.enter() {
		t.Fatal("the active receipt owner refused admission")
	}
	leaveToken := sync.OnceValue(token.leave)
	defer leaveToken()

	join := func(done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	next := make(chan struct{})
	held := func(phase string, pending <-chan struct{}) {
		t.Helper()
		synctest.Wait()
		testEvsReceiptDrained(t, pending, false)
		testEvsReceiptDrained(t, claim.done, false)
		testRecordAttemptGuard(t, host, a.done)
		if claim.lifetime.preflight() != errEvsReceiptBusy {
			t.Fatalf("preflight completed during %s", phase)
		}
		if attempt, err := instance.claimRecordStore(alias, f.evs, next); attempt != nil || err != errRecordStoreClaimed {
			t.Fatalf("same network claim during %s returned %v", phase, err)
		}
	}

	done := a.stop()
	if done != a.stop() || done != a.done || done == claim.done || a.begin() != nil || a.sync(ctx) != ErrSidecarClosed {
		t.Fatal("stop reopened admission or replaced the completion signal")
	}
	if token.enter() {
		token.leave()
		t.Fatal("receipt admission stayed open")
	}
	held("local admission", componentDone)
	observer, abandon := context.WithCancel(t.Context())
	observed := make(chan error, 1)
	go func() {
		select {
		case <-done:
			observed <- nil
		case <-observer.Done():
			observed <- observer.Err()
		}
	}()
	synctest.Wait()
	abandon()
	if err := <-observed; err != context.Canceled {
		t.Fatalf("abandoned observer returned %v", err)
	}
	held("observer cancellation", componentDone)
	select {
	case <-writer.entered:
		t.Fatal("flush preceded the end of the admitted call")
	default:
	}
	finish()
	select {
	case draft := <-writer.entered:
		if draft.Kind != RecordKindReach || draft.Source != RecordSourceObserved || !draft.NoSession {
			t.Fatal("unexpected reach draft")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	held("reach flush", componentDone)
	if err := pin.check(); err != nil {
		t.Fatal(err)
	}
	unblock()
	join(componentDone)
	if stats := record.Reach().Stats(); stats.OpenCount != 0 || stats.WrittenCount != 1 || stats.FailedCount != 0 {
		t.Fatalf("unexpected final reach counts %+v", stats)
	}

	synctest.Wait()
	if err := pin.check(); err != ErrSidecarClosed {
		t.Fatalf("pin admission returned %v", err)
	}
	held("pin operation", writerDone)
	leavePin()
	synctest.Wait()
	if host.records.pinSession != nil || pin.cleanupErr != nil {
		t.Fatalf("pin session remained installed or cleanup failed, error %v", pin.cleanupErr)
	}
	testEvsReceiptDrained(t, owner.done, false)
	held("payload lease", writerDone)
	if err := drop(); err != nil {
		t.Fatal(err)
	}
	join(writerDone)
	if err := owner.wait(ctx); err != nil {
		t.Fatal(err)
	}
	held("receipt admission", token.done)
	if got, err := host.Record(); got != nil || err != errRecordPayloadMode {
		t.Fatalf("ordinary writer before receipt release, error %v", err)
	}
	if leaveToken() {
		t.Fatal("retired receipt still current")
	}
	join(done)
	testEvsReceiptDrained(t, claim.done, true)
	testRecordAttemptGuard(t, host, nil)
	if claim.lifetime.preflight() != nil || f.evs.receiptOwner != nil {
		t.Fatal("completed lifetime still active")
	}
	successor, err := instance.claimRecordStore(alias, f.evs, next)
	if err != nil {
		t.Fatal(err)
	}
	successor.release()
	close(next)
	testRecordClaimReleased(t, successor)
}
