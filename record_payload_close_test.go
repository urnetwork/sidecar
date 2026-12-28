//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Start the real loop only after cancellation. It takes the normal
// shutdown defer without reconciling a generation or opening a client.
type testRecordCloseLeg struct {
	sidecarLeg
	host    *Sidecar
	closed  chan struct{}
	drained bool
}

func (self *testRecordCloseLeg) close() {
	host := self.host
	host.records.stateLock.Lock()
	host.stateLock.Lock()
	self.drained = host.recordShutdown == nil && host.records.recordAttempt == nil && host.records.pinSession == nil
	host.stateLock.Unlock()
	host.records.stateLock.Unlock()
	close(self.closed)
}

func testRecordCloseHost(t *testing.T, run func(*testing.T, *testPayloadEnrollmentFixture, *testRecordCloseLeg)) {
	t.Helper()
	world := NewDirectoryAuthTestNetwork(t)
	synctest.Test(t, func(t *testing.T) {
		f := testPayloadEnrollmentFor(t, world)
		f.config.configLog.Store(world.net.log)
		host := f.follower.sidecar
		host.ctx, host.cancel = context.WithCancel(t.Context())
		defer host.cancel()
		host.clock = f.args.Clock
		host.wakes = NewMonitorValue[uint64](0)
		leg := &testRecordCloseLeg{host: host, closed: make(chan struct{})}
		host.leg = leg
		run(t, f, leg)
	})
}

func (self *testRecordCloseLeg) held(t *testing.T, done <-chan struct{}) {
	t.Helper()
	synctest.Wait()
	testRecordAttemptGuard(t, self.host, done)
	testEvsReceiptDrained(t, self.closed, false)
	testEvsReceiptDrained(t, self.host.done, false)
}

func (self *testRecordCloseLeg) join(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-self.host.done:
	case <-time.After(10 * time.Second):
		t.Fatal("run loop did not finish")
	}
	testEvsReceiptDrained(t, done, true)
	testEvsReceiptDrained(t, self.closed, true)
	if !self.drained {
		t.Fatal("leg teardown preceded private cleanup")
	}
	testRecordAttemptGuard(t, self.host, nil)
}

// The real constructor holds an instance claim but has no binding at
// its clock callback. Close must not acquire the record cache lock.
func TestRecordAttemptCloseOpening(t *testing.T) {
	testRecordCloseHost(t, func(t *testing.T, f *testPayloadEnrollmentFixture, leg *testRecordCloseLeg) {
		host := leg.host
		clock := f.args.Clock.(testPayloadEnrollmentClock)
		var done, storeDone <-chan struct{}
		clock.hook = func() {
			clock.hook = nil
			host.instance.stateLock.Lock()
			storeDone = host.instance.recordStoreClaims[*f.enrollment]
			host.instance.stateLock.Unlock()
			host.records.stateLock.Lock()
			done = host.records.recordAttempt
			host.records.stateLock.Unlock()
			host.Close()
			host.Close()
			if done == nil || storeDone == nil || host.ctx.Err() == nil {
				t.Fatal("missing constructor reservation or cancellation")
			}
			go host.run()
			leg.held(t, done)
			testEvsReceiptDrained(t, storeDone, false)
		}
		f.args.Clock = &clock
		a, err := f.follower.openRecordAttempt(f.enrollment, f.config, f.evs, f.args, f.limits)
		if a != nil || err != ErrSidecarClosed || done == nil {
			t.Fatalf("opening completed after Close, error %v", err)
		}
		leg.join(t, done)
		testEvsReceiptDrained(t, storeDone, true)
	})
}

// Stop before either constructor field has been set. Only the guard
// and watcher need to exist in this inert preclaim schedule.
func TestRecordAttemptClosePreclaim(t *testing.T) {
	testRecordCloseHost(t, func(t *testing.T, f *testPayloadEnrollmentFixture, leg *testRecordCloseLeg) {
		host := leg.host
		ctx, cancel := context.WithCancel(host.ctx)
		defer cancel()
		a := &recordPayloadAttempt{host: host, done: make(chan struct{}), hostCtx: ctx, settled: make(chan struct{})}
		a.shutdown = sidecarRecordShutdown{request: make(chan struct{}), done: a.done}
		if err := host.guardRecordAttempt(f.enrollment, &a.shutdown); err != nil {
			t.Fatal(err)
		}
		settle := sync.OnceFunc(func() { close(a.settled) })
		defer settle()
		go a.observeHost(cancel)
		host.Close()
		go host.run()
		leg.held(t, a.done)
		if !a.closing() || a.begin() != nil {
			t.Fatal("closed request admitted work")
		}
		settle()
		leg.join(t, a.done)
		if a.stop() != a.done {
			t.Fatal("preclaim rollback lost its completion")
		}
	})
}

type testRecordCloseStreams struct {
	testRunEntriesStreams
	host     *Sidecar
	canceled chan struct{}
	leave    chan struct{}
}

func (self *testRecordCloseStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.host.Close()
	select {
	case <-ctx.Done():
	case <-self.leave:
		return nil, ctx.Err()
	}
	close(self.canceled)
	<-self.leave
	return nil, ctx.Err()
}

// A callback closes its own host. Only the outside coordinator joins.
// Abandoning a CloseAndWait does not release the attempt or its store.
func TestRecordAttemptCloseCallback(t *testing.T) {
	testRecordCloseHost(t, func(t *testing.T, f *testPayloadEnrollmentFixture, leg *testRecordCloseLeg) {
		host := leg.host
		a := testRecordAttemptOpen(t, f)
		defer testRecordAttemptJoin(t, a)
		streams := &testRecordCloseStreams{host: host, canceled: make(chan struct{}), leave: make(chan struct{})}
		leave := sync.OnceFunc(func() { close(streams.leave) })
		defer leave()
		a.binding.record.Bind(streams, nil)
		f.follower.moveTo(SidecarConfigFollowerStanding, "")
		result := make(chan error, 1)
		go func() { result <- a.sync(t.Context()) }()
		select {
		case <-streams.canceled:
		case err := <-result:
			t.Fatalf("refresh returned before its callback, error %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the admitted refresh did not receive cancellation")
		}
		go host.run()
		leg.held(t, a.done)
		testEvsReceiptDrained(t, a.claim.done, false)
		if a.sync(t.Context()) != ErrSidecarClosed || t.Context().Err() != nil {
			t.Fatal("late admission or canceled caller")
		}
		observer, abandon := context.WithCancel(t.Context())
		abandon()
		if err := host.CloseAndWait(observer); err != context.Canceled {
			t.Fatalf("abandoned observer returned %v", err)
		}
		leg.held(t, a.done)
		leave()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("lost refresh cancellation, error %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("admitted refresh did not return")
		}
		leg.join(t, a.done)
		testEvsReceiptDrained(t, a.claim.done, true)
		if err := host.CloseAndWait(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

// The parent can end run without invoking Close. Retain a real pin
// operation and payload lease separately through the independent join.
func TestRecordAttemptCloseParent(t *testing.T) {
	testRecordCloseHost(t, func(t *testing.T, f *testPayloadEnrollmentFixture, leg *testRecordCloseLeg) {
		host := leg.host
		a := testRecordAttemptOpen(t, f)
		defer testRecordAttemptJoin(t, a)
		a.binding.record.Bind(&testRunEntriesStreams{}, nil)
		f.follower.moveTo(SidecarConfigFollowerStanding, "")
		if err := a.sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		owner := a.binding.owner
		pin := owner.pinHost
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
		host.cancel()
		go host.run()
		leg.held(t, a.done)
		// Under its lock: the closer parks in a WaitGroup, and of that synctest.Wait does not tell the race detector. A
		// small program that only does this is reported in 100 of 100 processes, parked in a channel in 0 (Go 1.27.5).
		isPinStopped := func() bool {
			pin.stateLock.Lock()
			defer pin.stateLock.Unlock()
			return pin.stopped
		}()
		if host.isClosed() || !isPinStopped || host.records.pinSession != pin {
			t.Fatal("parent cancellation did not reach the exact pin")
		}
		leavePin()
		leg.held(t, a.done)
		if host.records.pinSession != nil {
			t.Fatal("pin stayed installed after its last operation")
		}
		testEvsReceiptDrained(t, a.writerDone, false)
		if err := drop(); err != nil {
			t.Fatal(err)
		}
		leg.join(t, a.done)
		testEvsReceiptDrained(t, a.claim.done, true)
	})
}
