//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// A confirmed Finish goes on without the call that confirmed it: through the person's approval, and past a caller that
// went.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// A gate whose approval the person decides on another device, with the states a waiting request reads.
type threadCarryApprovals struct {
	stateLock sync.Mutex
	id        Id
	state     ApprovalStatusState
	notAfter  time.Time
	asked     int
	callbacks []ApprovalUpdateFunction
	ran       int
	run       func(context.Context, *SidecarAction) error
}

// Runs the action once the person approved, and waits or refuses before.
func (self *threadCarryApprovals) approve(ctx context.Context, action *SidecarAction) error {
	self.stateLock.Lock()
	self.asked++
	state := self.state
	if state == ApprovalStatusApproved {
		self.ran++
	}
	self.stateLock.Unlock()
	switch state {
	case ApprovalStatusApproved:
		return self.run(ctx, action)
	case ApprovalStatusDenied:
		return ErrApprovalRefused
	}
	return &ApprovalPendingError{ApprovalId: self.id}
}

// Keeps callback for the test to call.
func (self *threadCarryApprovals) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callbacks = append(self.callbacks, callback)
	return func() {}
}

// The one approval's state.
func (self *threadCarryApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if approvalId != self.id {
		return nil, ErrApprovalUnknown
	}
	return &ApprovalStatus{ApprovalId: self.id, State: self.state, NotAfter: self.notAfter}, nil
}

// Refused: nothing is shown here.
func (self *threadCarryApprovals) Render(Id) (*ApprovalRender, error) {
	return nil, ErrApprovalUnknown
}

// Refused: nothing is taken back here.
func (self *threadCarryApprovals) WithdrawRun(Id, Id, bool) error {
	return ErrApprovalUnknown
}

func (self *threadCarryApprovals) Withdraw(Id, Id, Id, bool) error {
	return ErrApprovalUnknown
}

func (self *threadCarryApprovals) CancelAsked(context.Context, *ApprovalAsked, SidecarActOrigin) (func(ctx context.Context) error, error) {
	return nil, ErrApprovalUnknown
}

// The decision reaches this device.
func (self *threadCarryApprovals) decide(state ApprovalStatusState) {
	self.stateLock.Lock()
	self.state = state
	callbacks := slices.Clone(self.callbacks)
	self.stateLock.Unlock()
	for _, callback := range callbacks {
		callback(self.id)
	}
}

// A Finish that waits for its approval goes on from the answer by itself. A second tap joins the first, and it runs
// once at most.
func TestThreadFinishGoesOnFromItsApproval(t *testing.T) {
	for _, verdict := range []ApprovalStatusState{ApprovalStatusApproved, ApprovalStatusDenied} {
		clock := newHarnessTestClock()
		store, _ := newThreadTestStore(clock)
		spent := 0
		approvals := &threadCarryApprovals{id: NewId(), state: ApprovalStatusPending, notAfter: clock.Now().Add(time.Hour), run: threadTestGate(&spent)}
		runner := &threadRecordedRunner{calls: map[string][]string{}}
		h := &Harness{threads: &harnessThreads{store: store}}
		work := &h.threads.work
		work.runner, work.approve, work.approvals, work.clock = runner, approvals.approve, approvals, clock
		filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "one", Where: ThreadWhere{Repository: "app", Branch: "one"}})
		choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(filed.Thread.Id)}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatal(err)
		}
		// a second tap while it waits joins the first
		for range 2 {
			pending := &ApprovalPendingError{}
			if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); !errors.As(err, &pending) || pending.ApprovalId != approvals.id {
				t.Fatalf("a Finish that waits for its approval answers %v", err)
			}
		}
		if held, err := store.Get(t.Context(), filed.Thread.Id); err != nil || held.Thread.State != ThreadStateOpen || len(runner.calls) != 0 || approvals.asked != 1 {
			t.Fatalf("before the decision: %+v, %v, ran %v, asked %d times", held, err, runner.calls, approvals.asked)
		}
		approvals.decide(verdict)
		work.carries.running.Wait()
		want := ThreadStateFinished
		if verdict == ApprovalStatusDenied {
			want = ThreadStateOpen
		}
		held, err := store.Get(t.Context(), filed.Thread.Id)
		if err != nil || held.Thread.State != want || (approvals.ran == 1) != (verdict == ApprovalStatusApproved) || spent != approvals.ran {
			t.Errorf("after %s: %+v, %v, ran %d times", verdict, held, err, approvals.ran)
		}
	}
}

// An app's call ends after seconds, and the work it confirmed ends in its own time; only the Harness's end stops it.
func TestThreadFinishOutlivesItsCaller(t *testing.T) {
	for _, closes := range []bool{false, true} {
		store, _ := newThreadTestStore(newHarnessTestClock())
		approvals := 0
		runner := &threadRecordedRunner{calls: map[string][]string{}, started: make(chan string), proceed: make(chan struct{})}
		h := &Harness{threads: &harnessThreads{store: store, work: threadWorkHost{runner: runner, approve: threadTestGate(&approvals)}}}
		filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "first", Where: ThreadWhere{Repository: "app", Branch: "first"}})
		choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(filed.Thread.Id)}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatal(err)
		}
		ctx, leave := context.WithCancel(t.Context())
		answered := make(chan error, 1)
		go func() { answered <- h.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed) }()
		<-runner.started
		var carried *threadCarried
		func() {
			carries := &h.threads.work.carries
			carries.stateLock.Lock()
			defer carries.stateLock.Unlock()
			carried = carries.held[sheet.Digest]
		}()
		if carried == nil {
			t.Fatal("the Harness carries no work of the confirmed sheet")
		}
		leave()
		if err := <-answered; !errors.Is(err, context.Canceled) {
			t.Fatalf("the caller that went heard %v", err)
		}
		want := ThreadStateFinished
		if closes {
			want = ThreadStateOpen
			h.threads.work.carries.close()
		} else {
			close(runner.proceed)
			h.threads.work.carries.running.Wait()
		}
		if held, err := store.Get(t.Context(), filed.Thread.Id); err != nil || held.Thread.State != want {
			t.Errorf("closed %t: the thread is %+v, %v", closes, held, err)
		}
		// a caller still there hears why it ended: the Harness closed, and nobody changed the thread
		<-carried.told
		if errors.Is(carried.err, ErrHarnessClosed) != closes || (carried.err != nil) != closes {
			t.Errorf("closed %t: the work ended with %v", closes, carried.err)
		}
	}
}

// The gate reserves a use only of a kind whose Lookup can settle it after a restart, so the approval of a Finish spends
// nothing until the Harness registers one.
func TestThreadFinishSpendsItsApprovalAtTheGate(t *testing.T) {
	device, _, _ := newIdentityTestSidecar(t)
	device.ctx = t.Context()
	component, err := newSidecarHarness(device)
	if err != nil {
		t.Fatal(err)
	}
	registered := device.effectLookup(SidecarActionThreadsFinish) != nil
	component.close()
	if !registered || device.effectLookup(SidecarActionThreadsFinish) != nil {
		t.Errorf("a Finish's lookup stands while the Harness is open: %t, and stays after it", registered)
	}

	for _, practice := range []string{ThreadFinishMerge, ThreadFinishPull} {
		world := newTestApprovalWorld(t)
		store, log := newThreadTestStore(world.clock)
		log.held = true
		runner := &threadRecordedRunner{calls: map[string][]string{}}
		h := &Harness{threads: &harnessThreads{store: store}}
		world.lookups[SidecarActionThreadsFinish] = h.threadFinishLookup
		work := &h.threads.work
		work.runner, work.approvals, work.clock = runner, &harnessGateApprovals{gate: world.gate}, world.clock
		work.approve = func(ctx context.Context, action *SidecarAction) error {
			return world.gate.Authorize(ctx, action, nil)
		}
		filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "one", Where: ThreadWhere{Repository: "app", Branch: "one"}})
		choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(filed.Thread.Id), Practice: practice}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatal(err)
		}
		request := world.pendingRequest(h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed))
		key := []byte("the use's key")
		settled := func(when string, want ApprovalOutcomeState) {
			t.Helper()
			outcome, err := h.threadFinishLookup(t.Context(), request.Action.Bytes, key)
			if err != nil || outcome.State != want || (want == ApprovalOutcomeDone) != slices.Equal(outcome.EffectRef, key) {
				t.Errorf("%s, %s: the lookup answers %+v, %v", practice, when, outcome, err)
			}
		}
		settled("before the decision", ApprovalOutcomeNotDone)
		world.log.putDecision(request.ApprovalId(), world.approve(request))
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		work.carries.running.Wait()
		settled("after it", ApprovalOutcomeDone)
		state := world.state(request.ApprovalId())
		if len(state.Reserves) != 1 {
			t.Fatalf("%s: the approval was used %d times", practice, len(state.Reserves))
		}
		if outcome := state.Outcome(state.Reserves[0].ActionId); outcome == nil || outcome.State != ApprovalOutcomeDone {
			t.Errorf("%s: the use ended %+v", practice, outcome)
		}
		if len(runner.calls["app"]) == 0 {
			t.Errorf("%s: nothing ran", practice)
		}
	}
}

// A Sidecar's threads tell time by the Harness's clock, as its monitor and Drop do, not by the device's, and have the
// reader of a repository's host.
func TestSidecarThreadsReadTheHarnesssClock(t *testing.T) {
	device, _, _ := newIdentityTestSidecar(t)
	clock := newTestEnvelopeClock()
	device.settings.Harness = DefaultHarnessSettings()
	device.settings.Harness.clock = clock
	device.ctx = t.Context()
	component, err := newSidecarHarness(device)
	if err != nil {
		t.Fatal(err)
	}
	defer component.close()
	threads, ok := component.harness.threads.store.(*harnessSidecarThreads)
	if !ok {
		t.Fatalf("the Harness's threads are %T", component.harness.threads.store)
	}
	if now := threads.Now(); !now.Equal(clock.Now()) || threads.clock != Clock(clock) {
		t.Errorf("the threads read %v, the Harness %v", now, clock.Now())
	}
	if threads.hosts == nil {
		t.Error("no reader of a repository's host was made")
	}
}

// A Finish that stopped between its claim and its end proves nothing either way.
func TestThreadFinishLookupLeavesAStoppedFinishUncertain(t *testing.T) {
	store, _ := newThreadTestStore(newHarnessTestClock())
	h := &Harness{threads: &harnessThreads{store: store}}
	filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "one", Where: ThreadWhere{Repository: "app", Branch: "one"}})
	step := testingThreadFinishStep()
	step.Thread, step.Version = threadReviewId(filed.Thread.Id), threadReviewId(filed.EntryId)
	action, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{step}})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []ThreadState{ThreadStateFinishing, ThreadStateOpen} {
		if _, err := store.Change(t.Context(), filed.Thread.Id, RecordSourceApprover, func(thread *Thread) error {
			thread.State = state
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if outcome, err := h.threadFinishLookup(t.Context(), action.Bytes, nil); err != nil || outcome.State != ApprovalOutcomeUncertain {
			t.Errorf("a Finish left %v settles as %+v, %v", state, outcome, err)
		}
	}
}
