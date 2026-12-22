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

func (self *threadCarryApprovals) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callbacks = append(self.callbacks, callback)
	return func() {}
}

func (self *threadCarryApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if approvalId != self.id {
		return nil, ErrApprovalUnknown
	}
	return &ApprovalStatus{ApprovalId: self.id, State: self.state, NotAfter: self.notAfter}, nil
}

func (self *threadCarryApprovals) Render(Id) (*ApprovalRender, error) {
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
	}
}
