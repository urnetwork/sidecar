//go:build !js && !sidecar_http && !ios_extension

// A receiver whose listen waits on a person asks again as soon as this device hears of the decision, and not a minute
// later: a yes, a no, one that comes while it asks. What it hears says only when to ask: a decision that lets nothing
// through is asked again at the interval, and another request's change asks nothing while this one waits. No test here
// moves the clock to the next ask but where it says so.

package sidecar

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// The approvals a receiver follows, by hand.
type testMailReceiverDecisions struct {
	stateLock sync.Mutex
	states    map[Id]ApprovalStatusState
	callbacks map[int]ApprovalUpdateFunction
	nextId    int
	// how many times the receiver read where a request stands
	reads *MonitorValue[int]
}

func newTestMailReceiverDecisions() *testMailReceiverDecisions {
	return &testMailReceiverDecisions{states: map[Id]ApprovalStatusState{}, callbacks: map[int]ApprovalUpdateFunction{}, reads: NewMonitorValue(0)}
}

func (self *testMailReceiverDecisions) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextId += 1
	callbackId := self.nextId
	self.callbacks[callbackId] = callback
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.callbacks, callbackId)
	}
}

func (self *testMailReceiverDecisions) Status(approvalId Id) (*ApprovalStatus, error) {
	defer self.reads.Update(func(count int) int { return count + 1 })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, ok := self.states[approvalId]
	if !ok {
		return nil, ErrApprovalUnknown
	}
	return &ApprovalStatus{State: state}, nil
}

// approvalId now stands at state, and those who follow hear that it changed.
func (self *testMailReceiverDecisions) set(approvalId Id, state ApprovalStatusState) {
	callbacks := func() []ApprovalUpdateFunction {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.states[approvalId] = state
		callbacks := []ApprovalUpdateFunction{}
		for _, callback := range self.callbacks {
			callbacks = append(callbacks, callback)
		}
		return callbacks
	}()
	for _, callback := range callbacks {
		callback(approvalId)
	}
}

func (self *testMailReceiverDecisions) followerCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.callbacks)
}

// Blocks until value is at least count.
func awaitTestMailReceiverCount(t *testing.T, value *MonitorValue[int], count int) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		got, notify := value.Get()
		if count <= got {
			return
		}
		select {
		case <-notify:
		case <-timeout:
			t.Fatalf("%d, waiting for %d", got, count)
		}
	}
}

// A receiver whose first listen waits on approvalId and whose later ones answer as answers say.
func newTestMailReceiverDecisionWorld(t *testing.T, approvalId Id, answers ...func() (MailReceiverListener, error)) (*mailReceiverTestWorld, *testMailReceiverDecisions) {
	t.Helper()
	world, decisions := newMailReceiverTestWorld(t, nil), newTestMailReceiverDecisions()
	decisions.states[approvalId] = ApprovalStatusPending
	world.newReceiver(func(args *MailReceiverArgs) {
		args.Decisions = func() MailReceiverDecisions { return decisions }
	})
	world.listenAnswers = append([]func() (MailReceiverListener, error){
		func() (MailReceiverListener, error) { return nil, &ApprovalPendingError{ApprovalId: approvalId} },
	}, answers...)
	return world, decisions
}

func TestMailReceiverListensAsSoonAsItsPersonSaidYes(t *testing.T) {
	approvalId := NewId()
	var world *mailReceiverTestWorld
	world, decisions := newTestMailReceiverDecisionWorld(t, approvalId, func() (MailReceiverListener, error) { return world.listener, nil })
	start := world.clock.Now()
	pending := &ApprovalPendingError{}
	if err := world.start(); !errors.As(err, &pending) || pending.ApprovalId != approvalId {
		t.Fatalf("Start answered %v", err)
	}
	world.clock.awaitWaitAt(start.Add(time.Minute))
	// another request's yes is none for this one, and nor is a change of it that decides nothing
	decisions.set(NewId(), ApprovalStatusApproved)
	awaitTestMailReceiverCount(t, decisions.reads, 1)
	decisions.set(approvalId, ApprovalStatusPending)
	awaitTestMailReceiverCount(t, decisions.reads, 2)
	if calls, _ := world.listenCalls.Get(); calls != 1 {
		t.Fatalf("%d listens before the yes", calls)
	}
	decisions.set(approvalId, ApprovalStatusApproved)
	world.publisher.awaitCount(1)
	if status := world.receiver.Status(); !status.Listening || status.ApprovalId != nil {
		t.Fatalf("once approved: %+v", status)
	}
	if !world.clock.Now().Equal(start) {
		t.Fatal("the clock moved")
	}
	world.cancel()
	<-world.receiver.done
	if count := decisions.followerCount(); count != 0 {
		t.Errorf("%d still follow after the receiver's end", count)
	}
}

// The listen that a yes lets through takes its time. Until it answers nobody is sent to approve what they approved.
func TestMailReceiverNamesNoApprovalThatWasGiven(t *testing.T) {
	approvalId := NewId()
	var world *mailReceiverTestWorld
	asked, let := make(chan struct{}), make(chan struct{})
	world, decisions := newTestMailReceiverDecisionWorld(t, approvalId, func() (MailReceiverListener, error) {
		close(asked)
		<-let
		return world.listener, nil
	})
	start := world.clock.Now()
	if err := world.start(); err == nil {
		t.Fatal("the first listen went through")
	}
	world.clock.awaitWaitAt(start.Add(time.Minute))
	if status := world.receiver.Status(); status.ApprovalId == nil || *status.ApprovalId != approvalId {
		t.Fatalf("while its person is asked: %+v", status)
	}
	decisions.set(approvalId, ApprovalStatusApproved)
	<-asked
	status := world.receiver.Status()
	close(let)
	if status.ApprovalId != nil {
		t.Fatalf("after the yes: %+v", status)
	}
	world.publisher.awaitCount(1)
}

// The yes comes between the request's filing and the listen's answer.
func TestMailReceiverHearsAYesThatComesWhileItAsks(t *testing.T) {
	approvalId := NewId()
	var world *mailReceiverTestWorld
	var decisions *testMailReceiverDecisions
	world, decisions = newTestMailReceiverDecisionWorld(t, approvalId, func() (MailReceiverListener, error) { return world.listener, nil })
	world.listenAnswers[0] = func() (MailReceiverListener, error) {
		decisions.set(approvalId, ApprovalStatusApproved)
		return nil, &ApprovalPendingError{ApprovalId: approvalId}
	}
	if err := world.start(); err == nil {
		t.Fatal("the first listen went through")
	}
	world.publisher.awaitCount(1)
}

func TestMailReceiverSaysAtOnceThatItsPersonSaidNo(t *testing.T) {
	approvalId := NewId()
	world, decisions := newTestMailReceiverDecisionWorld(t, approvalId, func() (MailReceiverListener, error) { return nil, ErrApprovalDenied })
	start := world.clock.Now()
	if err := world.start(); err == nil {
		t.Fatal("the first listen went through")
	}
	world.clock.awaitWaitAt(start.Add(time.Minute))
	decisions.set(approvalId, ApprovalStatusDenied)
	// the wait after the refusal, a failed listen's own
	world.clock.awaitWaitAt(start.Add(30 * time.Second))
	if status := world.receiver.Status(); !status.Refused || status.ApprovalId != nil || status.Listening {
		t.Fatalf("after the no: %+v", status)
	}
	if calls, _ := world.listenCalls.Get(); calls != 2 || 0 < len(world.publisher.publishes()) {
		t.Fatalf("%d listens, %d keys", calls, len(world.publisher.publishes()))
	}
}

// One of two approvers said yes: the listen waits on, is asked once for it, and then at the interval.
func TestMailReceiverAsksOnceForADecisionThatLetsNothingThrough(t *testing.T) {
	approvalId := NewId()
	world, decisions := newTestMailReceiverDecisionWorld(t, approvalId)
	start := world.clock.Now()
	if err := world.start(); err == nil {
		t.Fatal("the first listen went through")
	}
	world.clock.awaitWaitAt(start.Add(time.Minute))
	armed := world.clock.armed()
	decisions.set(approvalId, ApprovalStatusApproved)
	world.clock.awaitArmedPast(armed)
	decisions.set(NewId(), ApprovalStatusPending)
	awaitTestMailReceiverCount(t, world.listenCalls, 3)
	world.clock.awaitArmedPast(armed + 1)
	if calls, _ := world.listenCalls.Get(); calls != 3 {
		t.Fatalf("%d listens for two changes", calls)
	}
	world.clock.Advance(time.Minute)
	awaitTestMailReceiverCount(t, world.listenCalls, 4)
}

// At the real gate and its inbox: the yes is read from the log, and the receiver listens with its clock where it was.
func TestMailReceiverListensOnTheYesItsInboxReads(t *testing.T) {
	gate, receivers := newTestDefaultPolicyGateWorld(t), newMailReceiverTestWorld(t, nil)
	gate.alignTo(receivers.clock)
	receivers.newReceiver(func(args *MailReceiverArgs) {
		args.Listen = gate.receiverListen(receivers.listener)
		args.Decisions = func() MailReceiverDecisions { return gate.inbox }
	})
	start := receivers.clock.Now()
	pending := gate.pendingRequest(receivers.start())
	receivers.clock.awaitWaitAt(start.Add(DefaultMailReceiverSettings().ApprovalRetryInterval))
	gate.approve(pending)
	receivers.publisher.awaitCount(1)
	if status := receivers.receiver.Status(); !status.Listening || status.ApprovalId != nil || status.Refused {
		t.Fatalf("once approved: %+v", status)
	}
	if filed := gate.approvals.filedCount(); filed != 1 || !receivers.clock.Now().Equal(start) {
		t.Errorf("%d requests, %s later", filed, receivers.clock.Now().Sub(start))
	}
}

// Without its own approvals to follow, as before the gate is there, the interval alone asks.
func TestMailReceiverWithoutDecisionsAsksAtTheInterval(t *testing.T) {
	approvalId := NewId()
	var world *mailReceiverTestWorld
	world, _ = newTestMailReceiverDecisionWorld(t, approvalId, func() (MailReceiverListener, error) { return world.listener, nil })
	world.receiver.args.Decisions = func() MailReceiverDecisions { return nil }
	start := world.clock.Now()
	if err := world.start(); err == nil {
		t.Fatal("the first listen went through")
	}
	world.clock.awaitWaitAt(start.Add(time.Minute))
	if calls, _ := world.listenCalls.Get(); calls != 1 {
		t.Fatalf("%d listens", calls)
	}
	world.clock.Advance(time.Minute)
	world.publisher.awaitCount(1)
}

var _ MailReceiverDecisions = (*ApprovalInbox)(nil)
