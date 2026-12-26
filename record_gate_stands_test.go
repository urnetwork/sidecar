//go:build !sidecar_http && !ios_extension

// Owner decision 1461 at the gate (record_gate.go's answersAgain): a finished use of an action answers the same action
// again only while what it did stands, in a run and out of one; what is not known asks; a use that did nothing answers
// for a minute; a template's use that is over never spends the template's next; a person's newest denial still refuses;
// and a use with no outcome is completed whatever stands.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A setting that one act at a time holds: what the newest act set, and what asking about it answers.
type testStandingSetting struct {
	stateLock sync.Mutex
	value     string
	asked     int
	err       error
}

func (self *testStandingSetting) set(value string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.value = value
}

func (self *testStandingSetting) fail(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

func (self *testStandingSetting) read() (string, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.value, self.asked
}

// The world's effect, setting the setting to value.
type testStandingEffect struct {
	*testGateEffect
	setting *testStandingSetting
	value   string
}

var _ SidecarEffectStanding = (*testStandingEffect)(nil)

func (self *testStandingEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	effectRef, err := self.testGateEffect.Run(ctx, effectKey)
	if err == nil {
		self.setting.set(self.value)
	}
	return effectRef, err
}

func (self *testStandingEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	self.setting.stateLock.Lock()
	defer self.setting.stateLock.Unlock()
	self.setting.asked += 1
	return self.setting.err == nil && self.setting.value == self.value, self.setting.err
}

// A mail action to recipient whose effect sets setting to recipient.
func (self *testApprovalWorld) settingAction(setting *testStandingSetting, recipient string) *SidecarAction {
	self.t.Helper()
	action := self.action(self.mailAction(recipient))
	action.Effect = &testStandingEffect{testGateEffect: self.effect, setting: setting, value: recipient}
	return action
}

// The request action waits for, which must be another than each of before.
func (self *testApprovalWorld) asks(name string, action *SidecarAction, before ...*StoredApprovalRequest) *StoredApprovalRequest {
	self.t.Helper()
	runs, _ := self.effect.counts()
	err := self.gate.Authorize(self.t.Context(), action, nil)
	if pending := (*ApprovalPendingError)(nil); !errors.As(err, &pending) {
		self.t.Fatalf("%s did not ask: %+v, %v", name, action.Outcome, err)
	}
	request := self.pendingRequest(err)
	for _, earlier := range before {
		if request.ApprovalId() == earlier.ApprovalId() {
			self.t.Fatalf("%s waits for a request that was answered before", name)
		}
	}
	if after, _ := self.effect.counts(); after != runs {
		self.t.Fatalf("%s ran while it waits", name)
	}
	return request
}

// Passes the gate with action, whose effect runs as many times as ran says: 1 for its own use, 0 for a recorded one.
func (self *testApprovalWorld) passes(name string, action *SidecarAction, ran int) *SidecarOutcome {
	self.t.Helper()
	runs, _ := self.effect.counts()
	testGateExpectOutcome(self.t, name, self.gate.Authorize(self.t.Context(), action, nil), action, ApprovalOutcomeDone)
	if after, _ := self.effect.counts(); after != runs+ran {
		self.t.Fatalf("%s ran the effect %d times, want %d", name, after-runs, ran)
	}
	return action.Outcome
}

// Set A, set B, set A again: the third asks for itself and takes effect, in a run as out of one, and after a restart;
// while a value stands its use answers for it, with nothing run and nothing asked.
func TestAFinishedUseAnswersAgainOnlyWhileItStands(t *testing.T) {
	for _, inRun := range []bool{true, false} {
		t.Run(fmt.Sprintf("in a run %t", inRun), func(t *testing.T) {
			world := newTestApprovalWorld(t)
			setting := &testStandingSetting{}
			act := func(recipient string) *SidecarAction {
				action := world.settingAction(setting, recipient)
				if !inRun {
					action.RunId, action.AgentId = nil, nil
				}
				return action
			}
			requests := map[string][]*StoredApprovalRequest{}
			for _, recipient := range []string{"a@example.com", "b@example.com", "a@example.com", "b@example.com"} {
				request := world.asks("set "+recipient, act(recipient), requests[recipient]...)
				requests[recipient] = append(requests[recipient], request)
				world.phoneApproves(request)
				outcome := world.passes("set "+recipient+" approved", act(recipient), 1)
				if value, _ := setting.read(); value != recipient {
					t.Fatalf("%s was approved and %q stands", recipient, value)
				}
				filed := world.log.filedCount()
				if again := world.passes(recipient+" again", act(recipient), 0); !bytes.Equal(again.EffectRef, outcome.EffectRef) {
					t.Fatal("the call again answers another use")
				}
				world.open()
				world.passes(recipient+" after a restart", act(recipient), 0)
				if world.log.filedCount() != filed {
					t.Fatal("a use that stands filed another request")
				}
			}
		})
	}
}

// A call that the gate answers from its record says when that was, before a restart and after it, and the call whose
// effect ran says nothing of the kind.
func TestAnAnswerFromTheRecordSaysWhenItWasDone(t *testing.T) {
	world := newTestApprovalWorld(t)
	setting := &testStandingSetting{}
	act := func() *SidecarAction { return world.settingAction(setting, "a@example.com") }
	world.phoneApproves(world.asks("the action", act()))
	at := world.clock.Now()
	first := world.passes("the action approved", act(), 1)
	if when, before := first.DoneBefore(); before {
		t.Fatalf("the call that did it says it was done at %s", when)
	}
	world.clock.advance(time.Hour)
	for _, name := range []string{"again", "after a restart"} {
		if when, before := world.passes(name, act(), 0).DoneBefore(); !before || when.UnixMilli() != at.UnixMilli() {
			t.Errorf("%s: before %t, at %s, want %s", name, before, when, at)
		}
		world.open()
	}
	if _, before := (&SidecarOutcome{State: ApprovalOutcomeNotDone, RecordedTime: at}).DoneBefore(); before {
		t.Error("what did not happen was done before")
	}
}

// Whether the use stands is not known: the call asks, which files one request however often it is asked, and the use
// answers again once it is known to stand.
func TestAUseThatNobodyKnowsToStandAsks(t *testing.T) {
	world := newTestApprovalWorld(t)
	setting := &testStandingSetting{}
	first := world.asks("the first", world.settingAction(setting, "a@example.com"))
	world.phoneApproves(first)
	done := world.passes("the first approved", world.settingAction(setting, "a@example.com"), 1)

	setting.fail(errors.New("the zone does not answer"))
	second := world.asks("not known", world.settingAction(setting, "a@example.com"), first)
	if again := world.asks("not known again", world.settingAction(setting, "a@example.com"), first); again.ApprovalId() != second.ApprovalId() {
		t.Fatal("what is not known filed a request at each call")
	}
	setting.fail(nil)
	if again := world.passes("known again", world.settingAction(setting, "a@example.com"), 0); !bytes.Equal(again.EffectRef, done.EffectRef) {
		t.Fatal("the use that stands did not answer")
	}
}

// A use that did nothing answers those who waited with it, and after its minute the same call asks afresh.
func TestAUseThatDidNothingAnswersForAMinute(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("someone@example.com")
	first := world.approved(stored)
	world.effect.setAnswer(fmt.Errorf("%w: the mailbox is full", ErrSidecarEffectNotDone))
	action := world.action(stored)
	testGateExpectOutcome(t, "the use", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeNotDone)
	world.effect.setAnswer(nil)

	answers := defaultSidecarMcpSettings().ApprovalNotDoneAnswerTimeout
	world.clock.advance(answers - time.Millisecond)
	waiter := world.action(stored)
	testGateExpectOutcome(t, "inside the minute", world.gate.Authorize(t.Context(), waiter, nil), waiter, ApprovalOutcomeNotDone)
	if runs, _ := world.effect.counts(); runs != 1 {
		t.Fatalf("%d runs inside the minute", runs)
	}
	world.clock.advance(time.Millisecond)
	second := world.asks("after the minute", world.action(stored), first)
	world.phoneApproves(second)
	world.passes("approved afresh", world.action(stored), 1)
}

// A template approved for three uses: a use of it that is over neither answers nor spends the next one, whether the call
// asks for the template or not. Another action of the template spends as before.
func TestATemplatesUseThatIsOverSpendsNoOther(t *testing.T) {
	for _, asksTemplate := range []bool{false, true} {
		t.Run(fmt.Sprintf("asks for the template %t", asksTemplate), func(t *testing.T) {
			world := newTestApprovalWorld(t)
			setting := &testStandingSetting{}
			template := world.sendTemplate("a@example.com", "b@example.com")
			request := world.pendingRequest(world.gate.Authorize(t.Context(), world.askingTemplate(world.mailTo("one", "a@example.com"), template.Bytes, 3), nil))
			world.approveUses(request, 3)
			act := func(text string, recipient string) *SidecarAction {
				action := world.action(world.mailTo(text, recipient))
				if asksTemplate {
					action.Template, action.Uses = template.Bytes, 3
				}
				action.Effect = &testStandingEffect{testGateEffect: world.effect, setting: setting, value: text}
				return action
			}
			world.passes("the first use", act("one", "a@example.com"), 1)
			world.passes("the second use", act("two", "b@example.com"), 1)
			world.asks("the first again", act("one", "a@example.com"), request)
			if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 2 {
				t.Fatalf("%d uses of the template are taken", len(reserves))
			}
			world.passes("the third use", act("three", "a@example.com"), 1)
		})
	}
}

// The newest decided request still speaks for the action: once the call that asked afresh was denied, it refuses.
func TestADenialAfterAUseThatIsOverRefuses(t *testing.T) {
	world := newTestApprovalWorld(t)
	setting := &testStandingSetting{}
	first := world.asks("the first", world.settingAction(setting, "a@example.com"))
	world.phoneApproves(first)
	world.passes("the first approved", world.settingAction(setting, "a@example.com"), 1)
	setting.set("somebody else's")
	world.clock.advance(time.Second)
	second := world.asks("the second", world.settingAction(setting, "a@example.com"), first)
	world.log.putDecision(second.ApprovalId(), world.decision(second, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	action := world.settingAction(setting, "a@example.com")
	if err := world.gate.Authorize(t.Context(), action, nil); !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("after the denial: %+v, %v", action.Outcome, err)
	}
	if runs, _ := world.effect.counts(); runs != 1 {
		t.Fatalf("%d runs", runs)
	}
}

// A process killed between a use's Reserve and its Outcome: the retry completes that use, and nobody asks whether what
// it may not have done yet stands.
func TestAUseWithNoOutcomeIsCompletedWhateverStands(t *testing.T) {
	world := newTestApprovalWorld(t)
	setting := &testStandingSetting{value: "somebody else's"}
	stored := world.mailAction("a@example.com")
	request := world.approved(stored)
	world.reserveDirect(request, stored)
	world.open()
	filed := world.log.filedCount()
	world.passes("the retry", world.settingAction(setting, "a@example.com"), 1)
	if value, asked := setting.read(); value != "a@example.com" || asked != 0 || world.log.filedCount() != filed {
		t.Fatalf("%q stands, asked %d times, %d requests filed", value, asked, world.log.filedCount()-filed)
	}
}
