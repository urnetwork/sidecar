//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device's kept answers over a sealed store, whose grants stand until the test ends them.
type testGuestAnswers struct {
	*harnessGuestAnswers
	clock *harnessTestClock
	// the grants that were taken back, and whether the device can read its policy
	over      []Id
	unknown   bool
	redaction error
}

func newTestGuestAnswers(t *testing.T) *testGuestAnswers {
	t.Helper()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := storeOf(t, instance, testNetworkId, harnessGuestAnswersName)
	world := &testGuestAnswers{clock: newHarnessTestClock()}
	world.harnessGuestAnswers = &harnessGuestAnswers{store: func() (SidecarStore, error) { return store, nil },
		redact: func(text string) (string, error) {
			return strings.NewReplacer("fixture-secret", "[redacted]", "fixture\u2764\ufe0fword", "[redacted]").Replace(text), world.redaction
		}, grants: func(guest harnessGuest, now time.Time) (bool, bool) {
			return !world.unknown && !slices.Contains(world.over, guest.Grant), !world.unknown
		}, clock: world.clock, log: NewNoopLogger()}
	return world
}

// A guest with a grant of an hour.
func (self *testGuestAnswers) guest() harnessGuest {
	grantId := append(NewId().Bytes(), NewId().Bytes()...)
	return harnessGuestWork(testGuestGrant(grantId, NewId(), 1_000_000_000, self.clock.Now().Add(time.Hour).UnixMilli()), NewId()).guests[0]
}

// A grant that lets its member prompt agentId.
func testGuestGrant(grantId []byte, agentId Id, limitNanoUsd uint64, expiresMs int64) *aclAgentGrant {
	return &aclAgentGrant{grantId: grantId, expiresMs: expiresMs,
		aclAgentTerms: aclAgentTerms{agentId: agentId, level: protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT, spendLimitNanoUsd: limitNanoUsd}}
}

func (self *testGuestAnswers) begun(t *testing.T, guest harnessGuest, text string) func() {
	t.Helper()
	back, err := self.begin(guest, "notes", NewId(), text, false)
	if err != nil {
		t.Fatal(err)
	}
	return back
}

// The one answer that waits.
func (self *testGuestAnswers) one(t *testing.T) *harnessGuestTask {
	t.Helper()
	tasks, err := self.waiting()
	if err != nil || len(tasks) != 1 {
		t.Fatalf("%d answers wait: %v", len(tasks), err)
	}
	return tasks[0]
}

// What the guest's device is told while its session rests.
func (self *testGuestAnswers) toldOf(t *testing.T, guest harnessGuest) *HarnessGuestState {
	t.Helper()
	grantId, err := hex.DecodeString(guest.Rule)
	if err != nil {
		t.Fatal(err)
	}
	grant := testGuestGrant(grantId, guest.Agent, guest.LimitNanoUsd, guest.EndsMs)
	if harnessGuestWork(grant, guest.Device).guests[0].Grant != guest.Grant {
		t.Fatal("the grant isn't the guest's")
	}
	told := self.told(grant, guest.Device, nil)
	if told == nil {
		t.Fatal("nothing is told")
	}
	return told
}

// The guest's device gets no word of an answer before the person here sent it, and then exactly the text they read.
func TestGuestAnswerWaitsForItsPerson(t *testing.T) {
	world := newTestGuestAnswers(t)
	guest := world.guest()
	world.begun(t, guest, "say hello")
	if told := world.toldOf(t, guest); told.State != TeamAgentAnswerNone || told.Text != "" {
		t.Fatalf("work that stopped without a turn's end is told as %+v", told)
	}
	if err := world.ended(guest, "  hello, the word is fixture-secret\u202e\x07 ", ""); err != nil {
		t.Fatal(err)
	}
	task := world.one(t)
	if task.Text != "hello, the word is [redacted]" || task.Task != "say hello" || task.Session != "notes" {
		t.Fatalf("the person reads %+v", task)
	}
	if told := world.toldOf(t, guest); told.State != TeamAgentAnswerWaiting || told.Text != "" || told.Ready {
		t.Fatalf("before the person's word the guest is told %+v", told)
	}
	for name, digest := range map[string]string{"no digest": "", "another text's": (&harnessGuestTask{Text: "hello"}).digest()} {
		if err := world.decide(task.Id, true, digest); !errors.Is(err, errHarnessGuestAnswerBlocked) {
			t.Errorf("sent with %s: %v", name, err)
		}
	}
	// the text grew after the person read it
	read := task.digest()
	if err := world.ended(guest, "and one more thing", ""); err != nil {
		t.Fatal(err)
	}
	if err := world.decide(task.Id, true, read); !errors.Is(err, errHarnessGuestAnswerBlocked) {
		t.Errorf("a text that nobody read was sent: %v", err)
	}
	if told := world.toldOf(t, guest); told.State != TeamAgentAnswerWaiting || told.Text != "" {
		t.Fatalf("after refusals the guest is told %+v", told)
	}
	task = world.one(t)
	if err := world.decide(task.Id, true, task.digest()); err != nil {
		t.Fatal(err)
	}
	if told := world.toldOf(t, guest); told.State != TeamAgentAnswerSent || told.Text != "hello, the word is [redacted]\n\nand one more thing" {
		t.Fatalf("the guest is told %+v", told)
	}
	// what the session says later is no part of what was sent, and the word is given once
	if err := world.ended(guest, "a later word", ""); err != nil {
		t.Fatal(err)
	}
	if told := world.toldOf(t, guest); strings.Contains(told.Text, "later") {
		t.Error("a text nobody read went out with one that was sent")
	}
	if err := world.decide(task.Id, false, ""); !errors.Is(err, errHarnessGuestAnswerGone) {
		t.Errorf("decided twice: %v", err)
	}
}

// An answer that the person keeps never goes out, and its text isn't kept.
func TestGuestAnswerNotSent(t *testing.T) {
	world := newTestGuestAnswers(t)
	guest := world.guest()
	world.begun(t, guest, "say hello")
	if err := world.ended(guest, "hello", ""); err != nil {
		t.Fatal(err)
	}
	if err := world.decide(NewId(), false, ""); !errors.Is(err, errHarnessGuestAnswerGone) {
		t.Errorf("another answer's id: %v", err)
	}
	if err := world.decide(world.one(t).Id, false, ""); err != nil {
		t.Fatal(err)
	}
	if told := world.toldOf(t, guest); told.State != TeamAgentAnswerNotSent || told.Text != "" {
		t.Fatalf("the guest is told %+v", told)
	}
	if task, err := world.of(guest.Grant); err != nil || task.Text != "" {
		t.Fatalf("the text is still kept: %v", err)
	}
	if tasks, err := world.waiting(); err != nil || len(tasks) != 0 {
		t.Fatalf("%d answers wait: %v", len(tasks), err)
	}
}

// The next task waits for the person's word about the last answer. Text into a turn that runs adds to its task, and a task
// the session didn't take leaves what was before.
func TestGuestAnswerOneTaskAtATime(t *testing.T) {
	world := newTestGuestAnswers(t)
	guest, run := world.guest(), NewId()
	if _, err := world.begin(guest, "notes", run, "first", false); err != nil {
		t.Fatal(err)
	}
	if _, err := world.begin(guest, "notes", run, "and this", true); err != nil {
		t.Fatal(err)
	}
	back, err := world.begin(guest, "notes", run, "not taken", true)
	if err != nil {
		t.Fatal(err)
	}
	back()
	if err := world.ended(guest, "done", ""); err != nil {
		t.Fatal(err)
	}
	task := world.one(t)
	if task.Task != "first\n\nand this" {
		t.Fatalf("the task is %q", task.Task)
	}
	for _, steers := range []bool{false, true} {
		if _, err := world.begin(guest, "notes", run, "second", steers); !errors.Is(err, errHarnessGuestBusy) {
			t.Errorf("a task over an answer that waits, steering %v: %v", steers, err)
		}
	}
	// another teammate's task has nothing to do with it
	other := world.guest()
	world.begun(t, other, "theirs")()
	if held, err := world.of(other.Grant); err != nil || held != nil {
		t.Errorf("a first task that wasn't taken stays: %+v %v", held, err)
	}
	if err := world.decide(task.Id, true, task.digest()); err != nil {
		t.Fatal(err)
	}
	back = world.begun(t, guest, "second")
	if err := world.ended(guest, "second answer", ""); err != nil {
		t.Fatal(err)
	}
	// it came too late to take the task back
	back()
	if again := world.one(t); again.Id == task.Id || again.Text != "second answer" {
		t.Fatalf("the second answer is %+v", again)
	}
}

// What wasn't sent by the end of the access never is: not after its time, nor once it was taken back. A device that can't
// read its policy now sends nothing and loses nothing.
func TestGuestAnswerEndsWithItsGrant(t *testing.T) {
	for name, end := range map[string]func(world *testGuestAnswers, guest harnessGuest){
		"its time":   func(world *testGuestAnswers, _ harnessGuest) { world.clock.Advance(time.Hour) },
		"taken back": func(world *testGuestAnswers, guest harnessGuest) { world.over = append(world.over, guest.Grant) },
	} {
		world := newTestGuestAnswers(t)
		guest := world.guest()
		world.begun(t, guest, "say hello")
		if err := world.ended(guest, "hello", ""); err != nil {
			t.Fatal(err)
		}
		task := world.one(t)
		world.unknown = true
		if err := world.decide(task.Id, true, task.digest()); err == nil {
			t.Errorf("%s: sent while nobody can tell whether the access stands", name)
		}
		world.unknown = false
		end(world, guest)
		if err := world.decide(task.Id, true, task.digest()); !errors.Is(err, errHarnessGuestAnswerGone) {
			t.Errorf("%s: sent after the end: %v", name, err)
		}
		if held, err := world.of(guest.Grant); err != nil || held != nil {
			t.Errorf("%s: the task is still kept: %v", name, err)
		}
	}
}

// A turn without a last message, and one whose text can't be cleared of this device's secrets, have no answer; the reason
// is told. An answer that is too long for a person to read can only be kept.
func TestGuestAnswerNone(t *testing.T) {
	world := newTestGuestAnswers(t)
	guest := world.guest()
	world.begun(t, guest, "say hello")
	if err := world.ended(guest, " \n", TeamAgentHeldLimit); err != nil {
		t.Fatal(err)
	}
	if told := world.toldOf(t, guest); told.State != TeamAgentAnswerNone || told.Held != TeamAgentHeldLimit {
		t.Fatalf("the guest is told %+v", told)
	}
	world.redaction = ErrSidecarStoreLocked
	world.begun(t, guest, "again")
	if err := world.ended(guest, "fixture-secret", ""); err != nil {
		t.Fatal(err)
	}
	if task, err := world.of(guest.Grant); err != nil || task.State != TeamAgentAnswerNone || task.Text != "" {
		t.Fatalf("a text with its secrets is kept: %v", err)
	}
	world.redaction = nil
	world.begun(t, guest, "a book")
	if err := world.ended(guest, strings.Repeat("a", harnessGuestAnswerByteCount+1), ""); err != nil {
		t.Fatal(err)
	}
	task := world.one(t)
	if err := world.decide(task.Id, true, task.digest()); !errors.Is(err, errHarnessGuestAnswerBlocked) {
		t.Errorf("too long, and sent: %v", err)
	}
	if err := world.decide(task.Id, false, ""); err != nil {
		t.Fatal(err)
	}
}

// Nothing goes out that the person didn't see: what hides behind a harmless sentence isn't in the text they read, nor in
// the one that is sent, nor in the task they read.
func TestGuestAnswerHidesNothing(t *testing.T) {
	world := newTestGuestAnswers(t)
	guest := world.guest()
	hidden := "\u200b\u200c\u200d\u2060\ufeff\U000e0041\U000e007f\ufe0f\U000e0101\u202e\u3164\u2028\x07"
	world.begun(t, guest, "say"+hidden+" hello \t\nnow"+hidden)
	if err := world.ended(guest, hidden+"All is"+hidden+"\u00a0\u2003fine.\t \u2009\t\n\n\tone"+hidden+"  \n", ""); err != nil {
		t.Fatal(err)
	}
	task := world.one(t)
	if task.Text != "All is  fine.\n\n\tone" || task.Task != "say hello\nnow" {
		t.Fatalf("the person reads %q for the task %q", task.Text, task.Task)
	}
	if ApprovalUntrustedHidden(strings.NewReplacer("\n", "", "\t", "").Replace(task.Text + task.Task)) {
		t.Error("something in it is hidden")
	}
	if err := world.decide(task.Id, true, task.digest()); err != nil {
		t.Fatal(err)
	}
	if told := world.toldOf(t, guest); told.Text != task.Text {
		t.Errorf("the guest gets %q", told.Text)
	}

	// a secret with something hidden between its letters is still found, and so is one that holds such a character itself.
	// Nothing is pushed far below
	world.begun(t, guest, "and again")
	if err := world.ended(guest, "it is fix\u200bture-\u2060secret or fixture\u2764\ufe0fword"+strings.Repeat("\n \u200b", 200)+"\nthe end", ""); err != nil {
		t.Fatal(err)
	}
	if task := world.one(t); task.Text != "it is [redacted] or [redacted]\n\n\nthe end" {
		t.Errorf("the person reads %q", task.Text)
	}
}
