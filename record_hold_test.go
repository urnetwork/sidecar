//go:build !ios_extension && !sidecar_http && !js

// record_hold.go: what keeps entries back is said once it has for HoldNoticeAfter, again each HoldNoticeInterval, and as
// it ends, with its reason and no address's query. Internal, the loop stepped by hand on a still clock.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The ordinary log's lines, V(1) off as a daemon runs.
type testHoldLog struct {
	Logger
	stateLock sync.Mutex
	lines     []string
}

// Keeps line.
func (self *testHoldLog) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

// Keeps the line.
func (self *testHoldLog) Infof(format string, args ...any) { self.add(fmt.Sprintf(format, args...)) }

// Keeps the line as an ordinary one.
func (self *testHoldLog) Warningf(format string, args ...any) { self.add(fmt.Sprintf(format, args...)) }

// The lines since the last take.
func (self *testHoldLog) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lines := self.lines
	self.lines = nil
	return lines
}

// A clock that calls what waits on it as the test moves it.
type testHoldClock struct {
	stateLock sync.Mutex
	now       time.Time
	waits     map[int]testHoldWait
	waitCount int
}

// A function the clock calls once it reaches at.
type testHoldWait struct {
	at       time.Time
	function func()
}

// The time it was moved to.
func (self *testHoldClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// A wait that ends once the clock reaches it.
func (self *testHoldClock) After(timeout time.Duration) <-chan time.Time {
	reached := make(chan time.Time, 1)
	self.AfterFunc(timeout, func() { reached <- self.Now() })
	return reached
}

// Keeps function for the time it is due.
func (self *testHoldClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.waits == nil {
		self.waits = map[int]testHoldWait{}
	}
	index := self.waitCount
	self.waitCount += 1
	self.waits[index] = testHoldWait{at: self.now.Add(timeout), function: function}
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		_, waits := self.waits[index]
		delete(self.waits, index)
		return waits
	}
}

// Moves the clock by timeout, and runs what is due by then.
func (self *testHoldClock) advance(timeout time.Duration) {
	due := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.now = self.now.Add(timeout)
		due := []func(){}
		for index, wait := range self.waits {
			if !self.now.Before(wait.at) {
				due = append(due, wait.function)
				delete(self.waits, index)
			}
		}
		return due
	}()
	for _, function := range due {
		function()
	}
}

// A request's push fails for hours: the ordinary log says so once it has for HoldNoticeAfter, then once each
// HoldNoticeInterval however often it is tried, and once it went; what status shows is there from the first of them to
// the last.
func TestRecordAHeldPushIsSaidInTheLog(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	log := &testHoldLog{Logger: NewNoopLogger()}
	session.writer.log = log
	settings := session.args.Settings
	holds := func() []RecordHold { return session.writer.holds.list(session.clock.now, settings) }
	streams.down = true
	session.answer()
	since := session.clock.now
	saidTimes := []time.Duration{}
	for session.clock.now.Sub(since) < 3*settings.HoldNoticeInterval {
		if err := session.writer.pump(t.Context(), false); err == nil {
			t.Fatal("a push committed while evs is away")
		}
		waited := session.clock.now.Sub(since)
		if shown := holds(); (settings.HoldNoticeAfter <= waited) != (len(shown) == 1) {
			t.Fatalf("after %s status shows %v", waited, shown)
		}
		for _, line := range log.taken() {
			if !strings.Contains(line, "entries wait to be sent in log "+session.logId.String()) || !strings.Contains(line, "evs unreachable") {
				t.Fatalf("the log says %q", line)
			}
			saidTimes = append(saidTimes, waited)
		}
		wakeAt, _ := session.writer.nextWake()
		session.clock.now = wakeAt
	}
	if len(saidTimes) != 3 || saidTimes[0] < settings.HoldNoticeAfter || settings.HoldNoticeAfter+settings.AnswerRetryInterval < saidTimes[0] ||
		saidTimes[1]-saidTimes[0] < settings.HoldNoticeInterval || saidTimes[2]-saidTimes[1] < settings.HoldNoticeInterval {
		t.Fatalf("the hold was said after %v", saidTimes)
	}
	streams.down = false
	if err := session.writer.pump(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if lines := log.taken(); len(lines) != 1 || !strings.Contains(lines[0], "has ended") || len(holds()) != 0 {
		t.Fatalf("once it went the log says %q and status shows %v", lines, holds())
	}
}

// A push that goes at its second attempt was no hold: nobody reads of it.
func TestRecordAPushThatGoesAgainIsNotSaid(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	log := &testHoldLog{Logger: NewNoopLogger()}
	session.writer.log = log
	streams.down = true
	session.append(RecordKindModelCall, &protocol.ModelCallBody{Model: "local-gemma-3n-e4b-low"})
	session.clock.now = session.clock.now.Add(session.args.Settings.PushCoalesce)
	if err := session.writer.pump(t.Context(), false); err == nil {
		t.Fatal("a push committed while evs is away")
	}
	streams.down = false
	session.clock.now, _ = session.writer.nextWake()
	if err := session.writer.pump(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if lines, holds := log.taken(), session.writer.holds.list(session.clock.now, session.args.Settings); len(lines) != 0 || len(holds) != 0 {
		t.Fatalf("the log says %q and status shows %v", lines, holds)
	}
}

// The loop stands at one step: nothing fails, and the log and status name the step.
func TestRecordAStandingLoopIsSaidInTheLog(t *testing.T) {
	session, _ := newTestAnswerWriter(t)
	log := &testHoldLog{Logger: NewNoopLogger()}
	clock := &testHoldClock{now: session.clock.now}
	session.writer.log, session.writer.clock = log, clock
	settings := session.args.Settings
	ctx, cancel := context.WithCancel(t.Context())
	standing, goOn, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		session.writer.run(ctx, func(context.Context) {
			session.writer.atStep("an export")
			close(standing)
			<-goOn
			cancel()
		})
	}()
	<-standing
	if holds := session.writer.holds.list(clock.Now(), settings); len(holds) != 0 {
		t.Fatalf("a pass that has just begun is shown as held: %v", holds)
	}
	clock.advance(settings.HoldNoticeAfter)
	holds := session.writer.holds.list(clock.Now(), settings)
	if len(holds) != 1 || holds[0].Step != RecordHoldLoop || !strings.Contains(holds[0].Reason, "an export") {
		t.Fatalf("status shows %v", holds)
	}
	close(goOn)
	<-done
	lines := log.taken()
	if len(lines) != 2 || !strings.Contains(lines[0], "still at an export") || !strings.Contains(lines[1], "goes on after 15s") {
		t.Fatalf("the log says %q", lines)
	}
}

// A record met a store that did not answer, and the device enrolled anew: its status shows what holds the new record's
// entries, and nothing of the one before, whose writer may still fail at an attempt under way.
func TestRecordTheHoldsOfAnEarlierRecordAreNotShown(t *testing.T) {
	world := newTestRecordBodyWorld()
	disk := evsTestDiskStore(t).(*sealedStore)
	clock := &testHoldClock{now: time.UnixMilli(1762387200000)}
	host := &Sidecar{ctx: t.Context(), done: make(chan struct{}), settings: DefaultSidecarSettings(), log: NewNoopLogger()}
	t.Cleanup(host.closeRecordPinSession)
	host.settings.Clock = clock
	host.instance, host.networkId = disk.instance, disk.networkId
	host.identity = &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: world.writerId}
	earlier, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	fail := func() {
		earlier.writer.noteHold(t.Context(), RecordHoldPush, NewId(), errors.New("evs unreachable"))
		clock.advance(host.settings.Record.HoldNoticeAfter)
	}
	fail()
	if holds := host.Status().RecordHolds; len(holds) != 1 {
		t.Fatalf("status shows %v of a record whose push fails", holds)
	}
	host.retireRecordPinSession(host.records.pinSession)
	if record, err := host.Record(); err != nil || record == earlier {
		t.Fatalf("the next enrollment opened no record of its own: %v", err)
	}
	fail()
	if holds := host.Status().RecordHolds; len(holds) != 0 {
		t.Fatalf("status shows %v of the earlier record", holds)
	}
}

// A requester's poll for its answers fails: the log and status say so as they do of a push, until a poll goes. What this
// device has nothing to do with any more holds nothing.
func TestRecordOtherHeldStepsAreSaid(t *testing.T) {
	session, _ := newTestAnswerWriter(t)
	log := &testHoldLog{Logger: NewNoopLogger()}
	session.writer.log = log
	settings := session.args.Settings
	approvals := &RecordApprovals{writer: session.writer}
	var noter approvalPollNoter = approvals
	keptId, leftId := NewId(), NewId()
	for range 2 {
		noter.notePoll(t.Context(), errors.New("evs unreachable"))
		for _, logId := range []Id{keptId, leftId} {
			session.writer.noteStep(t.Context(), RecordHoldIngest, logId, errors.New("evs unreachable"))
		}
		session.clock.now = session.clock.now.Add(settings.HoldNoticeAfter)
	}
	if lines := log.taken(); len(lines) != 3 || !strings.Contains(lines[0], "requests wait for a read of their answers since") {
		t.Fatalf("the log says %q", lines)
	}
	session.writer.holds.keepLogs(RecordHoldIngest, []Id{keptId})
	noter.notePoll(t.Context(), nil)
	if holds := session.writer.holds.list(session.clock.now, settings); len(holds) != 1 || *holds[0].LogId != keptId {
		t.Fatalf("status shows %v", holds)
	}
	if lines := log.taken(); len(lines) != 1 || !strings.Contains(lines[0], "has ended") {
		t.Fatalf("the log says %q", lines)
	}
}

// A hold's reason is one line, bounded, and leaves out an address's query, where a presigned address carries its
// signature.
func TestRecordAHoldsReasonHoldsNoSecret(t *testing.T) {
	const secret = "X-Amz-Signature=5f3c"
	for _, test := range []struct{ err, want string }{
		{err: `Put "https://store.example/seg/1?` + secret + `&x=1": dial tcp: refused`, want: `Put "https://store.example/seg/1": dial tcp: refused`},
		{err: "evs refused:\n  429 EVS_REFUSAL_FOLD_BEHIND", want: "evs refused: 429 EVS_REFUSAL_FOLD_BEHIND"},
		{err: strings.Repeat("é", 200), want: strings.Repeat("é", 120) + "..."},
		{err: "x" + strings.Repeat("é", 200), want: "x" + strings.Repeat("é", 119) + "..."},
	} {
		if got := recordHoldReason(errors.New(test.err), 240); got != test.want {
			t.Errorf("%q reads %q, want %q", test.err, got, test.want)
		}
	}
	holds := &recordHolds{}
	now := time.UnixMilli(1762387200000)
	settings := defaultSidecarRecordSettings()
	for _, step := range []RecordHoldStep{RecordHoldVault, RecordHoldSeal} {
		holds.note(step, Id{}, errors.New("no key"), now, settings)
		now = now.Add(time.Second)
	}
	steps := []RecordHoldStep{}
	for _, hold := range holds.list(now.Add(settings.HoldNoticeAfter), settings) {
		steps = append(steps, hold.Step)
	}
	if !slices.Equal(steps, []RecordHoldStep{RecordHoldVault, RecordHoldSeal}) {
		t.Errorf("the holds read %v, not the oldest first", steps)
	}
}

// A member that has no vault yet.
type testHoldNoVaultAuth struct {
	*testRecordVaultAuth
}

func (self *testHoldNoVaultAuth) Vault(memberId Id) (Id, bool) {
	return Id{}, false
}

// A spool whose drain a fault stops.
type testHoldSpool struct {
	fault error
}

func (self *testHoldSpool) Append(record *SpoolRecord) error {
	return self.fault
}

func (self *testHoldSpool) Drain(ctx context.Context, consume func(id SpoolRecordId, record *SpoolRecord) error) error {
	return self.fault
}

// Every step at which entries stand is held as it fails and let go as it goes, not a push alone: the first look at a
// log's stream, by the loop and by a direct writer, the seal of the spool, and the vault that a run waits for.
func TestRecordEveryStepThatFailsIsHeld(t *testing.T) {
	down := errors.New("evs unreachable")
	for _, test := range []struct {
		step RecordHoldStep
		run  func(session *testSessionWriter, streams *testAnswerStreams, fault error)
	}{
		{step: RecordHoldPush, run: func(session *testSessionWriter, streams *testAnswerStreams, fault error) {
			streams.down = fault != nil
			session.writer.adoptedLogs[session.logId] = false
			session.answer()
			session.clock.now = session.clock.now.Add(session.args.Settings.DepositInterval)
			_ = session.writer.pump(t.Context(), false)
		}},
		{step: RecordHoldPush, run: func(session *testSessionWriter, streams *testAnswerStreams, fault error) {
			streams.down = fault != nil
			session.writer.adoptedLogs[session.logId] = false
			record := &SidecarRecord{writer: session.writer}
			if err := record.PrepareDirectWrites(t.Context()); (err != nil) != (fault != nil) {
				t.Errorf("a direct writer's first look with the streams at %v: %v", fault, err)
			}
		}},
		{step: RecordHoldSeal, run: func(session *testSessionWriter, streams *testAnswerStreams, fault error) {
			session.writer.spool = &testHoldSpool{fault: fault}
			if err := session.writer.drainSpool(t.Context()); !errors.Is(err, fault) {
				t.Errorf("a drain whose spool answers %v: %v", fault, err)
			}
		}},
		{step: RecordHoldVault, run: func(session *testSessionWriter, streams *testAnswerStreams, fault error) {
			runId := NewId()
			session.writer.vaultFiler = func(context.Context) error { return fault }
			session.writer.wantVault(&recordSpoolDraft{RunId: &runId}, errRecordNoVault)
			session.writer.fileWantedVault(t.Context())
			session.clock.now = session.clock.now.Add(session.args.Settings.DepositInterval)
		}},
	} {
		session, streams := newTestAnswerWriter(t)
		settings := session.args.Settings
		test.run(session, streams, down)
		session.clock.now = session.clock.now.Add(settings.HoldNoticeAfter)
		holds := session.writer.holds.list(session.clock.now, settings)
		if len(holds) != 1 || holds[0].Step != test.step || !strings.Contains(holds[0].Reason, "evs unreachable") {
			t.Fatalf("as step %v fails status shows %v", test.step, holds)
		}
		test.run(session, streams, nil)
		if holds := session.writer.holds.list(session.clock.now, settings); len(holds) != 0 {
			t.Fatalf("once step %v went status shows %v", test.step, holds)
		}
	}
}

// One push that goes ends the hold, also where the next does not: that one is held from its own first failure.
func TestRecordAPushThatWentEndsTheHold(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	settings := session.args.Settings
	streams.down = true
	session.answer()
	if err := session.writer.pump(t.Context(), false); err == nil {
		t.Fatal("a push committed while evs is away")
	}
	session.clock.now = session.clock.now.Add(settings.HoldNoticeAfter)
	streams.down, streams.downAfter = false, streams.attemptCount+1
	for range settings.PushEntryCount {
		session.answer()
	}
	if err := session.writer.pump(t.Context(), false); err == nil {
		t.Fatal("the second push committed while evs is away")
	}
	if holds := session.writer.holds.list(session.clock.now, settings); len(holds) != 0 {
		t.Fatalf("a push that failed this moment is shown as held: %v", holds)
	}
}

// An approver's app asks for its member's vault while the loop waits for nothing: the ask itself wakes it.
func TestRecordAnAskForTheVaultWakesTheLoop(t *testing.T) {
	session, _ := newTestAnswerWriter(t)
	writer := session.writer
	auth := &testHoldNoVaultAuth{testRecordVaultAuth: &testRecordVaultAuth{fuzzRecordAuth: writer.auth().(*fuzzRecordAuth), memberId: Id{9}}}
	writer.bind(writer.boundStreams(), func() RecordAuthView { return auth })
	select {
	case <-writer.wake:
	default:
	}
	if !writer.askVault() {
		t.Fatal("a member with no vault has none to make")
	}
	select {
	case <-writer.wake:
	default:
		t.Fatal("the loop sleeps on while an app waits for its member's vault")
	}
}

// The words that a tab closed with are found as the next one opens its record: it has the session component check soon
// whether they may leave.
func TestRecordThatOpensOnWordsHeldBackAsksForACheck(t *testing.T) {
	logId := evsTestId("vault")
	closed, reader, _ := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordHeldBodyName(logId, 1), []byte("words")); err != nil {
		t.Fatal(err)
	}
	closed.closeRecordPinSession()
	asked := make(chan struct{})
	next := &Sidecar{
		instance: closed.instance, networkId: closed.networkId, ctx: t.Context(), done: make(chan struct{}),
		settings: DefaultSidecarSettings(), log: NewNoopLogger(), identity: closed.identity,
	}
	defer func(held func(*Sidecar)) { recordSidecarBodiesHeld = held }(recordSidecarBodiesHeld)
	recordSidecarBodiesHeld = func(sidecar *Sidecar) {
		if sidecar == next {
			close(asked)
		}
	}
	t.Cleanup(next.closeRecordPinSession)
	if _, err := next.Record(); err != nil {
		t.Fatal(err)
	}
	testAwait(t, asked, "the check of the words held back")
}
