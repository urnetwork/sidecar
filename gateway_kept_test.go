//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// GW-M12-05's kept response across restarts (DESIGN-COMPUTE §8.5's crash paragraph, R2-04): each call kept in the
// network's sealed store as its items are journaled; after a crash a call journaled whole is answered from it and a
// cut one is recorded as cut and never replayed; a planned restart waits for its calls first. The crash is the fronts'
// stand-in for a process that died: nothing more of the old fronts reaches the store, and new fronts read it.

// Restarts the fronts over the same server and stores: after a crash, the old fronts write nothing more; either way
// the old calls end and new fronts, which have read nothing yet, take their place.
func (self *testGatewayFrontWorld) restart(crash bool) {
	self.t.Helper()
	old := self.fronts
	if crash {
		old.tables.stopped.Store(true)
	}
	old.Close()
	self.fronts = newGatewayFronts(self.server, &GatewayFrontsArgs{
		Recorder: self.recorder,
		Random:   &testGatewayCounter{next: 1 << 40},
		Clock:    self.clock,
	})
	self.fronts.followWritten = old.followWritten
	self.t.Cleanup(self.fronts.Close)
}

// Waits until no call's producer runs.
func (self *testGatewayFrontWorld) awaitIdle() {
	self.t.Helper()
	guard := time.After(testGatewayWait)
	for {
		running, changed := func() (int, chan struct{}) {
			self.fronts.stateLock.Lock()
			defer self.fronts.stateLock.Unlock()
			return self.fronts.running, self.fronts.runningChanged
		}()
		if running == 0 {
			return
		}
		select {
		case <-changed:
		case <-guard:
			self.t.Fatalf("%d calls still run", running)
		}
	}
}

// The fronts' end takes each kept answer's wait with it, which would hold them and the network's Sidecar for
// KeptResponseLife more, and leaves the kept file to the next start.
func TestGatewayFrontsEndTakesItsKeptWaits(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	watched := func() *testGatewayStopClock {
		clock := &testGatewayStopClock{Clock: world.clock, life: world.fronts.settings.KeptResponseLife, stopped: make(chan struct{})}
		world.fronts.clock = clock
		return clock
	}
	restart := func(what string, clock *testGatewayStopClock) {
		t.Helper()
		world.restart(false)
		select {
		case <-clock.stopped:
		case <-time.After(testGatewayWait):
			t.Fatalf("the wait of the answer %s outlives its fronts", what)
		}
	}
	clock := watched()
	world.router.script(&testGatewayTurn{text: []string{"a whole answer"}, usage: &InferUsage{InputTokens: 9, OutputTokens: 4}})
	key := map[string]string{"Idempotency-Key": "synthetic-operation-end"}
	first := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	world.awaitIdle()
	restart("kept as it ended", clock)
	clock = watched()
	second := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	if second.Body.String() != first.Body.String() {
		t.Errorf("the next start answers otherwise:\n%s\n%s", first.Body.String(), second.Body.String())
	}
	// the next start's fronts read it back, and wait for its end anew
	restart("read back", clock)
}

// A kept answer whose life ends while a start reads the files is dropped as any other: it neither stays in the table nor
// answers a retry.
func TestKeptAnswerEndingAsItIsReadIsDropped(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	world.router.script(&testGatewayTurn{text: []string{"a whole answer"}, usage: &InferUsage{InputTokens: 9, OutputTokens: 4}})
	key := map[string]string{"Idempotency-Key": "synthetic-operation-late"}
	world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	world.awaitIdle()
	world.restart(false)
	world.fronts.clock = &testGatewayEndedClock{Clock: world.clock}
	world.fronts.tableOf(context.Background(), world.caller)
	if count := world.fronts.keptCount(); count != 0 {
		t.Errorf("%d kept answers outlive their life", count)
	}
}

// A kept answer that was written while the clock was ahead lives no longer than any other once a start finds the clock set
// back.
func TestKeptAnswerFromAClockAheadHasOneLife(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	world.router.script(&testGatewayTurn{text: []string{"a whole answer"}, usage: &InferUsage{InputTokens: 9, OutputTokens: 4}})
	key := map[string]string{"Idempotency-Key": "synthetic-operation-ahead"}
	world.clock.advance(24 * time.Hour)
	world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	world.awaitIdle()
	world.clock.advance(-24 * time.Hour)
	world.restart(false)
	world.fronts.tableOf(context.Background(), world.caller)
	if count := world.fronts.keptCount(); count != 1 {
		t.Fatalf("a start found %d kept answers", count)
	}
	dropped := make(chan struct{}, 1)
	world.fronts.tables.dropped = func() { dropped <- struct{}{} }
	world.clock.advance(world.settings.KeptResponseLife)
	select {
	case <-dropped:
	case <-time.After(testGatewayWait):
		t.Fatal("the kept answer outlives its life")
	}
}

// A start that finds the clock set back writes the end it gives the answer: the starts after it, the clock still behind the
// file's first end, give it no new life each.
func TestKeptAnswerFromAClockAheadHasOneLifeOverStarts(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	world.router.script(&testGatewayTurn{text: []string{"a whole answer"}, usage: &InferUsage{InputTokens: 9, OutputTokens: 4}})
	key := map[string]string{"Idempotency-Key": "synthetic-operation-ahead-again"}
	world.clock.advance(24 * time.Hour)
	world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	world.awaitIdle()
	world.clock.advance(-24 * time.Hour)
	world.restart(false)
	world.fronts.tableOf(context.Background(), world.caller)
	if count := world.fronts.keptCount(); count != 1 {
		t.Fatalf("the first start found %d kept answers", count)
	}
	world.clock.advance(world.settings.KeptResponseLife - time.Minute)
	world.restart(false)
	world.clock.advance(time.Minute)
	world.fronts.tableOf(context.Background(), world.caller)
	if count := world.fronts.keptCount(); count != 0 {
		t.Errorf("a second start gave %d kept answers a new life", count)
	}
}

// A caller that has the answer whole only after its entry was dropped, for a newer call say, writes no file again: the
// next start would keep and answer with what was dropped.
func TestKeptAnswerDroppedIsNotWrittenAgain(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	abandoned := testGatewayStallingTurn("left ", "behind")
	world.router.script(abandoned)
	world.serveAndLeave(world.caller, gatewayChatFront{}, testGatewayChatBody(true), nil, abandoned)
	close(abandoned.release)
	world.awaitIdle()
	table := world.fronts.tableOf(context.Background(), world.caller)
	table.stateLock.Lock()
	entries := append([]*gatewayCallEntry{}, table.entries...)
	table.stateLock.Unlock()
	store, err := table.store()
	if err != nil {
		t.Fatal(err)
	}
	keptFiles := func() int {
		t.Helper()
		listed, err := store.List(gatewayKeptPrefix)
		if err != nil {
			t.Fatal(err)
		}
		return len(listed)
	}
	if len(entries) != 1 || keptFiles() != 1 {
		t.Fatalf("%d calls and %d files kept", len(entries), keptFiles())
	}
	table.drop(entries[0])
	entries[0].followed(true)
	if count := keptFiles(); count != 0 {
		t.Errorf("%d files of a dropped answer", count)
	}
}

// A clock on which the time of each AfterFunc has come as it is set.
type testGatewayEndedClock struct {
	Clock
}

// Runs function at once, its time come.
func (self *testGatewayEndedClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	function()
	return func() bool { return false }
}

// A clock that tells when the AfterFunc of life set on it is stopped.
type testGatewayStopClock struct {
	Clock
	life    time.Duration
	stopped chan struct{}
}

// Tells when the one wait is stopped; any other is the clock's.
func (self *testGatewayStopClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	stopTimer := self.Clock.AfterFunc(timeout, function)
	if timeout != self.life {
		return stopTimer
	}
	return func() bool {
		defer close(self.stopped)
		return stopTimer()
	}
}

// After a crash, a call journaled whole is answered from its kept answer: by its Idempotency-Key, and, for a call its
// caller left before the end, by its handle and bytes; neither makes a provider call.
func TestCrashJournaledWholeAnsweredFromKept(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	world.router.script(&testGatewayTurn{reasoning: []string{"thought"}, text: []string{"a whole answer"}, usage: &InferUsage{InputTokens: 9, OutputTokens: 4}})
	key := map[string]string{"Idempotency-Key": "synthetic-operation-crash"}
	first := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	abandoned := testGatewayStallingTurn("left ", "behind")
	world.router.script(abandoned)
	chatBody := testGatewayChatBody(true)
	world.serveAndLeave(world.caller, gatewayChatFront{}, chatBody, nil, abandoned)
	close(abandoned.release)
	world.awaitIdle()

	world.restart(true)
	second := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	if second.Body.String() != first.Body.String() {
		t.Errorf("the kept answer differs:\n%s\n%s", first.Body.String(), second.Body.String())
	}
	rejoined := world.serveAs(context.Background(), world.caller, gatewayChatFront{}, chatBody, nil)
	if !strings.Contains(rejoined.Body.String(), `"content":"behind"`) || !strings.HasSuffix(rejoined.Body.String(), "data: [DONE]\n\n") {
		t.Errorf("the abandoned call's kept answer: %s", rejoined.Body.String())
	}
	if len(world.router.inferred()) != 2 {
		t.Errorf("%d provider calls", len(world.router.inferred()))
	}
	world.recorder.stateLock.Lock()
	cuts := len(world.recorder.cuts)
	world.recorder.stateLock.Unlock()
	if cuts != 0 {
		t.Errorf("%d whole calls recorded as cut", cuts)
	}
}

// A call a crash cut, its reasoning item journaled and its text not finished, is recorded as cut, its output as far as
// it was journaled, and its retry is a new call, recorded and charged as a second call; its kept part is never
// replayed.
func TestCrashCutCallRetriedAsSecondCall(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	turn := &testGatewayTurn{reasoning: []string{"thinking"}, text: []string{"partial ", "rest"}, stallAfter: 2,
		release: make(chan struct{}), stalled: make(chan struct{})}
	world.router.script(turn, &testGatewayTurn{text: []string{"the second call"}})
	done := make(chan struct{})
	go func() {
		defer close(done)
		world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
	}()
	select {
	case <-turn.stalled:
	case <-time.After(testGatewayWait):
		t.Fatal("never stalled")
	}
	guard := time.After(testGatewayWait)
	for partial := false; !partial; {
		select {
		case written := <-world.written:
			partial = strings.Contains(written, `"delta":"partial "`)
		case <-guard:
			t.Fatal("the partial text never streamed")
		}
	}
	begins, items, _ := world.recorder.snapshot()
	if len(items) != 1 {
		t.Fatalf("%d items journaled before the crash", len(items))
	}

	world.restart(true)
	retry := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
	if !strings.Contains(retry.Body.String(), "the second call") || strings.Contains(retry.Body.String(), "partial") {
		t.Errorf("the retry: %s", retry.Body.String())
	}
	if len(world.router.inferred()) != 2 {
		t.Errorf("%d provider calls", len(world.router.inferred()))
	}
	world.recorder.stateLock.Lock()
	cuts := world.recorder.cuts
	world.recorder.stateLock.Unlock()
	if len(cuts) != 1 || cuts[0].ResponseId != begins[0].ResponseId || len(cuts[0].NodeIds) != 1 || cuts[0].Binding == nil ||
		cuts[0].Binding.RunId != world.binder.runId {
		t.Errorf("the cut: %+v", cuts)
	}
	if again, _, _ := world.recorder.snapshot(); len(again) != 2 {
		t.Errorf("the retry was not recorded as a second call: %d begins", len(again))
	}
	close(turn.release)
	<-done
}

// A planned restart refuses new calls and waits for those in flight, which end whole; after it, the call's
// Idempotency-Key retry is answered from its kept answer, charged once.
func TestPlannedRestartWaitsForCalls(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	turn := testGatewayStallingTurn("held ", "through the restart")
	world.router.script(turn)
	key := map[string]string{"Idempotency-Key": "synthetic-operation-planned"}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		first <- world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	}()
	select {
	case <-turn.stalled:
	case <-time.After(testGatewayWait):
		t.Fatal("never stalled")
	}
	drained := make(chan int, 1)
	go func() {
		drained <- world.fronts.Drain(context.Background())
	}()
	world.clock.awaitArmed(t, world.settings.PlannedRestartWait)
	if refused := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(false), nil); refused.Code != http.StatusServiceUnavailable {
		t.Errorf("a new call while draining: %d", refused.Code)
	}
	close(turn.release)
	select {
	case running := <-drained:
		if running != 0 {
			t.Fatalf("%d calls still ran", running)
		}
	case <-time.After(testGatewayWait):
		t.Fatal("the drain never ended")
	}
	answer := <-first
	world.restart(false)
	again := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	if again.Body.String() != answer.Body.String() || len(world.router.inferred()) != 1 {
		t.Errorf("after the restart: %d calls\n%s\n%s", len(world.router.inferred()), answer.Body.String(), again.Body.String())
	}
}

// A planned restart has one wait: a second drain, the server's close among them, waits what is left of the first's, and
// none once the first was ended early, as a second interrupt ends it, though a call still runs.
func TestPlannedRestartWaitsOnce(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	turn := testGatewayStallingTurn("held ", "past the restart")
	world.router.script(turn)
	done := make(chan struct{})
	go func() {
		defer close(done)
		world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
	}()
	select {
	case <-turn.stalled:
	case <-time.After(testGatewayWait):
		t.Fatal("never stalled")
	}
	ctx, interrupt := context.WithCancel(context.Background())
	drained := make(chan int, 2)
	drain := func(ctx context.Context) {
		drained <- world.fronts.Drain(ctx)
	}
	await := func(what string) {
		t.Helper()
		select {
		case running := <-drained:
			if running != 1 {
				t.Fatalf("%s: %d calls still ran", what, running)
			}
		case <-time.After(testGatewayWait):
			t.Fatalf("%s never ended", what)
		}
	}
	go drain(ctx)
	world.clock.awaitArmed(t, world.settings.PlannedRestartWait)
	world.clock.advance(time.Minute)
	go drain(context.Background())
	world.clock.awaitArmed(t, world.settings.PlannedRestartWait-time.Minute)
	interrupt()
	await("the interrupted drain")
	go drain(context.Background())
	await("a drain after the interrupt")
	world.clock.advance(world.settings.PlannedRestartWait - time.Minute)
	await("the second drain")
	close(turn.release)
	<-done
}

// The kept file holds the answer only while it fits KeptResponseByteCount: past it the call is not joined, its retry a
// new call, while a crash still finds it.
func TestKeptAnswerPastItsBoundNotJoined(t *testing.T) {
	world := newTestGatewayFrontWorld(t, func(settings *GatewaySettings) {
		settings.KeptResponseByteCount = 512
	})
	world.router.script(&testGatewayTurn{text: []string{strings.Repeat("long ", 200)}}, &testGatewayTurn{text: []string{"new"}})
	key := map[string]string{"Idempotency-Key": "synthetic-operation-long"}
	world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	again := world.serveAs(context.Background(), world.caller, gatewayResponsesFront{}, testGatewayCodexBody(true), key)
	if len(world.router.inferred()) != 2 || !strings.Contains(again.Body.String(), "new") {
		t.Errorf("an answer past its bound was joined: %s", again.Body.String())
	}
}
