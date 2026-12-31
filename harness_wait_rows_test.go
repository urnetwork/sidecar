//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Rows of Appendix K whose waits stand outside the Harness's loop (PAR-14): a run's call shows them on its run, and
// what nothing sits in says what it waits for on the person's surface.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Runs wait as a tool's call of a run, ends it at its deadline, and answers the row the run showed and wait's error.
func testCallWait(t *testing.T, row string, length time.Duration, wait func(ctx context.Context, clock Clock) error) (*HarnessWaitRecord, error) {
	t.Helper()
	var clock Clock
	var waitErr error
	tools := map[string]*HarnessToolSpec{
		"read": harnessLoopTool("read", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			waitErr = wait(ctx, clock)
			return &HarnessToolResult{Text: "waited", Trust: HarnessToolTrusted}, nil
		}),
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	clock = world.clock
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "read", `{"path":"a"}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "read it")
	ofCall := func(events []*HarnessEvent, phase string) *HarnessWaitRecord {
		for _, event := range events {
			if record := event.Wait(); record != nil && record.Phase == phase && record.CallId == "first" && record.Row == row {
				return record
			}
		}
		return nil
	}
	// the call's wait has its deadline once its start is told
	for ofCall(log.until(t, HarnessEventWait), HarnessWaitPhaseStart) == nil {
	}
	world.clock.Advance(length)
	return ofCall(log.until(t, HarnessEventAgentSettled), HarnessWaitPhaseEnd), waitErr
}

// A device's part that waits in a run's call shows the wait on that run by its row, and its own default runs at the
// deadline: a calendar's settling read goes on, a rate limit's pause ends, and an enclave's start stays pending.
func TestHarnessWaitRowsOfACall(t *testing.T) {
	// shorter than a call runs before it becomes a job (K-21)
	pause := DefaultHarnessSettings().JobForegroundLimit / 2
	for row, test := range map[string]struct {
		wait func(ctx context.Context, clock Clock) error
		err  error
	}{
		"K-70": {wait: func(ctx context.Context, clock Clock) error {
			if !(&CalendarComponent{clock: clock}).waitUntil(ctx, clock.Now().Add(pause)) {
				return errors.New("the read never comes")
			}
			return nil
		}},
		"K-67": {wait: func(ctx context.Context, clock Clock) error {
			return (&webSearchRun{client: &WebSearchClient{clock: clock}}).wait(ctx, pause)
		}},
		"K-44": {wait: func(ctx context.Context, clock Clock) error {
			attempt := &enclaveAttempt{host: &EnclaveProvisioner{device: &Sidecar{clock: clock}}}
			return attempt.awaitStep(ctx, "the enclave's report", pause, func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			})
		}, err: ErrEnclaveLaunchPending},
	} {
		func() {
			defer nameTestCase(t, row)()
			record, err := testCallWait(t, row, pause, test.wait)
			if record == nil || record.Ended != HarnessWaitDeadline {
				t.Fatalf("the run showed %+v", record)
			}
			if !errors.Is(err, test.err) {
				t.Fatalf("at the deadline %v, want %v", err, test.err)
			}
		}()
	}
}

// An import whose snapshot never comes back.
type testStuckImport struct {
	clock    Clock
	restores chan struct{}
	stops    int
}

// A month with nothing spent.
func (self *testStuckImport) ImportCharges(ctx context.Context, enclave Id, snapshot ProgramSha256) (*ProgramImportCharges, error) {
	return &ProgramImportCharges{MemberId: testConfigId("member"), ProgramId: testConfigId("program"), BillingAgentId: testConfigId("agent"),
		EnclaveId: enclave, Snapshot: snapshot, Period: self.clock.Now().UTC().Format("2006-01"), RunningNanoUsd: new(uint64), ModelNanoUsd: new(uint64)}, nil
}

// A tier with room for an import.
func (self *testStuckImport) Capacity(ctx context.Context, id Id) (*ProgramImportCapacity, error) {
	return &ProgramImportCapacity{Tier: "pro"}, nil
}

// Approved at once.
func (self *testStuckImport) ApproveWake(ctx context.Context, id Id) error { return nil }

// Started at once.
func (self *testStuckImport) Start(ctx context.Context, id Id) error { return nil }

// Tells of the restore, and never finishes it.
func (self *testStuckImport) Restore(ctx context.Context, id Id, expected ProgramSha256) (ProgramSha256, error) {
	close(self.restores)
	<-ctx.Done()
	return ProgramSha256{}, ctx.Err()
}

// Counts the stop.
func (self *testStuckImport) Stop(ctx context.Context, id Id) error {
	self.stops += 1
	return nil
}

// A stopped import that does not come back in time sends no message, its incarnation stopped, and can be woken again
// (K-123).
func TestHarnessWaitRowsOfAnImportsWake(t *testing.T) {
	clock := newHarnessTestClock()
	runtime := &testStuckImport{clock: clock, restores: make(chan struct{})}
	session := &ProgramImportSession{id: testConfigId("import"), approved: 1_000_000_000, runtime: runtime, clock: clock, limits: DefaultEnclaveTierLimits(),
		snapshot: ProgramSha256{1}, idle: time.Hour, wakeTimeout: 20 * time.Minute, phase: "stopped"}
	done := make(chan error, 1)
	go func() { done <- session.Begin(t.Context(), true) }()
	<-runtime.restores
	if phase := session.Phase(); phase != "waking" {
		t.Fatalf("while it wakes it reads %q", phase)
	}
	clock.Advance(20 * time.Minute)
	if err := <-done; !errors.Is(err, ErrHarnessWaitDeadline) || !errors.Is(err, ErrProgramImportChanged) {
		t.Fatalf("at the deadline %v", err)
	}
	if phase := session.Phase(); phase != "stopped" || runtime.stops != 1 {
		t.Fatalf("it reads %q after %d stops", phase, runtime.stops)
	}
}

// A connected harness's card says what its run waits for that nobody here can end, and nothing once it ended (K-36,
// K-37, K-39).
func TestHarnessWaitRowsOfAConnectedCard(t *testing.T) {
	sent := time.UnixMilli(1_700_000_000_000)
	card := &attachedCard{Device: "dana-laptop", SentMs: sent.UnixMilli(), State: "waiting"}
	if waits := card.waitsOn(sent.Add(59*time.Second), time.Minute); waits != "" {
		t.Fatalf("within the minute it waits for %q", waits)
	}
	if waits := card.waitsOn(sent.Add(time.Minute), time.Minute); waits != "dana-laptop, which is away" {
		t.Fatalf("after the minute it waits for %q", waits)
	}
	card.Acknowledged, card.AfterTurn = true, true
	if waits := card.waitsOn(sent.Add(time.Hour), time.Minute); waits != "the session's next turn" {
		t.Fatalf("an idle session's run waits for %q", waits)
	}
	card.Prompt = &attachedPrompt{}
	if waits := card.waitsOn(sent.Add(time.Hour), time.Minute); waits != "an answer at dana-laptop" {
		t.Fatalf("a prompt at the terminal waits for %q", waits)
	}
	card.State = "finished"
	if waits := card.waitsOn(sent.Add(time.Hour), time.Minute); waits != "" {
		t.Fatalf("a finished run waits for %q", waits)
	}
}

// A lost enclave's card holds the waits of its loss since it was last seen, and one that is only quiet holds none (K-45,
// K-47).
func TestHarnessWaitRowsOfALostEnclave(t *testing.T) {
	seen := time.UnixMilli(1_700_000_000_000)
	rowsOf := func(card *EnclaveKeeperCard, facts *EnclaveKeeperObservation) []string {
		if err := card.holdLost(facts); err != nil {
			t.Fatal(err)
		}
		rows := []string{}
		for _, held := range card.Waits {
			if !held.Started.Equal(seen) || held.On == "" {
				t.Errorf("held as %+v", held)
			}
			rows = append(rows, held.Row)
		}
		return rows
	}
	lost := &EnclaveKeeperObservation{ProviderLost: true, LastSeen: seen}
	if rows := rowsOf(&EnclaveKeeperCard{AskPerson: true}, lost); !slices.Equal(rows, []string{"K-45", "K-47"}) {
		t.Errorf("a loss only a person can mend holds %v", rows)
	}
	if rows := rowsOf(&EnclaveKeeperCard{Restart: true}, lost); !slices.Equal(rows, []string{"K-47"}) {
		t.Errorf("a loss this device mends holds %v", rows)
	}
	if rows := rowsOf(&EnclaveKeeperCard{Indexer: true, Restart: true}, lost); len(rows) != 0 {
		t.Errorf("an indexer, which has no runs, holds %v", rows)
	}
	// only a person can start these again too, but nobody reported them lost
	for _, state := range []protocol.EnclaveState{protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_STOPPED} {
		world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
		world.facts.View.State, world.facts.LastSeen, world.facts.Revoked, world.facts.PinnedHost = state, seen, true, false
		if state == protocol.EnclaveState_ENCLAVE_STATE_STOPPED {
			world.facts.Stop, world.facts.BalanceReady = EnclaveStopRecord{Cause: EnclaveStopBalance}, true
		}
		card, err := world.keeper.Card(t.Context(), world.enclaveId)
		if err != nil || len(card.Waits) != 0 || card.AskPerson != (state == protocol.EnclaveState_ENCLAVE_STATE_STOPPED) {
			t.Errorf("an enclave in state %s that nobody reported lost: %+v, %v", state, card, err)
		}
	}
}

// The tool's result says that a message to an external harness waits for its next turn, and says nothing of the sort of
// ur's own agents (K-34).
func TestHarnessWaitRowsOfASentMessage(t *testing.T) {
	sent := &AgentSendToolResult{Kind: "ask", Seq: 1, Thread: "t", To: "fixer", RecipientState: "idle", Waits: "its harness's next turn"}
	if text := sent.text(); text != "Sent, ask 1 of thread t, to fixer. fixer is idle. The message waits for its harness's next turn." {
		t.Fatalf("told %q", text)
	}
	sent.Waits = ""
	if text := sent.text(); text != "Sent, ask 1 of thread t, to fixer. fixer is idle." {
		t.Fatalf("told %q", text)
	}
}

// What a surface or a log says of a held wait names a row the register has with that row's cause: any other says
// nothing.
func TestHarnessWaitRowsHeldOnlyAsListed(t *testing.T) {
	wait := &HarnessWait{Row: "K-31", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall, On: "your release of this version"}
	if on := heldWaitOn(wait, time.Time{}); on != wait.On {
		t.Fatalf("said %q", on)
	}
	wait.Row = "K-0"
	if on := heldWaitOn(wait, time.Time{}); on != "" {
		t.Fatalf("an unlisted wait said %q", on)
	}
}
