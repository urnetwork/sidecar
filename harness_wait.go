//go:build !ios_extension && !sidecar_http

// The wait helper (DESIGN-COMPUTE §34.5, D-PAR-1, R-PAR-1, R-PAR-6): every wait in the Harness goes through
// Harness.Wait, which names its row in Appendix K (harness_wait_register.go), its cause, what it waits on and what it
// holds; emits wait as it starts and as it ends (§7.6); counts its time to its cause for the run's meter (§34.12); and
// at its deadline runs its row's default.
//
//   - Fail closed: a wait naming no row of the register, or a cause other than its row's, is refused before it waits,
//     so a wait no one listed never runs unseen (R-PAR-8).
//   - Holds the least it can: only its caller, the call, agent or run it names. It takes no lock of the Harness's
//     while it waits, and never waits on the apps' UI thread (§34.11).
//   - A wait whose ready channel is already closed is no wait: it returns at once and emits nothing.
//   - The meter keeps each run's totals by cause and its waits now open, for HarnessSettings.WaitRunCount runs, the
//     run first seen evicted first once no wait of it is open.
//
// The vet analyzer in check/ (harness_waits_test.go) flags a blocking receive, a sleep or a condition wait in the
// Harness's files outside Wait, each allowed exception named with its reason (INTEGRATION.md's PAR-14).
//
// Safe for concurrent use.

//go:generate env SIDECAR_REGENERATE_WAIT_REGISTER=1 go test -run ^TestHarnessWaitRegisterIsCurrent$ .

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// HarnessEventWait is §7.6's wait: a wait's start and end.
const HarnessEventWait HarnessEventType = "wait"

// What a wait waits on (§34.5's table).
type HarnessWaitCause string

// §34.5's causes. A row of cause outside holds the build, not a run, and no code names it.
const (
	HarnessWaitPerson   HarnessWaitCause = "person"
	HarnessWaitApproval HarnessWaitCause = "approval"
	HarnessWaitJob      HarnessWaitCause = "job"
	HarnessWaitAgent    HarnessWaitCause = "agent"
	HarnessWaitProvider HarnessWaitCause = "provider"
	HarnessWaitStore    HarnessWaitCause = "store"
	HarnessWaitSession  HarnessWaitCause = "session"
	HarnessWaitDevice   HarnessWaitCause = "device"
	HarnessWaitKey      HarnessWaitCause = "key"
	HarnessWaitHost     HarnessWaitCause = "host"
)

// The least a wait holds (§34.5).
type HarnessWaitHolds string

// What a wait may hold: a call where it can, else the agent, else the run; a session only where its row says so.
const (
	HarnessWaitHoldsCall    HarnessWaitHolds = "call"
	HarnessWaitHoldsAgent   HarnessWaitHolds = "agent"
	HarnessWaitHoldsRun     HarnessWaitHolds = "run"
	HarnessWaitHoldsSession HarnessWaitHolds = "session"
)

// How a wait ended (§7.6).
type HarnessWaitEnd string

// A wait ends done, at its deadline, or canceled.
const (
	HarnessWaitDone     HarnessWaitEnd = "done"
	HarnessWaitDeadline HarnessWaitEnd = "deadline"
	HarnessWaitCanceled HarnessWaitEnd = "canceled"
)

// A wait event's phases.
const (
	HarnessWaitPhaseStart = "start"
	HarnessWaitPhaseEnd   = "end"
)

var (
	// The wait names no row of Appendix K, a cause other than its row's, nothing it holds, or no agent.
	ErrHarnessWaitInvalid = errors.New("the wait names no row of the waits register")
	// The wait reached its deadline and had no default to run.
	ErrHarnessWaitDeadline = errors.New("the wait reached its deadline")
	// The run's own limit ended the wait before its deadline (§35.6). It is an ErrHarnessWaitDeadline too, but says
	// nothing of what was waited on, which still had time to answer.
	errHarnessWaitRunLimit = fmt.Errorf("%w: its run is at its limit", ErrHarnessWaitDeadline)
)

// One wait, as §34.5 has it.
type HarnessWait struct {
	// Its row in Appendix K: "K-12".
	Row string
	// Its row's cause.
	Cause HarnessWaitCause
	// What it waits on, in words, with its ids: "your approval to push to ur://acme/core".
	On string
	// The least it holds.
	Holds HarnessWaitHolds
	// Zero only where its row says why there is none, or where its row's deadline is another event's end, which
	// ready stands for.
	Deadline time.Time
	// What happens at the deadline, in words, for the event and the run's card; empty takes its row's.
	Default string
	// The run and agent whose work it holds; the call's id where it holds a call.
	RunId   Id
	AgentId Id
	CallId  string

	// When an external session has no local readiness channel, the
	// next observation still belongs to this one wait and deadline.
	sessionPoll *harnessSessionPoll
	// The run's own time limit doesn't end it: whoever sets this moves the limit once the wait is over
	// (resumeDeadline).
	pausesRun bool
	// Asked each time ready closes, before the wait begins too, on the waiting goroutine. The channel it
	// answers goes on with this same wait, and nil ends it. A queue that
	// wakes every waiter thus shows each of them one wait, not one per wake.
	again func() <-chan struct{}
	// Made by work that is itself waited for: that wait's time holds this one's, so the meter counts it there alone.
	within bool
	// Called once the wait stands, its start told and its deadline set: it starts
	// the work the wait is for, so the start is never told after the end.
	begin func()
}

// One row of Appendix K as the code holds it (harness_wait_register.go, written from DESIGN-COMPUTE.md by go generate).
type harnessWaitRow struct {
	row   string
	cause HarnessWaitCause
	// its cells as the design writes them: the wait, what it holds, its deadline and what happens then
	wait       string
	holds      string
	deadline   string
	atDeadline string
	// whether its deadline is "none: <why>"
	none bool
}

// A wait as the wait event and the run's card show it.
type HarnessWaitRecord struct {
	// The Harness's id for the wait, which its start and end share.
	Id       uint64           `json:"id"`
	Phase    string           `json:"phase"`
	Row      string           `json:"row"`
	Cause    HarnessWaitCause `json:"cause"`
	On       string           `json:"on"`
	Holds    HarnessWaitHolds `json:"holds"`
	Deadline time.Time        `json:"deadline,omitzero"`
	Default  string           `json:"default,omitempty"`
	RunId    Id               `json:"run"`
	CallId   string           `json:"call,omitempty"`
	Started  time.Time        `json:"started"`
	// At its end: how it ended and how long it took.
	Ended      HarnessWaitEnd `json:"ended,omitempty"`
	DurationMs int64          `json:"duration_ms"`
	// See HarnessWait.
	within bool
}

// A run's waits for its meter and card (§34.12): its time waiting so far by cause, closed waits only, and the waits
// open now.
type HarnessRunWaits struct {
	RunId   Id
	ByCause map[HarnessWaitCause]time.Duration
	Open    []*HarnessWaitRecord
}

// The run's time waiting so far, summed across closed waits.
func (self *HarnessRunWaits) Total() time.Duration {
	var total time.Duration
	for _, duration := range self.ByCause {
		total += duration
	}
	return total
}

// Builds a wait event from its record.
func NewHarnessWaitEvent(record *HarnessWaitRecord) *HarnessEvent {
	event := NewHarnessEvent(HarnessEventWait)
	event.fields.set("wait", record)
	return event
}

// The wait a wait event carries, nil where the event is no wait event or its record does not read.
func (self *HarnessEvent) Wait() *HarnessWaitRecord {
	record := &HarnessWaitRecord{}
	if self.Type != HarnessEventWait || !self.Decode("wait", record) || record.Row == "" ||
		(record.Phase != HarnessWaitPhaseStart && record.Phase != HarnessWaitPhaseEnd) {
		return nil
	}
	return record
}

// Registers the wait event with its terminal rendering.
func init() {
	RegisterHarnessEventType(HarnessEventWait, renderHarnessWait)
}

// A wait's start as one line naming what it waits on and until when; its end only past a second, with how long. Its row,
// its cause and its row's default are the register's own words, for the event and the reader of the design alone.
func renderHarnessWait(event *HarnessEvent) ([]string, error) {
	record := event.Wait()
	if record == nil {
		return nil, ErrHarnessEventInvalid
	}
	if record.Phase == HarnessWaitPhaseStart {
		line := "Waiting on " + record.On
		if !record.Deadline.IsZero() {
			layout := "3:04 pm"
			if 24*time.Hour <= record.Deadline.Sub(record.Started) {
				layout = "Jan 2, 3:04 pm"
			}
			line += " until " + record.Deadline.Local().Format(layout)
		}
		return []string{line}, nil
	}
	if record.DurationMs < time.Second.Milliseconds() {
		return nil, nil
	}
	took := (time.Duration(record.DurationMs) * time.Millisecond).Round(time.Second)
	switch record.Ended {
	case HarnessWaitDeadline:
		return []string{fmt.Sprintf("Waited %s on %s, and its time ran out", took, record.On)}, nil
	case HarnessWaitCanceled:
		return []string{fmt.Sprintf("Stopped waiting on %s after %s", record.On, took)}, nil
	}
	return []string{fmt.Sprintf("Waited %s on %s", took, record.On)}, nil
}

// One run's totals and open waits.
type harnessRunWaitMeter struct {
	byCause map[HarnessWaitCause]time.Duration
	open    map[uint64]*HarnessWaitRecord
}

// Every run's waits the Harness keeps, for the meter and the card.
type harnessWaitMeter struct {
	stateLock sync.Mutex
	nextId    uint64
	runs      map[Id]*harnessRunWaitMeter
	// runs in the order first seen, for eviction
	order []Id
}

// An empty meter.
func newHarnessWaitMeter() *harnessWaitMeter {
	return &harnessWaitMeter{runs: map[Id]*harnessRunWaitMeter{}}
}

// Opens record's wait under a new id, evicting the oldest runs with no wait open past runCount.
func (self *harnessWaitMeter) open(record *HarnessWaitRecord, runCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextId += 1
	record.Id = self.nextId
	run := self.runs[record.RunId]
	if run == nil {
		run = &harnessRunWaitMeter{byCause: map[HarnessWaitCause]time.Duration{}, open: map[uint64]*HarnessWaitRecord{}}
		self.runs[record.RunId] = run
		self.order = append(self.order, record.RunId)
	}
	copied := *record
	run.open[record.Id] = &copied
	self.trim(runCount)
}

// Drop only runs with no open waits. If more than runCount runs are
// concurrently waiting, the next completion can make a run eligible.
func (self *harnessWaitMeter) trim(runCount int) {
	for i := 0; max(runCount, 1) < len(self.order) && i < len(self.order); {
		runId := self.order[i]
		if len(self.runs[runId].open) > 0 {
			i++
			continue
		}
		delete(self.runs, runId)
		self.order = slices.Delete(self.order, i, i+1)
	}
}

// Closes record's wait, counting its time to its cause.
func (self *harnessWaitMeter) close(record *HarnessWaitRecord, elapsed time.Duration, runCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[record.RunId]
	if run == nil {
		return
	}
	delete(run.open, record.Id)
	run.byCause[record.Cause] += elapsed
	self.trim(runCount)
}

// A copy of runId's waits.
func (self *harnessWaitMeter) of(runId Id) *HarnessRunWaits {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	waits := &HarnessRunWaits{RunId: runId, ByCause: map[HarnessWaitCause]time.Duration{}}
	run := self.runs[runId]
	if run == nil {
		return waits
	}
	for cause, duration := range run.byCause {
		waits.ByCause[cause] = duration
	}
	for _, record := range run.open {
		copied := *record
		waits.Open = append(waits.Open, &copied)
	}
	slices.SortFunc(waits.Open, func(a *HarnessWaitRecord, b *HarnessWaitRecord) int {
		return cmp.Compare(a.Id, b.Id)
	})
	return waits
}

// The run's waits: its time waiting so far by cause and the waits open now (§34.12's meter and card).
func (self *Harness) RunWaits(runId Id) *HarnessRunWaits {
	return self.waits.of(runId)
}

// Some deadlines are events. A clock cannot predict a response's end, the
// earlier holder's release, the local fsync, a fetch, the store's return within the run, or the next free agent slot.
func (self harnessWaitRow) eventDeadline() bool {
	switch self.row {
	case "K-3", "K-6", "K-19", "K-20", "K-23", "K-25", "K-26", "K-28", "K-33", "K-42", "K-61", "K-91", "K-92", "K-93", "K-94", "K-97":
		return true
	}
	return false
}

// Refuse a wait that would suspend more work than the row permits. A row not named here holds a call alone, the least a
// wait can.
func (self harnessWaitRow) allows(holds HarnessWaitHolds) bool {
	switch self.row {
	case "K-1":
		return holds == HarnessWaitHoldsAgent || holds == HarnessWaitHoldsCall
	case "K-13", "K-16", "K-38", "K-39", "K-47", "K-84", "K-85", "K-96", "K-137":
		return holds == HarnessWaitHoldsRun
	case "K-5", "K-24", "K-6", "K-7", "K-8", "K-11", "K-17", "K-18", "K-25", "K-32", "K-33", "K-90", "K-92", "K-124":
		return holds == HarnessWaitHoldsAgent
	case "K-49", "K-50", "K-103":
		return holds == HarnessWaitHoldsSession
	case "K-40", "K-55", "K-89", "K-97", "K-98":
		return holds == HarnessWaitHoldsAgent || holds == HarnessWaitHoldsCall
	case "K-86":
		return holds == HarnessWaitHoldsRun || holds == HarnessWaitHoldsCall
	case "K-93":
		return holds == HarnessWaitHoldsRun || holds == HarnessWaitHoldsAgent
	case "K-95":
		return holds == HarnessWaitHoldsRun || holds == HarnessWaitHoldsAgent || holds == HarnessWaitHoldsCall
	}
	return holds == HarnessWaitHoldsCall
}

// Checks w against its row, filling its default from the row where it names none.
func harnessWaitChecked(w *HarnessWait, observed bool) (*HarnessWait, error) {
	if w == nil {
		return nil, ErrHarnessWaitInvalid
	}
	row, ok := harnessWaitRegister[w.Row]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrHarnessWaitInvalid, w.Row)
	}
	if w.Cause != row.cause {
		return nil, fmt.Errorf("%w: %s is a wait of cause %s, not %s", ErrHarnessWaitInvalid, w.Row, row.cause, w.Cause)
	}
	if !row.allows(w.Holds) {
		return nil, fmt.Errorf("%w: %s holds %q", ErrHarnessWaitInvalid, w.Row, w.Holds)
	}
	if observed && w.Deadline.IsZero() && !row.none && !row.eventDeadline() {
		return nil, fmt.Errorf("%w: %s requires a deadline", ErrHarnessWaitInvalid, w.Row)
	}
	if (observed && (w.AgentId == (Id{}) || w.RunId == (Id{}))) || strings.TrimSpace(w.On) == "" {
		return nil, fmt.Errorf("%w: %s names no run, no agent or nothing it waits on", ErrHarnessWaitInvalid, w.Row)
	}
	if w.Default != "" && w.Default != row.atDeadline {
		return nil, fmt.Errorf("%w: %s has another default", ErrHarnessWaitInvalid, w.Row)
	}
	checked := *w
	checked.Default = row.atDeadline
	return &checked, nil
}

// Waits for ready, holding only its caller, as the file header says: nil once ready, ctx's error where ctx ends first,
// and at w.Deadline atDeadline's answer, its row's default having run, or ErrHarnessWaitDeadline where atDeadline is
// nil. Refused with ErrHarnessWaitInvalid, before any wait, where w names no row of the register or not its cause.
func (self *Harness) Wait(ctx context.Context, w *HarnessWait, ready <-chan struct{}, atDeadline func() error) error {
	checked, err := harnessWaitChecked(w, self.waits != nil)
	if err != nil {
		return err
	}
	select {
	case <-ready:
		// what it watches changed before it began, which ends it no more than a change during it does
		var next <-chan struct{}
		if checked.again != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			next = checked.again()
		}
		if next == nil {
			return nil
		}
		ready = next
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	started := self.clock.Now()
	record := &HarnessWaitRecord{Phase: HarnessWaitPhaseStart, Row: checked.Row, Cause: checked.Cause, On: checked.On,
		Holds: checked.Holds, Deadline: checked.Deadline, Default: checked.Default, RunId: checked.RunId,
		CallId: checked.CallId, Started: started, within: checked.within}
	// Keep this exact entry through close, even if its agent is retired.
	var activity *agentWorkActivity
	// A run limit interrupts a session refresh or cache renewal. The
	// row's own deadline still returns its registered progress default.
	observe, interrupt := ctx, func(error) {}
	if checked.sessionPoll != nil || checked.RunId != (Id{}) && checked.AgentId != (Id{}) {
		observe, interrupt = context.WithCancelCause(ctx)
		defer interrupt(nil)
	}
	var limit <-chan struct{}
	var timer *harnessTimedAction
	// Standalone gate and dialog callers have a clock but no agent subscriber.
	if self.waits != nil {
		self.waits.open(record, self.settings.WaitRunCount)
		if agent, ok := self.agentOf(checked.AgentId); ok && agent.run.Id() == checked.RunId {
			activity = &agent.workEntryAgent().workActivity
			activity.openParallelWait(record)
			limit, timer = agent.waitLimit(ctx, checked, interrupt)
		}
		self.emitWait(checked.AgentId, record)
	}

	var deadline <-chan struct{}
	stop := func() bool { return false }
	if !checked.Deadline.IsZero() {
		fired := make(chan struct{})
		stop = ClockAfterFuncAt(self.clock, checked.Deadline, func() {
			close(fired)
			interrupt(nil)
		})
		deadline = fired
	}
	ended, answer := HarnessWaitDone, error(nil)
	finishCache := self.renewWhileWaiting(observe, checked)
	if checked.begin != nil {
		checked.begin()
	}
	// A session check can observe a still-open request. Keep the
	// original timer and meter entry while waiting for its next pass.
	for {
		var refresh <-chan struct{}
		stopRefresh := func() bool { return false }
		if poll := checked.sessionPoll; poll != nil && poll.next.Before(checked.Deadline) {
			tick := make(chan struct{})
			stopRefresh = ClockAfterFuncAt(self.clock, poll.next, func() { close(tick) })
			refresh = tick
		}
		select {
		case <-ready:
			if checked.again != nil {
				if ctx.Err() != nil {
					// a change alone doesn't say that what it watches is over
					ended, answer = HarnessWaitCanceled, ctx.Err()
					break
				}
				if next := checked.again(); next != nil {
					ready = next
					stopRefresh()
					continue
				}
			}
		case <-ctx.Done():
			ended, answer = HarnessWaitCanceled, ctx.Err()
		case <-deadline:
			ended = HarnessWaitDeadline
		case <-limit:
			ended, answer = HarnessWaitDeadline, errHarnessWaitRunLimit
		case <-refresh:
			if ctx.Err() != nil {
				ended, answer = HarnessWaitCanceled, ctx.Err()
				break
			}
			if context.Cause(observe) == errHarnessWaitRunLimit {
				ended, answer = HarnessWaitDeadline, errHarnessWaitRunLimit
				break
			}
			if observe.Err() != nil || !self.clock.Now().Before(checked.Deadline) {
				ended = HarnessWaitDeadline
				break
			}
			poll := checked.sessionPoll
			delay, err := poll.read(observe)
			switch {
			case ctx.Err() != nil:
				ended, answer = HarnessWaitCanceled, ctx.Err()
			case context.Cause(observe) == errHarnessWaitRunLimit:
				ended, answer = HarnessWaitDeadline, errHarnessWaitRunLimit
			case !self.clock.Now().Before(checked.Deadline):
				ended = HarnessWaitDeadline
			case err != nil:
				ended, answer = HarnessWaitCanceled, err
			case delay > 0:
				stopRefresh()
				poll.next = self.clock.Now().Add(delay)
				continue
			}
		}
		stopRefresh()
		break
	}
	stop()
	timer.close()
	if finishCache != nil {
		finishCache(ended == HarnessWaitDone && observe.Err() == nil)
	}

	end := *record
	end.Phase = HarnessWaitPhaseEnd
	end.Ended = ended
	elapsed := max(self.clock.Now().Sub(started), 0)
	end.DurationMs = elapsed.Milliseconds()
	if end.within {
		elapsed = 0
	}
	if self.waits != nil {
		self.waits.close(&end, elapsed, self.settings.WaitRunCount)
		if activity != nil {
			activity.closeParallelWait(&end, elapsed, self.settings.longWaitThreshold())
		}
		self.emitWait(checked.AgentId, &end)
	}
	if ended == HarnessWaitDeadline {
		if answer != nil {
			return answer
		}
		if atDeadline == nil {
			return fmt.Errorf("%w: %s", ErrHarnessWaitDeadline, checked.On)
		}
		return atDeadline()
	}
	return answer
}

// Emits a wait event as agentId's; one that does not emit is logged, never fatal to the wait.
func (self *Harness) emitWait(agentId Id, record *HarnessWaitRecord) {
	if _, err := self.publishEvent(agentId, NewHarnessWaitEvent(record), nil); err != nil && !errors.Is(err, ErrHarnessAgentClosed) {
		self.log.Warningf("[harness]a wait event did not emit: %v", err)
	}
}
