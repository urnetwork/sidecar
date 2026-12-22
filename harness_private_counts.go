//go:build !ios_extension && !sidecar_http

// How what a run meets of its person's secrets reaches its Coverage and its card (DESIGN-COMPUTE §37.22;
// record_run_private.go has the counts):
//
//	fills       counted where the one request that carries them leaves (fetch_tool.go), and never for one that did not
//	inputs      counted from the human_input events the run's views are told, so the record and the screens agree
//	logs        the last look at a call that was given a private value, before its result reaches the model, a view or
//	            the record: the tool itself takes the value out, so a value found here is a fault, taken out and counted
//	an answer   a value the person decides once the run is idle has its coverage written again, since no later idle
//	            may come
//
// The look is only at calls that were given a value, whose tools take the same values out of the same text already. An
// agent that guesses at a value learns nothing more from it, and no agent is shown the counts.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// A run store that counts what a run met of the person's secrets: the network's own. A test's may count nothing.
type harnessPrivateCounter interface {
	CountPrivate(ctx context.Context, runId Id, count func(tally *RunPrivateTally)) error
}

var _ harnessPrivateCounter = (*RunStore)(nil)
var _ harnessPrivateCounter = (*harnessSidecarRuns)(nil)

// The run's counts, nil where it met nothing or has no file here.
func (self *Sidecar) RunPrivateCounts(runId Id) *RunPrivateCounts {
	runs, err := self.Runs()
	if err != nil {
		return nil
	}
	run, err := runs.Get(runId)
	if err != nil {
		return nil
	}
	return newRunPrivateCounts(run, self.activeRedactions())
}

// Counts something in the run's tally. A run with no file here, as another device's, counts nothing.
func (self *Sidecar) countPrivate(ctx context.Context, runId Id, count func(tally *RunPrivateTally)) {
	runs, err := self.Runs()
	if err == nil {
		err = runs.CountPrivate(ctx, runId, count)
	}
	if err != nil && !errors.Is(err, ErrRunUnknown) {
		self.log.Warningf("[human]a run's private count was not kept: %v", err)
	}
}

// Has answered called with the runs that met a value each time the person decides one, on the list that follow last
// found, until end is called. follow is cheap to call again, since an unlock or another network can change the list.
func (self *Sidecar) WatchRedactionAnswers(answered func(runIds []Id)) (follow func(), end func()) {
	watch := &harnessShownWatch{}
	return func() {
		watch.follow(self.activeRedactions(), func(list *RedactionList) func() { return list.onAnswered(answered) })
	}, watch.close
}

// The run's counts as its card shows them now, nil for none.
func (self *HarnessRun) privateCounts() *RunPrivateCounts {
	if self == nil || self.runs == nil || self.harness == nil {
		return nil
	}
	run, err := self.runs.Get(self.runId)
	if err != nil {
		return nil
	}
	return newRunPrivateCounts(run, self.harness.liveCheck.activeList())
}

// Counts something of the run's calls. What is counted happened whether or not it could be.
func (self *HarnessRun) countPrivate(ctx context.Context, count func(tally *RunPrivateTally)) {
	if self == nil {
		return
	}
	counter, ok := self.runs.(harnessPrivateCounter)
	if !ok {
		return
	}
	// a call cut short was still made
	if err := counter.CountPrivate(context.WithoutCancel(ctx), self.runId, count); err != nil && self.harness != nil {
		self.harness.log.Warningf("[harness]a run's private count was not kept: %v", err)
	}
}

// Counts the markers a request left with their values in, and those it left without.
func (self *HarnessRun) countFills(ctx context.Context, made int, keptBack int) {
	if made == 0 && keptBack == 0 {
		return
	}
	self.countPrivate(ctx, func(tally *RunPrivateTally) {
		tally.Fills += uint64(made)
		tally.FillsKeptBack += uint64(keptBack)
	})
}

// Has the call's result looked at once more for the values the person gave its run.
func (self *HarnessCall) givenPrivate(values *humanValues) {
	if self != nil && values != nil && values.echoes != nil {
		self.private.Store(&humanValues{echoes: values.echoes})
	}
}

// The call's result and error with no private value it was given left in them (the file's logs row), each that held one
// counted.
func (self *HarnessCall) withoutPrivate(ctx context.Context, ran *harnessToolCallResult, err error) (*harnessToolCallResult, error) {
	values := self.private.Load()
	if values == nil {
		return ran, err
	}
	found := false
	if parked := (*harnessParkedError)(nil); err != nil && !errors.As(err, &parked) && values.held([]byte(err.Error())) {
		found = true
		err = errors.New("the call failed, and what it answered held a private value")
	}
	if ran != nil && ran.result != nil {
		result := ran.result
		if values.held([]byte(result.Text)) {
			found = true
			result.Text = string(values.mask([]byte(result.Text)))
		}
		if values.held(result.Details) {
			found = true
			result.Details = values.maskBody(result.Details)
		}
	}
	if found {
		self.run.countPrivate(ctx, func(tally *RunPrivateTally) { tally.ValuesInLogs++ })
	}
	return ran, err
}

// Whether text holds a value still. The markers of the values themselves are no values, though their digits can match a
// short one.
func (self *humanValues) held(text []byte) bool {
	if len(text) == 0 {
		return false
	}
	rest := string(text)
	for _, marker := range self.markers() {
		rest = strings.ReplaceAll(rest, marker, " ")
	}
	return string(self.mask([]byte(rest))) != rest
}

// The marker of each value.
func (self *humanValues) markers() []string {
	list := self.echoes
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	markers := []string{}
	for _, entry := range list.entries {
		markers = append(markers, "[REDACTED:"+entry.Rule+":"+entry.Id[:2*redactMarkerHashByteCount]+"]")
	}
	return markers
}

// Counts a stand-in's event, and writes the run's coverage again where the run is idle: a parked call is answered after
// its run settled, and no later idle may come.
func (self *harnessRecorder) countHumanInputWithLock(ctx context.Context, runId Id, run *harnessRecordRun, input *HarnessHumanInput) {
	counter, ok := self.args.Runs.(harnessPrivateCounter)
	if !ok {
		return
	}
	if err := counter.CountPrivate(ctx, runId, func(tally *RunPrivateTally) {
		if input.State == HarnessHumanInputWaiting {
			tally.ask(input.CallId, uint64(len(input.Fields)))
		} else {
			tally.settle(input.CallId, input.State == HarnessHumanInputAnswered)
		}
	}); err != nil {
		self.args.Log.Warningf("[harness]a run's private input was not counted: %v", err)
		return
	}
	if !run.running {
		self.writeCoverageWithLock(ctx, runId, run)
	}
}

// The person's list, nil where none applies.
func (self *harnessRecorder) list() *RedactionList {
	if self.args.List == nil {
		return nil
	}
	return self.args.List()
}

// Writes the coverage of each idle run again that met a value the person has just decided. A run at work counts it when
// it is next idle.
func (self *harnessRecorder) answered(runIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for runId, run := range self.runs {
		if !run.running && slices.Contains(runIds, runId) {
			self.writeCoverageWithLock(context.Background(), runId, run)
		}
	}
}
