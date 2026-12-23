//go:build !ios_extension

// What a run met of its person's secrets, counted for its Coverage and its card (DESIGN-COMPUTE §37.22; D-SCRUB-12,
// D-HUMAN-8): the values found by kind, and those asked about, redacted and kept; ur's own formats redacted; the fills
// made and kept back; and the stand-ins asked, answered and declined. Counts and rules' names alone, here and in the
// entry: never a value, its hash or marker, a field's label or where a value went. T's entry leaves them out.
//
//	values   counted from the person's redaction list whenever they are read, so an answer given later counts
//	the rest counted as they happen, in the run's file, so that they go on across a restart
package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A run's counts.
type RunPrivateCounts struct {
	// Each kind once, by its name.
	Values []RunValueCount `json:"values,omitempty"`
	// Of the redacted ones, those of ur's formats and private keys, which no one is asked about.
	OwnRedacted    uint64 `json:"own_redacted,omitempty"`
	Fills          uint64 `json:"fills,omitempty"`
	FillsKeptBack  uint64 `json:"fills_kept_back,omitempty"`
	InputsAsked    uint64 `json:"inputs_asked,omitempty"`
	InputsAnswered uint64 `json:"inputs_answered,omitempty"`
	InputsDeclined uint64 `json:"inputs_declined,omitempty"`
	// The results that still held a private value on their way to the record: 0, or a fault of ur's.
	ValuesInLogs uint64 `json:"values_in_logs"`
}

// The different values of one kind.
type RunValueCount struct {
	// The id of the rule that found them.
	Kind     string `json:"kind"`
	Found    uint64 `json:"found"`
	Asked    uint64 `json:"asked,omitempty"`
	Redacted uint64 `json:"redacted,omitempty"`
	Kept     uint64 `json:"kept,omitempty"`
}

// The counts of a run whose file and whose person's list are given, either nil for none; nil where the run met nothing.
func newRunPrivateCounts(run *RunFile, list *RedactionList) *RunPrivateCounts {
	counts := &RunPrivateCounts{}
	if run != nil && list != nil {
		counts.Values, counts.OwnRedacted = list.runValues(run.RunId)
	}
	if run != nil && run.Private != nil {
		tally := run.Private
		counts.Fills, counts.FillsKeptBack, counts.ValuesInLogs = tally.Fills, tally.FillsKeptBack, tally.ValuesInLogs
		counts.InputsAsked, counts.InputsAnswered, counts.InputsDeclined = tally.InputsAsked, tally.InputsAnswered, tally.InputsDeclined
	}
	if len(counts.Values) == 0 && counts.Fills == 0 && counts.FillsKeptBack == 0 && counts.InputsAsked == 0 && counts.ValuesInLogs == 0 {
		return nil
	}
	return counts
}

// The counts as a Coverage entry holds them, nil for none.
func (self *RunPrivateCounts) Coverage() *protocol.PrivateCounts {
	if self == nil {
		return nil
	}
	counts := &protocol.PrivateCounts{OwnRedacted: self.OwnRedacted, Fills: self.Fills, FillsKeptBack: self.FillsKeptBack,
		InputsAsked: self.InputsAsked, InputsAnswered: self.InputsAnswered, InputsDeclined: self.InputsDeclined, ValuesInLogs: self.ValuesInLogs}
	for _, value := range self.Values {
		counts.Values = append(counts.Values, &protocol.PrivateValueCount{Kind: value.Kind, Found: value.Found, Asked: value.Asked,
			Redacted: value.Redacted, Kept: value.Kept})
	}
	return counts
}

// The counts a Coverage entry holds, nil for none.
func runPrivateCountsOf(counts *protocol.PrivateCounts) *RunPrivateCounts {
	if counts == nil {
		return nil
	}
	held := &RunPrivateCounts{OwnRedacted: counts.GetOwnRedacted(), Fills: counts.GetFills(), FillsKeptBack: counts.GetFillsKeptBack(),
		InputsAsked: counts.GetInputsAsked(), InputsAnswered: counts.GetInputsAnswered(), InputsDeclined: counts.GetInputsDeclined(),
		ValuesInLogs: counts.GetValuesInLogs()}
	for _, value := range counts.GetValues() {
		held.Values = append(held.Values, RunValueCount{Kind: value.GetKind(), Found: value.GetFound(), Asked: value.GetAsked(),
			Redacted: value.GetRedacted(), Kept: value.GetKept()})
	}
	return held
}

// The counts as the run's card says them, a line each for the values, the fills and the private inputs it has, and one
// for a private value found where none may be.
func (self *RunPrivateCounts) Lines() []string {
	if self == nil {
		return nil
	}
	lines := []string{}
	said := func(heading string, parts ...string) {
		lines = append(lines, heading+" · "+strings.Join(parts, " · "))
	}
	if len(self.Values) != 0 {
		total, kinds := RunValueCount{}, []string{}
		for _, value := range self.Values {
			total.Found, total.Asked = total.Found+value.Found, total.Asked+value.Asked
			total.Redacted, total.Kept = total.Redacted+value.Redacted, total.Kept+value.Kept
			kinds = append(kinds, fmt.Sprintf("%s %d", value.Kind, value.Found))
		}
		parts := []string{fmt.Sprintf("%d found", total.Found), fmt.Sprintf("%d asked about", total.Asked),
			fmt.Sprintf("%d redacted", total.Redacted), fmt.Sprintf("%d kept", total.Kept)}
		if 0 < self.OwnRedacted {
			parts[2] += fmt.Sprintf(", %d of them ur's own", self.OwnRedacted)
		}
		said("Secrets", append(parts, strings.Join(kinds, ", "))...)
	}
	if self.Fills != 0 || self.FillsKeptBack != 0 {
		said("Redacted values used", fmt.Sprintf("%d sent to their own service", self.Fills), fmt.Sprintf("%d kept back", self.FillsKeptBack))
	}
	if self.InputsAsked != 0 {
		said("Private inputs", fmt.Sprintf("%d asked", self.InputsAsked), fmt.Sprintf("%d answered", self.InputsAnswered),
			fmt.Sprintf("%d declined", self.InputsDeclined))
	}
	if self.ValuesInLogs != 0 {
		said("Private values seen in a log", fmt.Sprintf("%d, which must be 0: report this", self.ValuesInLogs))
	}
	return lines
}

// The different values runId met, by kind, and how many of the redacted ones are ur's own. A list that does not read
// counts none. A value that went on to more later runs than ScrubSettings.SeenAgainCount is no longer known as this
// run's, so a run is counted while it is recent.
func (self *RedactionList) runValues(runId Id) ([]RunValueCount, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.loadWithLock() != nil {
		return nil, 0
	}
	kinds, own := map[string]*RunValueCount{}, uint64(0)
	for _, entry := range self.entries {
		if (entry.FirstSeenRunId == nil || *entry.FirstSeenRunId != runId) && !slices.Contains(entry.SeenAgainRunIds, runId) {
			continue
		}
		count := kinds[entry.Rule]
		if count == nil {
			count = &RunValueCount{Kind: entry.Rule}
			kinds[entry.Rule] = count
		}
		count.Found++
		if entry.AskId != "" {
			count.Asked++
		}
		switch {
		case entry.Class == ScrubClassAlways:
			count.Redacted++
			own++
		case entry.State == RedactionStateRedact:
			count.Redacted++
		case entry.State == RedactionStateKept:
			count.Kept++
		}
	}
	counts := []RunValueCount{}
	for _, count := range kinds {
		counts = append(counts, *count)
	}
	slices.SortFunc(counts, func(a, b RunValueCount) int { return cmp.Compare(a.Kind, b.Kind) })
	return counts, own
}

// Counts the call's stand-ins as asked, once for as long as they wait.
func (self *RunPrivateTally) ask(callId string, count uint64) {
	if slices.ContainsFunc(self.Waiting, func(wait RunPrivateWait) bool { return wait.CallId == callId }) {
		return
	}
	self.Waiting = append(self.Waiting, RunPrivateWait{CallId: callId, Count: count})
	self.InputsAsked += count
}

// Counts the stand-ins of a call that its caller holds open as asked, for as long as this process lives.
func (self *RunPrivateTally) hold(callId string, count uint64) {
	self.ask(callId, count)
	storeId := self.storeId
	at := slices.IndexFunc(self.Waiting, func(wait RunPrivateWait) bool { return wait.CallId == callId })
	self.Waiting[at].HeldBy = &storeId
}

// Counts as declined every held call whose process ended with its dialog open: its caller went with it, and nobody can
// answer it any more.
func (self *RunPrivateTally) endLost(storeId Id) {
	if self == nil {
		return
	}
	self.Waiting = slices.DeleteFunc(self.Waiting, func(wait RunPrivateWait) bool {
		lost := wait.HeldBy != nil && *wait.HeldBy != storeId
		if lost {
			self.InputsDeclined += wait.Count
		}
		return lost
	})
}

// Counts what became of the call's stand-ins. A call that waited for no one had none asked.
func (self *RunPrivateTally) settle(callId string, answered bool) {
	at := slices.IndexFunc(self.Waiting, func(wait RunPrivateWait) bool { return wait.CallId == callId })
	if at < 0 {
		return
	}
	if answered {
		self.InputsAnswered += self.Waiting[at].Count
	} else {
		self.InputsDeclined += self.Waiting[at].Count
	}
	self.Waiting = slices.Delete(self.Waiting, at, at+1)
}

// Changes the run's tally.
func (self *RunStore) CountPrivate(ctx context.Context, runId Id, count func(tally *RunPrivateTally)) error {
	return self.update(ctx, runId, func(run *RunFile) {
		if run.Private == nil {
			run.Private = &RunPrivateTally{}
		}
		run.Private.storeId = self.storeId
		run.Private.endLost(self.storeId)
		count(run.Private)
	})
}

// The run's file with its tally as this process knows it.
func (self *RunStore) counted(runId Id) (*RunFile, error) {
	run, err := self.Get(runId)
	if err == nil {
		run.Private.endLost(self.storeId)
	}
	return run, err
}

// Has counted called after each count of a held call, until the answer is called.
func (self *RunStore) onCounted(counted func(runId Id)) (remove func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	id := self.countedNext
	self.countedNext += 1
	self.countedCallbacks[id] = counted
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.countedCallbacks, id)
	}
}

// Tells every onCounted callback of runId.
func (self *RunStore) tellCounted(runId Id) {
	callbacks := func() []func(runId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Collect(maps.Values(self.countedCallbacks))
	}()
	for _, counted := range callbacks {
		counted(runId)
	}
}
