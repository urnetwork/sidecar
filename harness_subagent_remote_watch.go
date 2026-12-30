//go:build !ios_extension && !sidecar_http && !js

// What a wait reads of a connected harness's subagent on another device (harness_subagent_remote.go): what that device
// said of the run so far, by the rules of a subagent here (harness_subagent.go). Its words come with its end alone.

package sidecar

import (
	"context"
	"sync"
	"time"
)

// What has been heard so far of a subagent on another device: its tools, a question it waits on, and how it ended.
type harnessRemoteWatch struct {
	clock Clock

	stateLock sync.Mutex
	// closed and remade on every change, so a wait wakes on each
	changed chan struct{}
	// a change no wait has answered yet
	news   bool
	tools  []string
	prompt *HarnessSubagentPrompt
	// all that the run was ever said to be restricted by: whoever reads of it takes them first
	marks   HarnessMark
	result  string
	stop    string
	failure string
	over    bool
}

// A watch of a run that starts with marks.
func newHarnessRemoteWatch(clock Clock, marks HarnessMark) *harnessRemoteWatch {
	return &harnessRemoteWatch{clock: clock, marks: marks, changed: make(chan struct{})}
}

// Wakes the waits, or the next one where none waits.
func (self *harnessRemoteWatch) changedWithLock() {
	self.news = true
	close(self.changed)
	self.changed = make(chan struct{})
}

// Takes what the other device said: the tools the run started since, the outward step that waits now, nil for none, and
// its marks, which are never fewer than before.
func (self *harnessRemoteWatch) heard(tools []string, prompt *HarnessSubagentPrompt, marks HarnessMark) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.over {
		return
	}
	self.marks |= marks
	self.tools = append(self.tools, tools...)
	waits := (prompt == nil) != (self.prompt == nil) || prompt != nil && *prompt != *self.prompt
	self.prompt = prompt
	if waits || 0 < len(tools) {
		self.changedWithLock()
	}
}

// The run is over: its answer, "" where it has none, why it ended, and what cut it short, "" for a run that ended by
// itself.
func (self *harnessRemoteWatch) end(result string, stop string, failure string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.over {
		return
	}
	self.over, self.prompt = true, nil
	self.result, self.stop, self.failure = result, stop, failure
	self.changedWithLock()
}

// The run's progress now, the tools taken from it so the next read names only newer ones.
func (self *harnessRemoteWatch) progress() *HarnessSubagentProgress {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	progress := &HarnessSubagentProgress{State: HarnessSubagentWorking, Tools: self.tools, Marks: self.marks}
	self.tools, self.news = nil, false
	switch {
	case self.over:
		progress.State, progress.Result, progress.StopReason, progress.Failure = HarnessSubagentDone, self.result, self.stop, self.failure
	case self.prompt != nil:
		progress.State = HarnessSubagentWaiting
		prompt := *self.prompt
		progress.Prompt = &prompt
	}
	return progress
}

// What a wait answers at once, as HarnessSubagent.waited has it.
func (self *harnessRemoteWatch) waited() (bool, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.news || self.over, self.changed
}

// Waits as HarnessSubagent.Wait does, under the same row (K-40): no run of this Harness meters it.
func (self *harnessRemoteWatch) Wait(ctx context.Context, timeout time.Duration) (*HarnessSubagentProgress, error) {
	news, changed := self.waited()
	if !news && 0 < timeout {
		clock := clockOrReal(self.clock)
		wait := &HarnessWait{Row: "K-40", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsAgent, On: "the subagent's progress on another device",
			Deadline: clock.Now().Add(timeout)}
		if err := (&Harness{clock: clock}).Wait(ctx, wait, changed, func() error { return nil }); err != nil {
			return nil, err
		}
	}
	return self.progress(), nil
}
