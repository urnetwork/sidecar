//go:build !ios_extension && !sidecar_http

// A prompt that ended with its process (owner decision 1260): the app was quit, the system ended it, or the computer
// lost power. No app asks before it closes; at the next start the session says that it stopped, and the person has it
// go on with a message of their own. Nothing goes on by itself, since what the prompt did may have had its effect.
//
// The mark is in the run's registry record while a prompt runs, or waits paused for the app to come back. A prompt that
// ended or that the person stopped takes it away. The end of the process leaves it, and the reopen reads it.
//
// Beside it stands that the agent was stopped, until its next prompt, or the person's answer to a question that it left
// open. A stop so holds over a restart: no message, result or decision starts a turn of the agent that is opened again (harness_inbox.go, harness_child_delivery.go), and its
// status says that it was stopped.

package sidecar

import (
	"fmt"
)

// The production registry keeps whether a run's prompt is under way, and whether its agent was stopped.
type harnessWorkingStore interface {
	// change sets Working and Stopped, and the rest of the run's record stays as it stands. It is called under the
	// registry's lock, so that of two updates the later one writes what holds.
	workingUpdate(runId Id, change func(run *harnessOpenRun)) error
}

// See harnessWorkingStore.
func (self *harnessStoreOpenRuns) workingUpdate(runId Id, change func(run *harnessOpenRun)) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := readHarnessOpenRun(store, harnessOpenRunName(runId))
	if err != nil {
		return err
	}
	if run.RunId != runId {
		return fmt.Errorf("%w: the working run changed", ErrHarnessRunInvalid)
	}
	working, stopped := run.Working, run.Stopped
	change(run)
	if run.Working == working && run.Stopped == stopped {
		return nil
	}
	_, err = self.putWithLock(store, run)
	return err
}

// Whether the prompt that is ending leaves work behind: it waits paused, or the process ends under it. One that came to
// its end or that the person stopped leaves none, and as nothing closes, neither does one that failed.
func (self *harnessAgent) leavesWork() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.paused != nil || self.closed && !self.stopping && self.lastStopReason != HarnessStopEnded
}

// Records whether agent's prompt is under way, as it starts, which ends a stop, and as it ends.
func (self *Harness) openRunWorking(agent *harnessAgent, working bool) {
	self.openRunUpdate(agent, func(run *harnessOpenRun) { run.Working, run.Stopped = working, agent.wasStopped() })
}

// Records that agent was stopped. A run that is ending under it says itself when its prompt is over.
func (self *Harness) openRunStopped(agent *harnessAgent) {
	self.openRunUpdate(agent, func(run *harnessOpenRun) { run.Stopped = agent.wasStopped() })
}

// See harnessWorkingStore. A record that does not write is logged: the run goes on, and a cut or a stop would then go
// unsaid at the next start.
func (self *Harness) openRunUpdate(agent *harnessAgent, change func(run *harnessOpenRun)) {
	store, ok := self.openRuns.(harnessWorkingStore)
	if !ok || agent.run == nil || agent.spec == nil || agent.spec.attemptDir != "" {
		return
	}
	if err := store.workingUpdate(agent.run.Id(), change); err != nil {
		self.log.Warningf("[harness]an open run's work or stop was not recorded: %v", err)
	}
}

// Whether the last prompt of an agent ended with the process that ran it, and no other has run since.
func HarnessAgentCutOff(agent HarnessAgent) bool {
	held, ok := agent.(*harnessAgent)
	if !ok {
		return false
	}
	held.stateLock.Lock()
	defer held.stateLock.Unlock()
	return held.cutOff && !held.running
}
