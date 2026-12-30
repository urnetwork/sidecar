//go:build !ios_extension && !sidecar_http

// The sessions at work here, as a phone needs to know them that its person left (DESIGN-COMPUTE §6.5, §20.7): how many
// there are, how many of them run on a model of this device's own, and how many came to an end by themselves. The app asks
// the OS for time while there are any, and lets go of it as the last one ends.
//
// A session counts once for its entry agent and all that it launched. One that paused because the app left isn't at work,
// and hasn't ended.

package sidecar

import (
	"strings"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/connect"
)

// What a phone needs to know about the sessions here: how many are at work, how many on this device's own model, how many ended by
// themselves and how many steps they took.
type HarnessSessionsAtWork struct {
	Count int
	// those of Count that run on a model of this device's own
	OwnModelCount int
	// how many ended since the Harness opened, but for what the person stopped themselves: each has an answer, a question or
	// an error for them
	EndedCount int
	// how many events they had since then, which tells that they get on
	StepCount int64
}

// Counts each run's start and end. The zero value is ready. Its lock is taken under an agent's, and holds nothing.
type harnessAtWork struct {
	stateLock  sync.Mutex
	changes    *connect.Monitor
	endedCount int

	stepCount atomic.Int64
}

// The monitor that tells waiters of a change, made on first use.
func (self *harnessAtWork) monitorWithLock() *connect.Monitor {
	if self.changes == nil {
		self.changes = connect.NewMonitor()
	}
	return self.changes
}

// Tells whoever waits that a session started to work.
func (self *harnessAtWork) began() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.monitorWithLock().NotifyAll()
}

// agent's run is over, with its stop reason.
func (self *harnessAtWork) ended(agent *harnessAgent, stopReason string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if agent.parent == nil && wakeEndReasonOf(stopReason) != "" {
		self.endedCount += 1
	}
	self.monitorWithLock().NotifyAll()
}

// The sessions at work now, and what closes at the next change of them.
func (self *Harness) SessionsAtWork() (HarnessSessionsAtWork, <-chan struct{}) {
	atWork, changed := func() (HarnessSessionsAtWork, <-chan struct{}) {
		self.atWork.stateLock.Lock()
		defer self.atWork.stateLock.Unlock()
		return HarnessSessionsAtWork{EndedCount: self.atWork.endedCount, StepCount: self.atWork.stepCount.Load()}, self.atWork.monitorWithLock().NotifyChannel()
	}()
	// by the entry agent: whether any of it runs on this device's own model
	sessions := map[Id]bool{}
	for _, agent := range self.Agents() {
		if inner, ok := agent.(*harnessAgent); ok && inner.Running() {
			entryId := inner.workEntryAgent().id
			sessions[entryId] = sessions[entryId] || harnessOwnModel(inner.currentModel())
		}
	}
	for _, own := range sessions {
		atWork.Count += 1
		if own {
			atWork.OwnModelCount += 1
		}
	}
	return atWork, changed
}

// Whether model, a canonical name, is one that this device runs itself.
func harnessOwnModel(model string) bool {
	return strings.HasPrefix(model, computeLocalProvider+"-")
}

// A host on which this device's own models can't always run: most iPhones give an app that isn't in front no GPU. An agent
// on such a model then pauses as if the app were away, while the others go on.
type HarnessModelHost interface {
	OwnModelsRun() bool
}

// Whether agent may start an item now, as far as its model goes.
func (self *Harness) modelRuns(agent *harnessAgent) bool {
	host, ok := self.appHost().(HarnessModelHost)
	return !ok || host.OwnModelsRun() || !harnessOwnModel(agent.currentModel())
}
