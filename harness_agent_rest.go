//go:build !ios_extension && !sidecar_http

// When a run has no work left (DESIGN-COMPUTE §34.6 to §34.8). A turn can end while a call it parked waits for a
// person, a question it asked has no answer, a job still runs or a child it launched still works, and each of those
// wakes its agent for another turn. Whoever waits for the run's end, as a connected harness does for its subagent's
// (harness_subagent.go), waits for all of it: an agent is at rest once no turn runs or is due and nothing is left that
// would wake it, and work that ends says so (workEnded) to the agent and to every agent above it.

package sidecar

import (
	"cmp"
	"slices"
)

// Runs wait, which ends by telling the agent what became of something its turn left behind: the agent is not at rest
// until wait returns.
func (self *harnessAgent) goWaking(wait func()) {
	arrived := self.awaitWaking()
	self.parkedWorkers.Go(func() {
		defer arrived()
		wait()
	})
}

// goWaking for a caller that is no turn of the agent's, which may be closing: it reports false, and wait never runs,
// once the agent is closed, since its close waits for these workers.
func (self *harnessAgent) goWakingOpen(wait func()) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.wakingCount += 1
	self.parkedWorkers.Go(func() {
		defer self.woken()
		wait()
	})
	return true
}

// Counts something that will still wake the agent, until the function it answers is called.
func (self *harnessAgent) awaitWaking() func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wakingCount += 1
	return self.woken
}

// Something the agent waited for told it, or never will.
func (self *harnessAgent) woken() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.wakingCount -= 1
	}()
	self.workEnded()
}

// Calls ended each time some of the agent's work, or of an agent's launched under it, has ended. ended must not wait
// for the agent.
func (self *harnessAgent) followWork(ended func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.onWorkEnded = ended
}

// Some of the agent's work ended. Called with no lock held.
func (self *harnessAgent) workEnded() {
	for agent := self; agent != nil; agent = agent.parent {
		ended := func() func() {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			return agent.onWorkEnded
		}()
		if ended != nil {
			ended()
		}
		if agent.copyDone() {
			agent.harness.freeCopy(agent)
		}
	}
}

// Whether some job's completion has not reached the agent, a running job's among them.
func (self *harnessJobs) untold() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, job := range self.idJobs {
		if !job.told {
			return true
		}
	}
	return false
}

// The completion reached the agent's queue, or could not.
func (self *harnessJob) tell() {
	jobs := &self.agent.jobs
	func() {
		jobs.stateLock.Lock()
		defer jobs.stateLock.Unlock()
		self.told = true
		// a job_wait answers only now (harnessJobs.wait)
		jobs.changedWithLock()
	}()
	self.agent.workEnded()
}

// Whether none of the agent's own work is left. What wakes it counts as its work until its message is in the agent's
// queue, so the queue is read last.
func (self *harnessAgent) atRest() bool {
	if self.jobs.untold() {
		return self.isClosed()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed || self.restsWithLock()
}

// atRest of an open agent whose jobs have all been told.
func (self *harnessAgent) restsWithLock() bool {
	if self.running || self.paused != nil || 0 < self.wakingCount {
		return false
	}
	// an aborted run takes no wake from its queue (claimRunMessageWithLock)
	wakes := func(item *harnessQueued) bool { return item.wake }
	return self.lastStopReason == HarnessStopAborted ||
		!slices.ContainsFunc(self.steering, wakes) && !slices.ContainsFunc(self.followUps, wakes)
}

// The open agents of the agent's tree: those launched under it, the deepest first, then the agent itself.
func (self *harnessAgent) openTree() []*harnessAgent {
	agents := func() []*harnessAgent {
		self.harness.stateLock.Lock()
		defer self.harness.stateLock.Unlock()
		agents := []*harnessAgent{}
		for _, agent := range self.harness.agents {
			if agent.launchedBy(self) {
				agents = append(agents, agent)
			}
		}
		return agents
	}()
	slices.SortFunc(agents, func(a *harnessAgent, b *harnessAgent) int { return cmp.Compare(b.depth, a.depth) })
	return append(agents, self)
}

// Whether none of the work of the agent's tree is left. A child has told its parent what it did before it is at rest,
// so children are read before their parents, and a tree that grew meanwhile has work.
func (self *harnessAgent) treeAtRest() bool {
	tree := self.openTree()
	for _, agent := range tree {
		if !agent.atRest() {
			return false
		}
	}
	return !slices.ContainsFunc(self.openTree(), func(agent *harnessAgent) bool { return !slices.Contains(tree, agent) })
}

// Closes the agent and every agent launched under it, as a scheduled run's end does: all are told to stop before any
// is waited for, so a parent that waits for its child holds up nothing. A closing agent launches nothing more, so the
// tree it leaves is whole.
func (self *harnessAgent) closeTree() {
	for {
		tree := self.openTree()
		for _, agent := range tree {
			agent.Abort()
			agent.lifeCancel()
		}
		closed := false
		for _, agent := range tree {
			closed = agent.closeAgent() || closed
		}
		if !closed {
			return
		}
	}
}
