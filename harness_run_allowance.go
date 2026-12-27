//go:build !ios_extension && !sidecar_http

// The allowances a run's agents share (DESIGN-THIRD-PASS §53.7; MANY-14): how many fetches, searches, service calls and
// mail reads they make between them.
//
//	shared   a launched agent has a run of its own, for its taint, marks and receipts, and counts toward its root's
//	         allowances, so launching more agents gives none of them a count of its own
//	grows    each allowance is its setting's for up to HarnessSettings.RunAllowanceAgentCount agents at work, 8, and an
//	         eighth of it more for each one past them, counted at the most that were at work at once in the root's run
//	         so far
//	tainted  what holds a run that has read untrusted content, such as TaintedRunReadMaxCount service reads, limits what
//	         a hijacked run can take. It is counted at the root too, and never grows

package sidecar

// Where a run's calls count, and by how much its allowances have grown.
type RunAllowance struct {
	// the run the calls count at: the root of the run's agents
	RunId Id
	// the most agents that were at work in it at once
	AgentCount int
	// how many agents an allowance's setting is for: past it, the allowance grows. 0 never grows it
	BaseAgentCount int
}

// The allowance whose setting is base.
func (self RunAllowance) MaxCount(base int) int {
	if self.BaseAgentCount <= 0 || self.AgentCount <= self.BaseAgentCount {
		return base
	}
	return base + base*(self.AgentCount-self.BaseAgentCount)/self.BaseAgentCount
}

// The allowance, or runId's own at its settings where none is given.
func (self RunAllowance) of(runId Id) RunAllowance {
	if self.RunId == (Id{}) {
		return RunAllowance{RunId: runId}
	}
	return self
}

// Where the run's calls count as it stands now: its own run at the settings where no open agent has it.
func (self *HarnessRun) Allowance() RunAllowance {
	own := RunAllowance{RunId: self.runId}
	if self.harness == nil {
		return own
	}
	self.harness.stateLock.Lock()
	defer self.harness.stateLock.Unlock()
	agent := self.harness.agents[self.agentId]
	if agent == nil || agent.run != self {
		return own
	}
	root := agent.workEntryAgent()
	return RunAllowance{RunId: root.run.runId, AgentCount: root.atWorkMaxCount, BaseAgentCount: self.harness.settings.RunAllowanceAgentCount}
}

// Counts the agent into or out of the agents at work in its root's run. The harness's lock is held.
func (self *harnessAgent) countAtWorkWithLock(change int) {
	root := self.workEntryAgent()
	root.atWorkCount += change
	root.atWorkMaxCount = max(root.atWorkMaxCount, root.atWorkCount)
}
