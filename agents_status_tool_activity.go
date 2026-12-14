//go:build !ios_extension && !sidecar_http

// Native tool activity in the same signed status queue as turns and
// settlement. Only an actual gate wait, not a model or view event, makes a
// call inactive. A concurrent tool doing work keeps the agent Working.
package sidecar

// Routes native call activity to the owning writer without waiting for a push.
func (self *agentsTurnHook) toolActivity(agent HarnessAgent, call *HarnessCall, activity harnessToolActivity) {
	label := "working on a turn"
	if activity == harnessToolSlow {
		label = "running " + call.ToolName()
	}
	for _, writer := range agentsTurnWriters(agent) {
		note := agentsTurnStatusNote(agent, writer, call.run, AgentStateWorking, label)
		writer.noteWithToolActivity(note, call, activity, false)
	}
}

// Updates a line and reports whether to enqueue a new signed note. Tool
// identity keeps a raced slow timer from reviving an ended or blocked call.
func (self *agentStatusLine) noteToolActivityWithLock(status *AgentStatus, call *HarnessCall, activity harnessToolActivity, maxActivityChars int) bool {
	if activity == harnessToolStarted && self.toolRunId != status.RunId {
		self.toolRunId = status.RunId
		self.waitingToolCalls = nil
	}
	waiting, live := self.waitingToolCalls[call]
	if self.toolRunId != status.RunId || (activity != harnessToolStarted && !live) {
		return false
	}
	if activity == harnessToolSlow {
		return !waiting
	}

	wasWaiting := self.toolsWaitingWithLock()
	switch activity {
	case harnessToolStarted:
		if self.waitingToolCalls == nil {
			self.waitingToolCalls = map[*HarnessCall]bool{}
		}
		self.waitingToolCalls[call] = false
	case harnessToolWaiting:
		self.waitingToolCalls[call] = true
	case harnessToolResumed:
		self.waitingToolCalls[call] = false
	case harnessToolFinished:
		delete(self.waitingToolCalls, call)
	}
	nowWaiting := self.toolsWaitingWithLock()
	if nowWaiting {
		status.State, status.Activity = AgentStateWaiting, AgentStatusText("waiting for approval", maxActivityChars)
	}
	return wasWaiting != nowWaiting
}

// An agent waits when it has tool work left but no active call can proceed.
func (self *agentStatusLine) toolsWaitingWithLock() bool {
	if len(self.waitingToolCalls) == 0 {
		return false
	}
	for _, waiting := range self.waitingToolCalls {
		if !waiting {
			return false
		}
	}
	return true
}
