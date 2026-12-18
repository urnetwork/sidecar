//go:build !ios_extension && !sidecar_http

// Needs you remains separate from busy (QD-1862). A checked remote observation may outlive
// reachability. Only the agent's current run supplies it. A local measure always wins.
package sidecar

import "math"

// Select exactly one bounded representation. A locally running agent or a retired identity must
// not resurrect a wait from an earlier push. Offline is different: a person can still owe an answer.
func (self *programLiveAgent) remoteWaits() *AgentStatusWaits {
	if self.local != nil || self.measured != nil || self.retired || self.agentId == (Id{}) || self.runId == (Id{}) ||
		self.place.Kind == ProgramPlaceThisDevice || self.place.SidecarId == (Id{}) || self.statusTime.IsZero() {
		return nil
	}
	if self.work == nil {
		return self.workWaits.copy()
	}
	if self.workWaits != nil || !agentStatusWorkValid(self.work, DefaultAgentWorkSettings()) {
		return nil
	}
	return self.work.statusWaits().copy()
}

// Use a single authenticated row per agent. Never allocate one record per claimed wait. A remote
// observation has no target id, even when it precedes a live local wait. A paused schedule whose
// start is unknown remains part of the count without supplying a fictional time.
func (self *programStatusRun) addRemoteWaits(projection *AgentWorkRunProjection) {
	latest := map[Id]*programLiveAgent{}
	for _, agent := range self.agents {
		// Select before reading any waits. A newer zero or a live local measurement
		// must suppress an older positive summary even if presented last.
		previous := latest[agent.agentId]
		if previous == nil || agent.local != nil || agent.measured != nil ||
			previous.local == nil && previous.measured == nil && previous.statusTime.Before(agent.statusTime) {
			latest[agent.agentId] = agent
		}
	}
	for _, agent := range latest {
		waits := agent.remoteWaits()
		if waits == nil {
			continue
		}
		projection.NeedsYou += min(int(waits.NeedsYou), math.MaxInt-projection.NeedsYou)
		projection.Progress.TimeLeftS = nil
		first := projection.Oldest
		hint := waits.Oldest
		if first == nil || first.At.IsZero() || hint.At.Before(first.At) || hint.At.Equal(first.At) && hint.Kind < first.Kind {
			projection.Oldest = &AgentWorkAttention{Kind: hint.Kind, At: hint.At}
		}
	}
}

// The page lists the oldest measured wait without the local request id. Actual decisions and their
// contents stay behind the authorized reader for each corresponding operation.
func programStatusOldest(projection *AgentWorkRunProjection) *AgentStatusWait {
	first := projection.Oldest
	if first == nil || first.At.IsZero() {
		return nil
	}
	hint := &AgentStatusWait{Kind: first.Kind, At: first.At.UTC()}
	if !hint.valid() {
		return nil
	}
	return hint
}
