//go:build !ios_extension && !sidecar_http && js

package sidecar

import (
	"context"
	"slices"
)

// What the agent of one session holds in this page alone (harness_workspace_memory_unsaved.go).
type HarnessMemorySession struct {
	*HarnessMemoryWork
	RunId Id
	// The agent whose files these are, and its name.
	AgentId Id
	Name    string
}

// The open sessions whose work goes with this page, the oldest first. Agents that work in the same files are one.
func (self *Harness) MemoryWork(ctx context.Context) ([]*HarnessMemorySession, error) {
	self.stateLock.Lock()
	agents := []*harnessAgent{}
	for _, agent := range self.agents {
		agents = append(agents, agent)
	}
	self.stateLock.Unlock()
	slices.SortFunc(agents, func(a *harnessAgent, b *harnessAgent) int { return a.id.Cmp(b.id) })
	sessions := []*HarnessMemorySession{}
	counted := map[*harnessWorkspace]bool{}
	for _, agent := range agents {
		if agent.workspace == nil || agent.run == nil || counted[agent.workspace] {
			continue
		}
		counted[agent.workspace] = true
		work, err := agent.workspace.unsavedWork(ctx)
		if err != nil {
			return nil, err
		}
		if !work.none() {
			sessions = append(sessions, &HarnessMemorySession{HarnessMemoryWork: work, RunId: agent.run.Id(), AgentId: agent.id, Name: agent.cardName()})
		}
	}
	return sessions, nil
}
