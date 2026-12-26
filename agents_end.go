//go:build !ios_extension && !sidecar_http

// A person ends one of their agents on this device (DESIGN-COMPUTE §20.5; DESIGN §5.5, owner decision 285):
//
//	key      the agent's subkey is deleted and its tombstone stays (Sidecar.AgentRevoke), so nothing is signed for it
//	         here any more. What it signed before stays checkable until its certificate runs out
//	runs     what it works on now in this daemon's or app's own Harness is stopped, as by the person's own Stop. A session
//	         of another program, as Claude Code, is that program's to stop: it goes on without this agent's name
//	card     retired, so it leaves the lists. Offline this waits for the upkeep's next pass (agents_upkeep.go), as the
//	         messages it still had waiting are dropped by the outbox's next flush and not sent (agents_outbox.go)
//
// Only the device that an agent works on holds its key, so only there it ends. An agent that starts under the name later
// is a new one, with an id and a key of its own. The act is the person's: ur agents revoke confirms it on /dev/tty, an
// app in its own window, and no tool of an agent's calls it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// No agent of the name has a key on this device: it works on another, it ended before, or there never was one.
var ErrAgentNotHere = errors.New("agents: no agent of that name works on this device; end an agent on the device it works on")

// What ending an agent did.
type AgentEnd struct {
	Name AgentName `json:"name"`
	// How many of its runs were at work here and are stopped.
	Stopped int `json:"stopped"`
	// It left the lists. False while the network can't be reached: the device sees to it later.
	Retired bool `json:"retired"`
}

// Ends the agent of the name on this device: see the file header. The key goes first, so a failure after it leaves an
// agent that signs nothing.
func (self *Sidecar) EndAgent(ctx context.Context, name string) (*AgentEnd, error) {
	settings := self.settings.Skill
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	agentName, err := ParseAgentName(name, settings)
	if err != nil {
		return nil, err
	}
	if agentName == AgentNameMe {
		// the person's own name among their agents, which no agent has
		return nil, fmt.Errorf("%w: %s", ErrAgentNotHere, agentName)
	}
	agentId, err := self.resolveAgentId(string(agentName), false)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, fmt.Errorf("%w: %s", ErrAgentNotHere, agentName)
	}
	if err != nil {
		return nil, err
	}
	if err := self.AgentRevoke(agentId); err != nil {
		return nil, err
	}
	end := &AgentEnd{Name: agentName}
	if harness := self.builtHarness(); harness != nil {
		for _, agent := range harness.Agents() {
			// a run has an id of its own, and its agent's name
			if agent.Name() != string(agentName) {
				continue
			}
			if agent.Running() {
				end.Stopped += 1
			}
			agent.AbortAs(HarnessPersonOrigin())
		}
	}
	client, err := self.AgentsClient()
	if err == nil {
		_, err = client.RetireRevoked(ctx)
	}
	end.Retired = err == nil
	if err != nil {
		self.log.Warningf("[agents]an ended agent's card is not retired yet: %v", err)
		self.tellAgentsUpkeep(func(upkeep *agentsUpkeep) chan struct{} { return upkeep.ended })
	}
	return end, nil
}
