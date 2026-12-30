//go:build !ios_extension && !sidecar_http

// The names that agents here have to themselves (DESIGN-COMPUTE §20.5, R-SKILL-2, §20.14). A name's card, status, inbox,
// repo and budgets are one for each device, whichever run is under it, and both devices hold a child on another device to a
// status that names its parent's run (childAncestryRefusal). So two agents under one name end each other's children:
//
//	unnamed   an agent that its caller gave no name, as a person's session or a connected harness's subagent: it takes the
//	          first of agent, agent-2, ... that no agent which is open here has, or which a restart takes up again later.
//	          The next one has the name again once its agent is closed, so there are only as many cards and repos as agents
//	          were open at once. Past SkillSettings.NameSuffixMax of them it shares, since no start is refused for a name.
//	          One whose person said something first is named by those words in place of agent, and numbered alike
//	carried   an agent that stands for a subagent on another device (harness_subagent_remote.go)
//	named     an agent that its caller named has the name's card, whoever else is under it
//
// Safe for concurrent use.

package sidecar

import (
	"maps"
	"sync"
)

// AgentRegisterArgs.TakeName for holder, an agent that was given no name: see the file header. The name is holder's until
// leaveName, which comes once the agent is open under it or did not start.
func (self *Harness) takeUnnamed(holder any) func(name AgentName) bool {
	openNames := sync.OnceValue(self.openRunNames)
	return func(name AgentName) bool {
		return !openNames()[string(name)] && self.holdName(name, holder)
	}
}

// Takes name for holder in place of the one it held, false where an agent here has it, one that still closes among them,
// or another start does.
func (self *Harness) holdName(name AgentName, holder any) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if other, held := self.heldNames[name]; held && other != holder {
		return false
	}
	for _, agent := range self.agents {
		if agent.name == string(name) {
			return false
		}
	}
	self.leaveNameWithLock(holder)
	if self.heldNames == nil {
		self.heldNames = map[AgentName]any{}
	}
	self.heldNames[name] = holder
	return true
}

// Gives back the name that holder held, if any.
func (self *Harness) leaveName(holder any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leaveNameWithLock(holder)
}

// leaveName with the Harness's stateLock held.
func (self *Harness) leaveNameWithLock(holder any) {
	maps.DeleteFunc(self.heldNames, func(name AgentName, other any) bool { return other == holder })
}
