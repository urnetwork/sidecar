//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"cmp"
	"slices"
)

// One open native agent in a receiving Harness's management listing.
type HarnessManageAgent struct {
	Name   string     `json:"name"`
	Id     Id         `json:"id"`
	Model  string     `json:"model"`
	Run    Id         `json:"run"`
	Parent *Id        `json:"parent,omitempty"`
	Status AgentState `json:"status"`
}

// The agent metadata returned by ur_list_agents.
type HarnessManageListReply struct {
	Agents []HarnessManageAgent `json:"agents"`
}

// Copies the live metadata owned by this Harness. No record or directory read is needed.
func (self *Harness) manageListAgents() (HarnessManageListReply, error) {
	agents, err := func() ([]*harnessAgent, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, ErrHarnessClosed
		}
		agents := make([]*harnessAgent, 0, len(self.agents))
		for _, agent := range self.agents {
			if agent.harness == self {
				agents = append(agents, agent)
			}
		}
		return agents, nil
	}()
	if err != nil {
		return HarnessManageListReply{}, err
	}
	rows := make([]HarnessManageAgent, 0, len(agents))
	for _, agent := range agents {
		if row, open := agent.manageListRow(); open {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, func(a, b HarnessManageAgent) int {
		if order := cmp.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return bytes.Compare(a.Id[:], b.Id[:])
	})
	return HarnessManageListReply{Agents: rows}, nil
}

// Samples the open agent's current model and activity under its state lock.
func (self *harnessAgent) manageListRow() (HarnessManageAgent, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.run == nil {
		return HarnessManageAgent{}, false
	}
	row := HarnessManageAgent{Name: self.name, Id: self.id, Model: self.model, Run: self.run.Id(), Status: AgentStateIdle}
	if self.running {
		row.Status = AgentStateWorking
	} else if self.paused != nil {
		row.Status = AgentStateWaiting
	}
	if parent := self.parent; parent != nil && parent.harness == self.harness {
		parentId := parent.id
		row.Parent = &parentId
	}
	return row, true
}
