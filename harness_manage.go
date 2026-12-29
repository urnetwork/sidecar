//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"bytes"
	"cmp"
	"slices"
)

// The agent metadata returned by ur_list_agents.
type HarnessManageListReply struct {
	Agents []HarnessManageAgent `json:"agents"`
}

// Copies the live metadata owned by this Harness. No record or directory read is needed.
func (self *Harness) manageListAgents() (HarnessManageListReply, error) {
	at := clockOrReal(self.clock).Now()
	rows, err := self.manageAgentRows(func(agent *harnessAgent, row *HarnessManageAgent) {
		member, _, _ := agent.workMember(at)
		row.Status = member.Busy
	})
	if err != nil {
		return HarnessManageListReply{}, err
	}
	slices.SortFunc(rows, func(a, b HarnessManageAgent) int {
		if order := cmp.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return bytes.Compare(a.Id[:], b.Id[:])
	})
	return HarnessManageListReply{Agents: rows}, nil
}

// The open agents' rows in no order, each given to fill, nil for none. What an agent is at work on is counted from all
// that its run does, so a caller that asks only which agents stand, as a view does at each event of any of them, leaves
// it out.
func (self *Harness) manageAgentRows(fill func(agent *harnessAgent, row *HarnessManageAgent)) ([]HarnessManageAgent, error) {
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
		return nil, err
	}
	rows := make([]HarnessManageAgent, 0, len(agents))
	for _, agent := range agents {
		if row, open := agent.manageListRow(); open {
			if fill != nil {
				fill(agent, &row)
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// Samples the open agent's current model and immutable metadata under its state lock.
func (self *harnessAgent) manageListRow() (HarnessManageAgent, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.run == nil {
		return HarnessManageAgent{}, false
	}
	row := HarnessManageAgent{Name: self.cardName(), Id: self.id, Model: self.model, Run: self.run.Id()}
	if parent := self.parent; parent != nil && parent.harness == self.harness {
		parentId := parent.id
		row.Parent = &parentId
	}
	return row, true
}
