//go:build !ios_extension && !sidecar_http && !js

// The raises a person approved, on the device that asked (DESIGN-COMPUTE §16.3, §16.4). The broker lifts its own cap
// when kind 21's use reaches it. The device's ledger holds the same caps ahead of the broker, so it reads the same
// answer: from the use as it completes, and after a restart from the approval ledger's outcomes. A raise lifts its
// subject's budgets of its period until that period ends. A run's and a grant's are not the ledger's to lift.
//
// ComputeBudgets is the device's view for `ur compute budget`: each budget this device counts, its cap and its room.

package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// When the broker took answer's raise, whose UTC day or month it lifts: a lost answer can reach the device in a later
// one. An answer that does not say is taken when it completed.
func computeBudgetRaiseTime(answer *protocol.ComputeBudgetRaiseAnswer, completed time.Time) time.Time {
	if createMs := answer.GetCreateMs(); 0 < createMs {
		return time.UnixMilli(createMs)
	}
	return completed
}

// The budgets answer lifts on sidecarId's device, completed at at; none for a raise the ledger does not hold.
func computeBudgetRaisesOf(answer *protocol.ComputeBudgetRaiseAnswer, sidecarId Id, at time.Time) []*ComputeBudgetRaise {
	period := ComputeBudgetPeriod(answer.GetPeriod())
	subjectId, err := IdFromBytes(answer.GetSubjectId())
	if err != nil || answer.GetDeviceOnly() || (period != ComputeBudgetPeriodDay && period != ComputeBudgetPeriodMonth) {
		return nil
	}
	_, endsMs := budgetLedgerWindow(&ComputeBudget{Period: period}, computeBudgetRaiseTime(answer, at))
	names := []string{ComputeBudgetNameAgent}
	if subjectId == sidecarId {
		names = []string{ComputeBudgetNameDevice, ComputeBudgetNameCeiling, ComputeBudgetNameSubject, ComputeBudgetNameTagged}
	}
	raises := []*ComputeBudgetRaise{}
	for _, name := range names {
		raises = append(raises, &ComputeBudgetRaise{
			Name: name, SubjectId: subjectId, Period: period, CapNanoUsd: answer.GetAmount(),
			NotAfter: time.UnixMilli(min(endsMs, answer.GetExpireMs())),
		})
	}
	return raises
}

// Every raise the ledger's finished kind-21 uses answered. A file that does not read lifts nothing.
func (self *ApprovalLedger) budgetRaises(sidecarId Id) ([]*ComputeBudgetRaise, error) {
	approvalIds, err := self.approvalIds()
	if err != nil {
		return nil, err
	}
	raises := []*ComputeBudgetRaise{}
	for _, approvalId := range approvalIds {
		state, err := self.State(approvalId)
		if err != nil {
			continue
		}
		for _, reserve := range state.Reserves {
			outcome := state.Outcome(reserve.ActionId)
			if outcome == nil || outcome.State != ApprovalOutcomeDone || len(outcome.EffectRef) == 0 {
				continue
			}
			action, err := ParseStoredCanonicalAction(reserve.Canonical)
			if err != nil || SidecarActionKind(action.Action.GetKind()) != SidecarActionComputeBudgetRaise {
				continue
			}
			if answer, err := ParseComputeBudgetRaiseReference(outcome.EffectRef); err == nil {
				raises = append(raises, computeBudgetRaisesOf(answer, sidecarId, time.UnixMilli(outcome.Millis))...)
			}
		}
	}
	return raises, nil
}

// The raises identity's network approved for this device, in force or not. The approval ledger is read once; until it
// reads, no cap rises.
func (self *sidecarBudgets) raisesOf(identity *SidecarIdentity) []*ComputeBudgetRaise {
	self.stateLock.Lock()
	kept := self.raises[identity.NetworkId]
	self.stateLock.Unlock()
	if kept != nil && kept.loaded {
		return kept.list
	}
	stored := []*ComputeBudgetRaise{}
	ledger, err := self.sidecar.ApprovalLedger()
	if err == nil {
		stored, err = ledger.budgetRaises(identity.SidecarId)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept = self.raises[identity.NetworkId]
	if kept == nil {
		kept = &sidecarBudgetRaises{}
	}
	if err == nil && !kept.loaded {
		kept = &sidecarBudgetRaises{loaded: true, list: append(slices.Clone(stored), kept.list...)}
		self.raises[identity.NetworkId] = kept
	}
	return kept.list
}

// Takes one completed raise. The list is replaced, never edited, so a reader keeps its own.
func (self *sidecarBudgets) noteRaise(identity *SidecarIdentity, answer *protocol.ComputeBudgetRaiseAnswer) {
	now := self.sidecar.clock.Now()
	raised := computeBudgetRaisesOf(answer, identity.SidecarId, now)
	if len(raised) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.raises[identity.NetworkId]
	if kept == nil {
		kept = &sidecarBudgetRaises{}
	}
	list := slices.DeleteFunc(slices.Clone(kept.list), func(raise *ComputeBudgetRaise) bool {
		return !now.Before(raise.NotAfter)
	})
	self.raises[identity.NetworkId] = &sidecarBudgetRaises{loaded: kept.loaded, list: append(list, raised...)}
}

// One network's raises, and whether the approval ledger's are among them.
type sidecarBudgetRaises struct {
	loaded bool
	list   []*ComputeBudgetRaise
}

// The broker's answer to a use of this device's. The effect and its lookup both tell it.
func (self *Sidecar) noteComputeBudgetRaise(answer *protocol.ComputeBudgetRaiseAnswer) {
	budgets, err := sidecarComputeComponent[sidecarBudgets](self, budgetComponentName)
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return
	}
	budgets.noteRaise(identity, answer)
}

// One budget this device counts.
type ComputeBudgetRow struct {
	// The budget's name: agent, device, ceiling, subject or tagged.
	Subject   string `json:"subject"`
	SubjectId Id     `json:"subject_id"`
	// The agent's name while it runs here; empty for the device's own budgets and for an agent that ended.
	Name string `json:"name,omitempty"`
	// day or month.
	Period      string `json:"period"`
	CapNanoUsd  int64  `json:"cap_nano_usd"`
	LeftNanoUsd int64  `json:"left_nano_usd"`
	// When an approved raise stops lifting it, ms since the epoch; 0 for a cap no raise lifted.
	RaisedUntilMs int64 `json:"raised_until_ms,omitempty"`
}

// The device's budgets now: its own, then those of agentId, or of each agent it runs, spent for or raised where nil.
// What is left is what this device recorded; the broker holds every cap whole.
func (self *Sidecar) ComputeBudgets(agentId *Id) ([]*ComputeBudgetRow, error) {
	budgets, err := sidecarComputeComponent[sidecarBudgets](self, budgetComponentName)
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	ledger, err := budgets.ledger(identity.NetworkId)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	// with no Harness no agent runs here, and the tallies and raises still name theirs
	locals, _ := self.programLocalAgents()
	known, names := computeBudgetAgents(ledger.agents(now), locals, budgets.raisesOf(identity), now)
	agentIds := []*Id{nil}
	if agentId != nil {
		agentIds = append(agentIds, agentId)
	} else {
		for _, id := range known {
			agentIds = append(agentIds, &id)
		}
	}
	rows := []*ComputeBudgetRow{}
	seen := map[string]bool{}
	for _, id := range agentIds {
		call, err := self.computeBudgetCall(id, now)
		if err != nil {
			return nil, err
		}
		for _, budget := range ComputeBudgetsFor(call, self.settings.Budget, now) {
			if !budget.DeviceCounts || seen[budget.Key()] {
				continue
			}
			seen[budget.Key()] = true
			row := &ComputeBudgetRow{
				Subject: budget.Name, SubjectId: budget.SubjectId, Period: budget.Period.String(),
				CapNanoUsd: int64(budget.CapNanoUsd), LeftNanoUsd: int64(ledger.Room(budget)),
			}
			if budget.Name == ComputeBudgetNameAgent {
				row.Name = names[budget.SubjectId]
			}
			if !budget.RaisedUntil.IsZero() {
				row.RaisedUntilMs = budget.RaisedUntil.UnixMilli()
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// The agents the device knows by its tallies, its Harness and its raises, in id order, and the names of those that run
// here. Each is the id its calls are charged to: the Harness's own id of a registered agent has no budget.
func computeBudgetAgents(tallied []Id, locals []*ProgramLocalAgent, raises []*ComputeBudgetRaise, now time.Time) ([]Id, map[Id]string) {
	agentIds := slices.Clone(tallied)
	names := map[Id]string{}
	for _, agent := range locals {
		if agent.billingAgentId == (Id{}) {
			continue
		}
		agentIds = append(agentIds, agent.billingAgentId)
		if !agent.subagent {
			names[agent.billingAgentId] = agent.Name
		}
	}
	for _, raise := range raises {
		if raise.Name == ComputeBudgetNameAgent && now.Before(raise.NotAfter) {
			agentIds = append(agentIds, raise.SubjectId)
		}
	}
	slices.SortFunc(agentIds, func(a, b Id) int { return a.Cmp(b) })
	return slices.Compact(agentIds), names
}
