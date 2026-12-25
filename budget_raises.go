//go:build !ios_extension && !sidecar_http && !js

// The raises a person approved, on the device that asked (DESIGN-COMPUTE §16.3, §16.4). The broker lifts its own cap
// when kind 21's use reaches it. The device's ledger holds the same caps ahead of the broker, so it reads the same
// answer: from the use as it completes, and after a restart from the approval ledger's outcomes. A raise lifts its
// subject's budgets of its period until that period ends. A run's is not the ledger's to lift. A gateway grant's names
// its agent beside it, whose budgets it lifts here and at the broker (QD-1436), and the grant keeps its approval, by which
// the same raise lifts the grant's own amount for as long, however late the person approved it.
//
// filedBudgetRaises is what a raise asked for again is matched to: the approvals that can still answer it.
//
// ComputeBudgets is the device's view for `ur compute budget`: each budget this device counts, its gateway grants' among
// them, its cap and its room.

package sidecar

import (
	"errors"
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
	// zero for an answer that names none
	approvalId, _ := IdFromBytes(answer.GetApprovalId())
	raises := []*ComputeBudgetRaise{}
	for _, name := range names {
		raises = append(raises, &ComputeBudgetRaise{
			Name: name, SubjectId: subjectId, Period: period, CapNanoUsd: answer.GetAmount(),
			NotAfter: time.UnixMilli(min(endsMs, answer.GetExpireMs())), ApprovalId: approvalId,
		})
	}
	return raises
}

// Whether action's raise, taken at taken, has ended by now: a day's or a month's with its UTC period, a gateway grant's
// with its agent's. One that names no agent, as a grant's did before QD-1436, stands, and a run's budget ends with the run.
func budgetRaiseEnded(action *StoredCanonicalAction, taken time.Time, now time.Time) bool {
	budget := action.Action.GetBudget()
	period := ComputeBudgetPeriod(budget.GetPeriod())
	if len(budget.GetAgentId()) == 0 || (period != ComputeBudgetPeriodDay && period != ComputeBudgetPeriodMonth) {
		return false
	}
	_, endsMs := budgetLedgerWindow(&ComputeBudget{Period: period}, taken)
	return endsMs <= now.UnixMilli()
}

// Whether the raise a use of action answered, completed at completed, has ended by now.
func budgetRaiseAnswerEnded(action *StoredCanonicalAction, effectRef []byte, completed time.Time, now time.Time) bool {
	// nil for a reference that does not read, which says no time of its own
	answer, _ := ParseComputeBudgetRaiseReference(effectRef)
	return budgetRaiseEnded(action, computeBudgetRaiseTime(answer, completed), now)
}

// The raises filed for args' run and agent that can still answer args, newest first. One approval lifts a budget once:
// an ask made again after the raise ended, or after it came to nothing, is a new one, which a person decides. An ask
// that names the approval it waits for reads that one however it came out.
func (self *ApprovalGate) filedBudgetRaises(args *ComputeBudgetRaiseArgs) []*StoredCanonicalAction {
	now := self.args.Clock.Now()
	actions := []*StoredCanonicalAction{}
	for _, request := range self.inbox.filedRequests(SidecarActionComputeBudgetRaise, args.RunId, args.RunAgentId) {
		approvalId := request.ApprovalId()
		if args.ApprovalId != nil {
			if approvalId == *args.ApprovalId {
				actions = append(actions, request.Action)
			}
			continue
		}
		// a file that does not read answers nothing (D-CORE-15)
		state, err := self.args.Ledger.State(approvalId)
		if err == nil && budgetRaiseAnswers(state, request, self.inbox.logCancelled(approvalId), args, now) {
			actions = append(actions, request.Action)
		}
	}
	return actions
}

// Whether request, as state holds it, can still answer args at now.
func budgetRaiseAnswers(state *ApprovalLedgerState, request *StoredApprovalRequest, logCancelled bool, args *ComputeBudgetRaiseArgs, now time.Time) bool {
	status := approvalStatusOf(state, request, logCancelled, now)
	asked := args.RunId != nil || args.RunAgentId != nil
	actionId := request.Action.ActionId(request.ApprovalId())
	if state.FindReserve(actionId[:]) != nil {
		outcome := state.Outcome(actionId[:])
		if outcome == nil || !outcome.State.final() {
			// the gate finishes this use, or past its time asks the broker what came of it, unless whatever that is has
			// ended: the broker takes it before its expiry
			return !budgetRaiseEnded(request.Action, status.NotAfter, now)
		}
		if outcome.State != ApprovalOutcomeDone {
			return false
		}
		if ComputeBudgetPeriod(request.Action.Action.GetBudget().GetPeriod()) == ComputeBudgetPeriodRun {
			// which run a person's own ask raised, nothing here says
			return asked
		}
		return !budgetRaiseAnswerEnded(request.Action, outcome.EffectRef, time.UnixMilli(outcome.Millis), now)
	}
	switch status.State {
	case ApprovalStatusPending, ApprovalStatusApproved:
		return true
	case ApprovalStatusDenied, ApprovalStatusCancelled:
		// a person's no stops a run's or an agent's ask, and never the person's own next one
		return asked
	}
	return false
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
	// The budget's name: agent, device, ceiling, subject, tagged or grant.
	Subject   string `json:"subject"`
	SubjectId Id     `json:"subject_id"`
	// The agent's name while it runs here, or the harness and agent label of a gateway grant; empty for the device's own
	// budgets and for an agent that ended.
	Name string `json:"name,omitempty"`
	// day or month.
	Period      string `json:"period"`
	CapNanoUsd  int64  `json:"cap_nano_usd"`
	LeftNanoUsd int64  `json:"left_nano_usd"`
	// When an approved raise stops lifting it, ms since the epoch; 0 for a cap no raise lifted.
	RaisedUntilMs int64 `json:"raised_until_ms,omitempty"`
}

// The gateway grants that stand on sidecar's network, on a build that serves a gateway (gateway_grant.go).
var computeBudgetGrantSource func(sidecar *Sidecar) ([]*ComputeBudgetGrant, error)

// This device's gateway grants, none on a build without a gateway.
func (self *Sidecar) computeBudgetGrants() ([]*ComputeBudgetGrant, error) {
	if computeBudgetGrantSource == nil {
		return nil, nil
	}
	return computeBudgetGrantSource(self)
}

// The grant a call spends, nil for a call under none. An error where the grant no longer stands, or its store does not
// read: a call never passes a budget it has not read.
func (self *Sidecar) computeBudgetGrantOf(budget *InferBudgetRef) (*ComputeBudgetGrant, error) {
	if budget == nil || budget.Kind != InferBudgetGrant || computeBudgetGrantSource == nil {
		return nil, nil
	}
	grants, err := self.computeBudgetGrants()
	if err != nil {
		return nil, err
	}
	for _, grant := range grants {
		if grant.Id == budget.Id {
			return grant, nil
		}
	}
	return nil, errors.New("the gateway grant was revoked or has expired")
}

// The device's budgets now: its own, then those of agentId, or of each agent it runs, spent for or raised where nil, and
// then its gateway grants'. What is left is what this device recorded; the broker holds every cap whole.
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
	if agentId != nil {
		return rows, nil
	}
	grants, err := self.computeBudgetGrants()
	if err != nil {
		self.log.Warningf("[infer]the gateway grants' budgets do not read, so the device's are listed without them: %v", err)
		return rows, nil
	}
	for _, grant := range grants {
		call, err := self.computeBudgetCall(&grant.AgentId, now)
		if err != nil {
			return nil, err
		}
		call.Grant = grant
		rows = append(rows, computeBudgetGrantRows(grant, ComputeBudgetsFor(call, self.settings.Budget, now), ledger)...)
	}
	return rows, nil
}

// A grant's rows among budgets, those of a call made under it. Its agent may have spent outside the grant, so no more is
// left of the grant's than of its agent's.
func computeBudgetGrantRows(grant *ComputeBudgetGrant, budgets []*ComputeBudget, ledger *BudgetLedger) []*ComputeBudgetRow {
	rows := []*ComputeBudgetRow{}
	for _, budget := range budgets {
		if budget.Name != ComputeBudgetNameGrant {
			continue
		}
		left := ledger.Room(budget)
		for _, agent := range budgets {
			if agent.Name == ComputeBudgetNameAgent && agent.Period == budget.Period {
				left = min(left, ledger.Room(agent))
			}
		}
		row := &ComputeBudgetRow{Subject: budget.Name, SubjectId: grant.Id, Name: grant.Name, Period: budget.Period.String(),
			CapNanoUsd: int64(budget.CapNanoUsd), LeftNanoUsd: int64(left)}
		if !budget.RaisedUntil.IsZero() {
			row.RaisedUntilMs = budget.RaisedUntil.UnixMilli()
		}
		rows = append(rows, row)
	}
	return rows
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
