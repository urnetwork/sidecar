// The budgets a call is held to at the broker (DESIGN-COMPUTE §9.4, §16.4, §16.5), beside its network's balance: §16.5's
// defaults by who calls, as the network's signed policy changes them, and for an agents' enclave its own budget across
// its incarnations.
//
//	a call's lines   from the verified state the guard read: an agent's, an untagged device's own and its ceiling, or a
//	                 tagged sidecar's own, and the sidecar's, its member's and its network's, which only a policy caps
//	a policy's       the compute block's rows that bind the caller (sidecar.ComputePolicyBudgetsBinding), read as the
//	                 device reads them (sidecar.ComputeBudgetsFor): per agent and per subject in place of the defaults of
//	                 their period, per member and per network beside them, the smallest where two rows cap one budget.
//	                 A row caps what its budget counts, so one per network caps the whole network's spend for the
//	                 callers its subjects name. Community's api holds no projection, so its calls have the defaults
//	                 alone (owner decision 816)
//	an enclave's     its calls count to its sponsor (ComputeCaller.ChargedMemberId), and its own budget is the
//	                 enclave's, not the incarnation's: a stopped or lost incarnation's successor has only what the
//	                 others left of the day and the month, so a restart never opens a fresh one
//	counted lines    every hold carries a line for every budget its caller counts to, uncapped where nothing caps it,
//	                 and a rebuild and a late settlement count the same ones, for every subject of the network and not
//	                 the caller's class alone. So a budget an admin writes in the middle of a month binds what the month
//	                 spent before it, and one taken away leaves the defaults' counters whole

package computeservice

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The lines a rebuild counts every operation and booked day of a network by, and a settlement whose hold is gone counts
// its charge by: every budget's, whatever the network's policy caps.
func computeCountedBudgets(ledger *model.ComputeLedgerSettings) controller.ComputeBudgetLines {
	return func(ctx context.Context, subjects *controller.ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
		lines, err := model.ComputeDefaultCountedLines(ledger, &model.ComputeBudgetCaller{
			SidecarId: subjects.SidecarId, AgentId: subjects.AgentId,
		}, subjects.MemberId)
		if err != nil {
			return nil, err
		}
		// one that names no member was a tagged sidecar's, whose own budget is the tagged one
		var untaggedId *sidecar.Id
		if subjects.MemberId != nil {
			untaggedId = &subjects.SidecarId
		}
		return append(lines, model.ComputePolicyCountedLines(subjects.NetworkId, untaggedId, subjects.MemberId)...), nil
	}
}

// The policy's budget rows that bind caller at now; none on Community, whose broker holds no projection.
func computePolicyBudgets(caller *ComputeCaller, now time.Time) []*protocol.AclComputeBudgetRow {
	if caller.Community || caller.Snapshot == nil {
		return nil
	}
	return sidecar.ComputePolicyBudgetsBinding(caller.Snapshot.Acl, sidecar.AclSidecarSubject(caller.SidecarId), now)
}

// One call's budgets, before its hold.
type computeCallBudgets struct {
	networkId sidecar.Id
	caller    *model.ComputeBudgetCaller
	// The member the call counts to (ComputeCaller.ChargedMemberId), nil for none.
	memberId *sidecar.Id
	// The policy's rows that bind the caller (computePolicyBudgets).
	policy []*protocol.AclComputeBudgetRow
	// An agents' enclave's other incarnations this month (computeEnclaveIncarnationIds), nil for any other caller.
	incarnationIds []sidecar.Id
}

// Every line the call counts to, each once, at the cap the defaults and the policy give it.
func (self *computeCallBudgets) capped(ledger *model.ComputeLedgerSettings) ([]*model.ComputeBudgetLine, error) {
	lines, err := model.ComputeDefaultBudgetLines(ledger, self.caller)
	if err != nil {
		return nil, err
	}
	var untaggedId *sidecar.Id
	call := &sidecar.ComputeBudgetCall{
		SidecarId: self.caller.SidecarId, AgentId: self.caller.AgentId, Tagged: self.caller.Tagged, Policy: self.policy,
	}
	if !self.caller.Tagged {
		untaggedId = &self.caller.SidecarId
	}
	if self.memberId != nil {
		call.MemberId = *self.memberId
	}
	lines = append(lines, model.ComputePolicyCountedLines(self.networkId, untaggedId, self.memberId)...)
	capped := map[*model.ComputeBudgetLine]bool{}
	// no defaults here, which are the ledger's settings and in lines already, and no raise, which the script reads
	for _, budget := range sidecar.ComputeBudgetsFor(call, &sidecar.BudgetSettings{}, time.Time{}) {
		capNanoUsd := int64(min(budget.CapNanoUsd, uint64(model.ComputeBudgetUncappedNanoUsd)))
		for _, line := range lines {
			if uint32(line.Period) != uint32(budget.Period) {
				continue
			}
			switch {
			case line.Budget == budget.Name && capped[line]:
				line.CapNanoUsd = min(line.CapNanoUsd, capNanoUsd)
			case line.Budget == budget.Name:
				line.CapNanoUsd = capNanoUsd
				capped[line] = true
			case budget.Name == sidecar.ComputeBudgetNameSubject &&
				(line.Budget == model.ComputeBudgetDevice || line.Budget == model.ComputeBudgetCeiling):
				// an untagged device's own by the policy stands in for its defaults of the period, which only count
				line.CapNanoUsd = model.ComputeBudgetUncappedNanoUsd
			}
		}
	}
	return lines, nil
}

// The lines the call's hold is checked against: an enclave's own names its other incarnations beside it, whose counters
// the hold's script reads as it checks the cap. So two of its incarnations calling at once share one room, and a raise a
// person approved is the whole enclave's cap for the period, never what one incarnation may add to the others' spend.
func (self *computeCallBudgets) lines(ledger *model.ComputeLedgerSettings) ([]*model.ComputeBudgetLine, error) {
	lines, err := self.capped(ledger)
	if err != nil {
		return nil, err
	}
	if len(self.incarnationIds) == 0 {
		return lines, nil
	}
	beside := &model.ComputeBudgetBeside{SubjectIds: self.incarnationIds}
	for _, line := range lines {
		if line.Budget == model.ComputeBudgetTagged {
			line.Beside = beside
		}
	}
	return lines, nil
}

// The other incarnations of the enclave caller is one of, revoked ones among them, whose admissions reached into now's
// UTC month: nil for a caller that is none, and false where the verified state that names them is not there to read.
func computeEnclaveIncarnationIds(caller *ComputeCaller, now time.Time) ([]sidecar.Id, bool) {
	if !caller.EnclaveIncarnation {
		return nil, true
	}
	if caller.Snapshot == nil || caller.Snapshot.Config == nil || caller.EnclaveTagId == (sidecar.Id{}) {
		return nil, false
	}
	ids := []sidecar.Id{}
	for _, id := range caller.Snapshot.Config.AgentsEnclaveIncarnationIds(caller.EnclaveTagId, model.ComputeUtcMonth(now).UnixMilli()) {
		if id != caller.SidecarId {
			ids = append(ids, id)
		}
	}
	return ids, true
}
