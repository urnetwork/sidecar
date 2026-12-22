// The budgets a call is held to at the broker (DESIGN-COMPUTE §9.4, §16.4, §16.5), beside its network's balance: §16.5's
// defaults by who calls, and for an agents' enclave its own budget across its incarnations.
//
//	a call's lines   from the verified state the guard read: an agent's, an untagged device's own and its ceiling, or a
//	                 tagged sidecar's own. A network whose policy names budgets is refused budget, an enclave's calls
//	                 among them, until the ledger reads a policy's (model.ErrComputeBudgetsUnread), so no call passes a
//	                 cap its sponsor's network set
//	an enclave's     its calls count to its sponsor (ComputeCaller.ChargedMemberId), and its own budget is the
//	                 enclave's, not the incarnation's: a stopped or lost incarnation's successor has only what the
//	                 others left of the day and the month, so a restart never opens a fresh one
//	counted lines    a rebuild's and a late settlement's, for every subject of the network and not the caller's class
//	                 alone (model.ComputeDefaultCountedLines), so a cache one sidecar's call rebuilds keeps what the
//	                 others spent

package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// An enclave's other incarnations' spend could not be read, so nothing is held for it.
var errComputeBudgetsUncounted = errors.New("compute budgets: the projection that counts an enclave's incarnations does not stand")

// The lines a rebuild counts every operation and booked day of a network by, and a settlement whose hold is gone counts
// its charge by. A policy that names budgets is refused, as every call is.
func computeCountedBudgets(ledger *model.ComputeLedgerSettings, policyNamesBudgets bool) controller.ComputeBudgetLines {
	return func(ctx context.Context, subjects *controller.ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
		return model.ComputeDefaultCountedLines(ledger, &model.ComputeBudgetCaller{
			SidecarId: subjects.SidecarId, AgentId: subjects.AgentId, PolicyNamesBudgets: policyNamesBudgets,
		}, subjects.MemberId)
	}
}

// One call's budgets, before its hold.
type computeCallBudgets struct {
	networkId sidecar.Id
	caller    *model.ComputeBudgetCaller
	// An agents' enclave's other incarnations this month (computeEnclaveIncarnationIds), nil for any other caller.
	incarnationIds []sidecar.Id
	// What a rebuild before the read counts by.
	counted controller.ComputeBudgetLines
}

// The lines the call's hold is checked against, an enclave's own less what its other incarnations count this day and
// month. Their counters are read only from a projection that stands: a lost or marked one is rebuilt first, and one
// that cannot be is an error, never an unspent budget.
func (self *computeCallBudgets) lines(env operator.Env, ctx context.Context, ledger *model.ComputeLedgerSettings) ([]*model.ComputeBudgetLine, error) {
	lines, err := model.ComputeDefaultBudgetLines(ledger, self.caller)
	if err != nil || len(self.incarnationIds) == 0 {
		return lines, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	read := func() (*model.ComputeBudgetCounted, bool, error) {
		return model.ComputeProjectionBudgetCounted(env, ctx, ledger, self.networkId, self.incarnationIds, model.ComputeBudgetTagged, clock.Now())
	}
	counted, found, err := read()
	if err == nil && !found {
		if _, err = controller.ComputeRebuild(env, ctx, ledger, self.networkId, self.counted); err == nil {
			counted, found, err = read()
		}
	}
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errComputeBudgetsUncounted
	}
	for _, line := range lines {
		if line.Budget != model.ComputeBudgetTagged {
			continue
		}
		switch line.Period {
		case model.ComputeBudgetPeriodDay:
			line.CapNanoUsd = max(0, line.CapNanoUsd-counted.DayNanoUsd)
		case model.ComputeBudgetPeriodMonth:
			line.CapNanoUsd = max(0, line.CapNanoUsd-counted.MonthNanoUsd)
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
