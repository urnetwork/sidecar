// compute_auto_renew's work (DESIGN-COMPUTE §14.5, §9.8; BAL-M12-11): taskworker's job, every minute at the settings'
// AutoRenewInterval, which CSRV-M12-05's registry and schedule call. A run reads the process's global Env (owner
// decision 594) and passes it to sidecar/controller's ComputeAutoRenewRun, which meters a block for each enabled network
// whose balance, holds left out, is below its T, by an indexed cursor a batch at a time. A run that examined a full
// batch answers its cursor as the args of the run that continues it at once; a pass that reached its end answers none.
//
// Each pass begins with the enclaves' months (DESIGN-SECOND-PASS.md §48.13; tier-month-reserve-shapes): those whose
// period ended are ended and renewed from the balance where it covers them, and those that end within the warning and
// that available can't cover owe their notice once (controller.ComputeEnclaveReserveRenewRun). Renewing a month from
// the balance is auto-renew's kind of work, so it rides this job's minute rather than a job of its own; a failure there
// is logged and leaves the months to the next pass, never holding back a top-up. So do the plans bought where another
// store billed one already (§48.6; controller.ComputeOtherPlanRun): the other's renewal turned off, and the network's
// plan's next bill moved past its paid days, what a store failed tried again after a wait.

package work

import (
	"context"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

func init() {
	RegisterJob(&Job{Name: ComputeJobAutoRenew, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		cursor, err := controller.ParseComputeAutoRenewCursor(args)
		if err != nil {
			return nil, err
		}
		reached, err := ComputeAutoRenewTask(ctx, computeJobSettings().Ledger, cursor)
		return controller.ComputeAutoRenewCursorArgs(reached), err
	}})
}

// One run of compute_auto_renew from cursor, nil beginning a pass, on the process's Env: the cursor its continuation
// starts from, nil once the pass reached its end.
func ComputeAutoRenewTask(ctx context.Context, settings *model.ComputeLedgerSettings, cursor *operator.Id) (*operator.Id, error) {
	if cursor == nil {
		months, err := controller.ComputeEnclaveReserveRenewRun(operator.GlobalEnv(), ctx, settings)
		if months != nil && (0 < months.EndedCount || 0 < months.WarnedCount) {
			computeJobLog().Infof("[compute_auto_renew] months: %d ended, %d renewed, %d unfunded, %d warned, %d nano-USD returned", months.EndedCount, months.RenewedCount, months.UnfundedCount, months.WarnedCount, months.ReturnedNanoUsd)
		}
		if err != nil {
			computeJobLog().Infof("[compute_auto_renew] months: %v", err)
		}
		others, err := controller.ComputeOtherPlanRun(operator.GlobalEnv(), ctx, settings)
		if others != nil {
			computeJobLog().Infof("[compute_auto_renew] other plans: %d due, %d stopped, %d moved, %d failed", others.DueCount, others.StoppedCount, others.MovedCount, others.FailedCount)
		}
		if err != nil {
			computeJobLog().Infof("[compute_auto_renew] other plans: %v", err)
		}
	}
	result, err := controller.ComputeAutoRenewRun(operator.GlobalEnv(), ctx, settings, cursor)
	if result == nil {
		return nil, err
	}
	return result.Cursor, err
}
