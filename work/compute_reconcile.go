package work

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// compute_reconcile (DESIGN-COMPUTE §10.7, §14.5): daily at 04:00 UTC, the day before; one started earlier in the day
// takes the day before that, whose bill is due. The host installs the provider
// report and any step beside it, since the registry cannot import the compute engine (§4.4). A run that fails continues
// with its day in its args, so a retry past midnight reports the same day and leaves the next to the next run.
func init() {
	RegisterJob(&Job{Name: ComputeJobReconcile, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		deps := computeJobDeps.Load()
		if deps == nil || deps.ReconcileRun == nil {
			return nil, fmt.Errorf("%w: no provider reconciliation run", ErrComputeJobDepsNotInstalled)
		}
		clock, err := operator.GlobalEnv().Clock()
		if err != nil {
			return nil, err
		}
		now := clock.Now()
		day := model.ComputeReconcileDayDue(now, computeJobSettings().ReconcileTimeOfDay)
		if len(args) != 0 {
			day, err = time.Parse(time.DateOnly, string(args))
			if err != nil || !model.ComputeReconcileDayClosed(day, now) {
				return nil, fmt.Errorf("%w: compute_reconcile takes a UTC day that has ended, not %q", ErrComputeJobArgs, args)
			}
		}
		if err := ComputeReconcileTask(ctx, day, now, deps.ReconcileRun, deps.ReconcileSteps...); err != nil {
			return ComputeReconcileJobArgs(day), err
		}
		return nil, nil
	}})
}

// A run's args for compute_reconcile: the UTC day it reports.
func ComputeReconcileJobArgs(day time.Time) []byte {
	return []byte(day.UTC().Format(time.DateOnly))
}
