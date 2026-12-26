package work

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// A closed UTC day's reconciliation, such as the web search balance. The host supplies the run through this seam.
type ComputeReconcileStep func(ctx context.Context, day time.Time) error

// Runs the provider report and its independent steps once day has ended as of asOf. The caller selects day from
// the scheduled time so retries use the same window. Independent steps run even if an earlier one failed, up to
// cancellation.
func ComputeReconcileTask(ctx context.Context, day time.Time, asOf time.Time, providers ComputeReconcileStep, steps ...ComputeReconcileStep) error {
	if !model.ComputeReconcileDayClosed(day, asOf) {
		return fmt.Errorf("%w: reconciliation takes a UTC day that has ended", ErrComputeJobArgs)
	}
	if providers == nil {
		return fmt.Errorf("%w: no provider reconciliation run", ErrComputeJobDepsNotInstalled)
	}
	for _, step := range steps {
		if step == nil {
			return fmt.Errorf("%w: no reconciliation step", ErrComputeJobDepsNotInstalled)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	day = model.ComputeUtcDay(day)
	err := providers(ctx, day)
	for _, step := range steps {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return errors.Join(err, ctxErr)
		}
		err = errors.Join(err, step(ctx, day))
	}
	return errors.Join(err, ctx.Err())
}

// What the newest install gave.
var computeReconcileRun atomic.Pointer[ComputeReconcileStep]

// Installs the provider report compute_reconcile runs in this process (computeservice's ComputeReconcileRun, which this
// package may not import, an engine being no client package's to import, §4.4). Answers what removes it, which leaves a
// later install in place.
func InstallComputeReconcile(providers ComputeReconcileStep) func() {
	installed := &providers
	computeReconcileRun.Store(installed)
	return func() {
		computeReconcileRun.CompareAndSwap(installed, nil)
	}
}

func init() {
	RegisterJob(&Job{Name: ComputeJobReconcile, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		installed := computeReconcileRun.Load()
		if installed == nil || *installed == nil {
			return nil, fmt.Errorf("%w: no provider reconciliation run", ErrComputeJobDepsNotInstalled)
		}
		now := time.Now()
		return nil, ComputeReconcileTask(ctx, model.ComputeReconcileDayDue(now, computeJobSettings().ReconcileTimeOfDay), now, *installed)
	}})
}
