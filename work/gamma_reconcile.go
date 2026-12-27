package work

import (
	"context"
	"errors"
	"fmt"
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
