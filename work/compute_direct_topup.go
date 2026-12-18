// Hourly direct-USD account read (QD-1797). The worker installs a read and
// an operator page, never a signer or a provider transfer function.
package work

import (
	"context"
	"fmt"
)

// A stale tick on an unconfigured worker is retried without performing any work.
func init() {
	RegisterJob(&Job{Name: ComputeJobDirectTopUp, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		if len(args) > 0 {
			return nil, fmt.Errorf("%w: compute_direct_topup takes no arguments", ErrComputeJobArgs)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deps := computeJobDeps.Load()
		if deps == nil || deps.DirectTopUpRun == nil {
			return nil, fmt.Errorf("%w: no direct top-up read", ErrComputeJobDepsNotInstalled)
		}
		return nil, deps.DirectTopUpRun(ctx)
	}})
}
