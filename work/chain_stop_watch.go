// Hourly wallet check (QD-1774). The worker installs a read and
// an operator page, never a signer or a provider transfer function.
package work

import (
	"context"
	"fmt"
)

// A stale tick on an unconfigured worker is retried without performing any work.
func init() {
	RegisterJob(&Job{Name: ComputeJobChainStopWatch, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		if len(args) > 0 {
			return nil, fmt.Errorf("%w: compute_chain_stop_watch takes no arguments", ErrComputeJobArgs)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deps := computeJobDeps.Load()
		if deps == nil || deps.ChainStopWatchRun == nil {
			return nil, fmt.Errorf("%w: no wallet count reader", ErrComputeJobDepsNotInstalled)
		}
		return nil, deps.ChainStopWatchRun(ctx)
	}})
}
