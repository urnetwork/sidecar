package work

import (
	"context"
	"fmt"
)

// The taskworker host installs the balance run through ComputeJobDeps. The registry cannot import
// the compute engine (§4.4). An unconfigured worker must fail the task so the scheduler retries it.
func init() {
	// Those unbuilt chains scheduled only argument-free ticks. Acknowledge exactly those ticks
	// without requesting more work. Unexpected payloads still fail visibly.
	for _, name := range []string{ComputeJobCanary, ComputeJobGammaMint, ComputeJobGammaSpend} {
		RegisterJob(&Job{Name: name, Run: func(ctx context.Context, args []byte) ([]byte, error) {
			if len(args) != 0 {
				return nil, fmt.Errorf("%w: unexpected arguments for retired %s", ErrComputeJobArgs, name)
			}
			return nil, ctx.Err()
		}})
	}

	RegisterJob(&Job{Name: ComputeJobProviderBalance, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		if len(args) != 0 {
			return nil, fmt.Errorf("%w: compute_provider_balance takes no arguments", ErrComputeJobArgs)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deps := computeJobDeps.Load()
		if deps == nil || deps.ProviderBalanceRun == nil {
			return nil, fmt.Errorf("%w: no provider balance run", ErrComputeJobDepsNotInstalled)
		}
		return nil, deps.ProviderBalanceRun(ctx)
	}})
}
