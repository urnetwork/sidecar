// The enclave meter runs only with the lifecycle owner's explicit installation.
// Each pass reads its own verified journal and prices. A queued request cannot
// supply either authority or select the wallet, incarnation or billing times.
package work

import (
	"context"
	"fmt"
	"sync/atomic"
)

type ComputeEnclaveMeterRun func(context.Context) error

var computeEnclaveMeterRun atomic.Pointer[ComputeEnclaveMeterRun]

// InstallComputeEnclaveMeter binds the process's trusted meter. Removing
// an old installation cannot withdraw the next owner's worker.
func InstallComputeEnclaveMeter(run ComputeEnclaveMeterRun) func() {
	installed := &run
	computeEnclaveMeterRun.Store(installed)
	return func() {
		computeEnclaveMeterRun.CompareAndSwap(installed, nil)
	}
}

func init() {
	RegisterJob(&Job{Name: ComputeJobEnclaveMeter, Run: runComputeEnclaveMeter})
}

func runComputeEnclaveMeter(ctx context.Context, args []byte) ([]byte, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("%w: compute_enclave_meter takes no arguments", ErrComputeJobArgs)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	installed := computeEnclaveMeterRun.Load()
	if installed == nil || *installed == nil {
		return nil, fmt.Errorf("%w: no enclave meter", ErrComputeJobDepsNotInstalled)
	}
	return nil, (*installed)(ctx)
}
