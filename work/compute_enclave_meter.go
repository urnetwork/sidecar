// The enclave meter runs only with the lifecycle owner's explicit installation.
// Each pass reads its own verified journal and prices. A queued request cannot
// supply either authority or select the wallet, incarnation or billing times.
package work

import (
	"context"
	"fmt"
	"sync/atomic"
)

// Run one trusted billing pass with only the worker's cancellation context.
type ComputeEnclaveMeterRun func(context.Context) error

var computeEnclaveMeterRun atomic.Pointer[ComputeEnclaveMeterRun]

// Bind the process's trusted meter. Removing
// an old installation cannot withdraw the next owner's worker.
func InstallComputeEnclaveMeter(run ComputeEnclaveMeterRun) func() {
	installed := &run
	computeEnclaveMeterRun.Store(installed)
	return func() {
		computeEnclaveMeterRun.CompareAndSwap(installed, nil)
	}
}

// Whether this process has a meter installed.
func ComputeEnclaveMeterInstalled() bool {
	installed := computeEnclaveMeterRun.Load()
	return installed != nil && *installed != nil
}

// Register the job independently of the lifecycle owner's installation.
func init() {
	RegisterJob(&Job{Name: ComputeJobEnclaveMeter, Run: runComputeEnclaveMeter})
}

// Reject caller-supplied arguments and require a currently installed worker.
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
