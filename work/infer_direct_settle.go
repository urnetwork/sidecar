// compute_direct_settle's run (DESIGN-COMPUTE §14.5, §6.6's step 4, §9.7; INFER-M12-05): every minute, each direct
// provider's calls in flight past their windows and its pending calls, settled from the provider's usage lookups by
// nonce or hash in their three states, a hold pending 24 hours released at no charge. The logic is computeservice's
// ComputeDirectSettleJob, which sidecar/work may not import, an engine being no client package's to import (§4.4): the
// process that runs taskworker builds the job over its Env, its providers' registry and their hotkeys' public sides,
// and installs its Run here (InstallComputeDirectSettle) before it binds the schedule. A process that installed none,
// as where no provider is called directly, binds the name and schedules nothing (ComputeJobDesign), and a run queued
// there fails with ErrComputeJobDepsNotInstalled, which waits on server/task's backoff, so nothing is settled or
// released from a process that cannot reach the providers, and compute_op_recover's day still releases every row open
// past it.
//
// The install is read at each run, so it is safe for concurrent use.

package work

import (
	"context"
	"fmt"
	"sync/atomic"
)

// One run of compute_direct_settle: computeservice's ComputeDirectSettleJob.Run.
type ComputeDirectSettleRun func(ctx context.Context) error

// What the newest install gave.
var computeDirectSettleRun atomic.Pointer[ComputeDirectSettleRun]

// Installs what compute_direct_settle runs in this process. Answers what removes it, which leaves a later install in
// place.
func InstallComputeDirectSettle(run ComputeDirectSettleRun) func() {
	installed := &run
	computeDirectSettleRun.Store(installed)
	return func() {
		computeDirectSettleRun.CompareAndSwap(installed, nil)
	}
}

func init() {
	RegisterJob(&Job{Name: ComputeJobDirectSettle, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		installed := computeDirectSettleRun.Load()
		if installed == nil || *installed == nil {
			return nil, fmt.Errorf("%w: no direct settlement run", ErrComputeJobDepsNotInstalled)
		}
		return nil, (*installed)(ctx)
	}})
}
