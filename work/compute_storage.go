// compute_storage's work (DESIGN-SECOND-PASS.md §48.11, D-TIER-25, Q-TIER-23; tier-storage-charge): taskworker's job,
// hourly at the settings' StorageChargeInterval, scheduled where the host installed the hosted store's sample
// (ComputeJobDeps.StorageSampler) and bound queued-only everywhere else. A run reads the process's global Env (owner
// decision 594) and passes it, with the installed sample, to sidecar/controller's ComputeStorageCharge, which writes
// every sampled network's charge for the hour that ended last under the hour's key, so a second run in the hour charges
// nothing more. A run that failed for some networks leaves them to the next run in the hour, or to no charge for that
// hour once it has passed (the controller's file header).

package work

import (
	"context"
	"fmt"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

func init() {
	RegisterJob(&Job{Name: ComputeJobStorage, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		return nil, ComputeStorageTask(ctx, computeJobSettings().Ledger)
	}})
}

// One run of compute_storage, on the process's Env and the installed sample.
func ComputeStorageTask(ctx context.Context, settings *model.ComputeLedgerSettings) error {
	deps := computeJobDeps.Load()
	if deps == nil || deps.StorageSampler == nil {
		return fmt.Errorf("%w: no sample of the hosted store", ErrComputeJobDepsNotInstalled)
	}
	result, err := controller.ComputeStorageCharge(operator.GlobalEnv(), ctx, settings, deps.StorageSampler)
	if result != nil {
		computeJobLog().Infof("[compute_storage] hour %s: %d networks sampled, %d charged, %d nano-USD", result.HourStart.UTC().Format("2006-01-02T15"), result.SampledCount, result.WrittenCount, result.AmountNanoUsd)
	}
	return err
}
