// compute_storage's work (DESIGN-SECOND-PASS.md §48.11, D-TIER-25, Q-TIER-23; tier-storage-charge): taskworker's job,
// hourly at the settings' StorageChargeInterval, scheduled where the host installed the hosted store's sample
// (ComputeJobDeps.StorageSampler) and bound queued-only everywhere else. A run reads the process's global Env (owner
// decision 594) and passes it, with the installed sample, to sidecar/controller's ComputeStorageCharge, which writes
// every sampled network's charge for the hour that ended last under the hour's key, so a second run in the hour charges
// nothing more. A run that failed for some networks leaves them to the next run in the hour, or to no charge for that
// hour once it has passed (the controller's file header). The same run then owes the hosted storage deletion warnings
// of every sampled network whose account is suspended (controller/compute_storage_suspend.go, §48.11's "When the
// balance runs out"), from the sample it read, so the hosted store is read once an hour.

package work

import (
	"context"
	"errors"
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
	env := operator.GlobalEnv()
	tap := &computeStorageSampleTap{sampler: deps.StorageSampler}
	result, err := controller.ComputeStorageCharge(env, ctx, settings, tap)
	if result != nil {
		computeJobLog().Infof("[compute_storage] hour %s: %d networks sampled, %d charged, %d carried, %d nano-USD", result.HourStart.UTC().Format("2006-01-02T15"), result.SampledCount, result.WrittenCount, result.CarriedCount, result.AmountNanoUsd)
	}
	warned, warnErr := controller.ComputeStorageSuspendWarnRun(env, ctx, settings, tap.samples)
	if warned != nil && 0 < warned.SuspendedCount {
		computeJobLog().Infof("[compute_storage] %d suspended networks hold hosted storage, %d warned", warned.SuspendedCount, warned.WarnedCount)
	}
	return errors.Join(err, warnErr)
}

// The installed sample as the run reads it, each page kept, so the warnings after the charges read the hosted store's
// sample of the hour without reading it again.
type computeStorageSampleTap struct {
	sampler controller.ComputeStorageSampler
	samples []*controller.ComputeStorageSample
}

// Keep only successful pages for the warning pass.
func (self *computeStorageSampleTap) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*controller.ComputeStorageSample, error) {
	page, err := self.sampler.StorageSample(ctx, after, limit)
	if err == nil {
		self.samples = append(self.samples, page...)
	}
	return page, err
}
