// compute-1's ttl for the providers' own-unit requests (DESIGN-COMPUTE §9.4, QD-1793): a settled or released
// compute_usdc_request row goes once it is as old as a charge row may be. taskworker's daily compute_reconcile runs it
// beside the provider report, whose day has ended long before any row it takes.

package controller

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// Deletes every compute_usdc_request row settled or released more than the settings' ChargeRetention before now, their
// RecoverBatchRowCount a statement, and answers how many. An open hold and a served request no balance has reflected
// stay whatever their age (model.ComputeUsdcRequestPrune).
func ComputeUsdcRequestsPrune(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, now time.Time) (int64, error) {
	deleted := int64(0)
	for {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		count, err := model.ComputeUsdcRequestPrune(env, ctx, now.Add(-settings.ChargeRetention), settings.RecoverBatchRowCount)
		deleted += count
		if err != nil || count < int64(settings.RecoverBatchRowCount) {
			return deleted, err
		}
	}
}
