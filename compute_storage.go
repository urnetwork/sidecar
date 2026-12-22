//go:build !ios_extension && !sidecar_http && !js

// §48.11. Hosted storage checks cover only payload additions, never
// maintenance, reads, deletions or a move to a local island.
package sidecar

import (
	"context"
	"math"
	"net/http"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
)

// The amount in bytes alone lets every surface render the same estimate
// in its language. No network balance, file name or repo id is relayed.
const SidecarEventStorageEstimate SidecarEventKind = "storage_estimate"

// The EVS client calls this on the sidecar that owns its identity.
func (self *Sidecar) checkHostedStorage(ctx context.Context, addedBytes int64) error {
	client, err := self.ComputeClient()
	if err != nil {
		return err
	}
	return client.checkHostedStorage(ctx, addedBytes)
}

// A push below the threshold needs no balance read. The server still
// enforces its own limit even between two reads of this device.
func (self *ComputeClient) checkHostedStorage(ctx context.Context, addedBytes int64) error {
	estimate := self.settings.StoragePrice.Estimate(addedBytes)
	if estimate == nil {
		return nil
	}
	self.host.emitEvent(SidecarEvent{Kind: SidecarEventStorageEstimate, Outcome: strconv.FormatInt(addedBytes, 10)})
	balance, err := self.Balance(ctx)
	if err != nil {
		return err
	}
	return balance.CheckStorage(estimate)
}

// Available already excludes open reserves. Add any existing shortfall
// to the new deposit, and leave enough for every outstanding hold.
func (self *ComputeBalance) CheckStorage(estimate *ComputeStorageEstimate) error {
	if estimate == nil {
		return nil
	}
	target := estimate.RetentionNanoUsd
	var held int64
	if self.StorageReserve != nil {
		held = self.StorageReserve.AmountNanoUsd
		target += min(self.StorageReserve.TargetNanoUsd, math.MaxInt64-target)
	}
	if target-held <= self.AvailableNanoUsd {
		return nil
	}
	return &EvsError{Status: http.StatusPaymentRequired, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT,
		Quota: &protocol.EvsQuotaRefusal{LimitKey: "compute_balance", Limit: target, Used: held, Upgrade: true}}
}
