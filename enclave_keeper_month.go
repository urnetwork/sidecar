//go:build !ios_extension && !sidecar_http && !js

// What a keeper's review says of the enclave's month, and the month of a lost
// enclave that no keeper restarts (§48.13, TIER-9). The
// broker keeps a month open across a failure, since a keeper's next
// incarnation draws it, and it never learns which enclaves are kept.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

// See EnclaveKeeperHost.
func (self *Sidecar) enclaveMonthLeft(ctx context.Context, enclaveId Id) (int64, error) {
	client, err := self.ComputeClient()
	if err != nil {
		return 0, err
	}
	return client.EnclaveMonthLeft(ctx, enclaveId)
}

// Turns each lost enclave's reserve off once, and again after a failed call.
// Another member's or another device's enclave is refused, which ends it here.
func (self *Sidecar) lostEnclaveMonths() func(context.Context, EnclaveLifecycleTarget) error {
	var stateLock sync.Mutex
	released := map[EnclaveLifecycleTarget]bool{}
	return func(ctx context.Context, target EnclaveLifecycleTarget) error {
		stateLock.Lock()
		done := released[target]
		stateLock.Unlock()
		if done {
			return nil
		}
		client, err := self.ComputeClient()
		if err != nil {
			return err
		}
		if _, err := client.Reserve(ctx, target.EnclaveId, false); err != nil {
			var refusal *SidecarApiError
			if !errors.As(err, &refusal) || (refusal.Status != http.StatusForbidden && refusal.Status != http.StatusNotFound) {
				return err
			}
		}
		stateLock.Lock()
		released[target] = true
		stateLock.Unlock()
		return nil
	}
}
