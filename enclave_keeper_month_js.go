//go:build js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
)

// A page ends with its tab and passes over no enclaves
// (daemon_enclave_keeper.go), so it leaves a lost enclave's month to the
// member's native devices.
func (self *Sidecar) lostEnclaveMonths() func(context.Context, EnclaveLifecycleTarget) error {
	return nil
}

// Nor does it read the network's ledger, so a keeper's review leaves the month out.
func (self *Sidecar) enclaveMonthLeft(context.Context, Id) (int64, error) {
	return 0, errors.ErrUnsupported
}
