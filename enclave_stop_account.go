//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// The newest suspension this device's reads of the balance saw, the balance read again first: what the member's devices
// are told of the account anyway (§9.9's compute_low), never an amount.
func (self *Sidecar) enclaveAccountSuspension(ctx context.Context) (*EnclaveAccountSuspension, error) {
	client, err := self.ComputeClient()
	if err != nil {
		return nil, err
	}
	if _, err := client.AccountState(ctx); err != nil {
		return nil, err
	}
	return client.low.lastSuspension(), nil
}
