//go:build js && !ios_extension && !sidecar_http

package sidecar

import "context"

// A page has no compute client, which asks for the month's return
// (compute_client.go), so it leaves a lost enclave's month to the member's
// native devices.
func (self *Sidecar) lostEnclaveMonths() func(context.Context, EnclaveLifecycleTarget) error {
	return nil
}
