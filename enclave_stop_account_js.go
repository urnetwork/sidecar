//go:build js && !ios_extension && !sidecar_http

package sidecar

import "context"

// A page has no compute client (compute_client.go), so it says a balance stop only where a native device of the member
// wrote it to the record.
func (self *Sidecar) enclaveAccountSuspension(ctx context.Context) (*EnclaveAccountSuspension, error) {
	return nil, nil
}
