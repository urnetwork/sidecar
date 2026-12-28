//go:build !ios_extension && !sidecar_http && !js && ((ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios)))

package sidecar

import (
	"context"
)

// A phone hosts no enclave's container, and so no gateway of one.
func (self *Sidecar) restoreContainerGrant(ctx context.Context, harness string) error {
	return ErrHarnessConfigUnavailable
}
