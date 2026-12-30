//go:build !ios_extension && !sidecar_http && ((js && sidecar_page) || (!js && ((ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios)))))

package sidecar

import (
	"context"
)

// Neither a phone nor a page hosts an enclave's container, and so neither has a gateway of one.
func (self *Sidecar) restoreContainerGrant(ctx context.Context, harness string) error {
	return ErrHarnessConfigUnavailable
}
