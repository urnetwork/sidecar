//go:build !ios_extension && !sidecar_http && js

// Personal device spend and schedules are outside browser workers.
package sidecar

import "context"

// There is no native generation-scoped publisher on this leg.
func scheduleSavingSink(context.Context, *harnessAgent, inferTeeOffer) func(*inferTeeWaitReceipt) {
	return nil
}
