//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import "context"

// Gives the Harness of a Sidecar built with these settings its own clock, so a case can move a run's clock without
// moving the device's, whose signed writes and tokens the servers hold to theirs. The private prompts its runs ask last
// by it too. Set it before the Sidecar is made.
func (self *HarnessSettings) SetClockForTest(clock Clock) {
	self.clock = clock
}

// Notes the body a stand-in remote path sends, as the TEE path does at its seal, for the caller's cache miss label.
func InferObserveCacheBodyForTest(ctx context.Context, body []byte) {
	inferObserveCacheBody(ctx, body)
}
