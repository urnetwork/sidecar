//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import "context"

// The list with every model on offer, for a test whose device reads no catalog.
func (self *ProgramList) OfferEveryModelForTest() {
	self.sources.ValidatePick = func(ctx context.Context, change *InferModelsChange) error { return nil }
}
