//go:build !sidecar_http && ios_extension

// The forwarding extension has no storage socket or StoreOpen protocol.
package sidecar

// Leave the shared stream layer's observation disabled on this leg.
func newStorageHttpDelivery(stream *SubprotocolStream, earlyData []byte) *streamDelivery {
	return nil
}
