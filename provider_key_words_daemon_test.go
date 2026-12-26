//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The daemon's reply and the gateway's record hold a failed call's error, the provider's words with it.
func init() {
	testProviderKeyDaemonHolders = append(testProviderKeyDaemonHolders,
		func(failed *InferError) any { return &DaemonInferRunReply{Error: failed} },
		func(failed *InferError) any { return &GatewayRecordEnd{Outcome: GatewayRecordFailed, Error: failed} })
}
