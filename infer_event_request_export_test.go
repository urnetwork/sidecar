//go:build !ios_extension && !sidecar_http

package sidecar

// The request id event names (InferEvent's requestId), for the direct path's tests outside the package.
func InferEventRequestIdForTest(event *InferEvent) Id {
	return event.requestId
}
