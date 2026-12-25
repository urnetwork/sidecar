//go:build !ios && !ios_extension && !sidecar_http

package sidecar

// Says nothing: only iOS gives an app a part of the memory and ends it past that.
func newInferAppFreeMemory() func() int64 {
	return func() int64 { return 0 }
}
