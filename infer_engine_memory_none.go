//go:build !darwin && !linux && !windows && !ios_extension && !sidecar_http

package sidecar

// Never short: nothing here says so.
func inferEngineMemoryShort(minFreeFraction float64) bool {
	return false
}
