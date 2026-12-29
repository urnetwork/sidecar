//go:build windows && !ios_extension && !sidecar_http

package sidecar

// Whether less than minFreeFraction of the computer's memory is free. Not short where Windows doesn't say.
func inferEngineMemoryShort(minFreeFraction float64) bool {
	status, err := readInferEngineMemoryStatus()
	return err == nil && float64(status.availPhys) < minFreeFraction*float64(status.totalPhys)
}
