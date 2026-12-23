//go:build !ios_extension

package sidecar

import "runtime"

// SidecarRecordSettings.SignatureCheckCount's default: half the device's cores.
func defaultSignatureCheckCount() int {
	return max(1, runtime.NumCPU()/2)
}
