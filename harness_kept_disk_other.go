//go:build !js && (sidecar_page || (!darwin && !linux && !windows)) && !sidecar_http && !ios_extension

package sidecar

// This build doesn't read a disk's room.
func harnessKeptFreeByteCount(path string) (int64, bool) {
	return 0, false
}
