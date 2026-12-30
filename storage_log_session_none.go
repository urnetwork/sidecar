//go:build sidecar_http && !ios_extension

package sidecar

// This leg asks no store over a device's stream, so no session moves under a request.
func storageLogSessionMoved(error) bool {
	return false
}
