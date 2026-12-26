//go:build !js && !ios_extension && !sidecar_http

package sidecar

// What the sheet takes from a listing of a share host, for the tests outside the package.
func ProgramShareListeningForTest(listed *SocketListeners) map[Id]bool {
	return programShareListeningOf(listed)
}
