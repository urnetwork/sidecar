//go:build js && !ios_extension && !sidecar_http

package sidecar

// A host-supplied browser store may keep all files resident.
func recordMergeDiskStore(store SidecarStore) bool {
	return false
}
