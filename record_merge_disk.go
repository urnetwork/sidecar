//go:build !js && !ios_extension && !sidecar_http

package sidecar

// Use additional spill files only for the built-in sealed store on a file backend.
// Wrappers and host implementations have no contract about resident scratch space.
func recordMergeDiskStore(store SidecarStore) bool {
	sealed, ok := store.(*sealedStore)
	if !ok || sealed == nil || sealed.instance == nil {
		return false
	}
	backend, ok := sealed.instance.backend.(*osStoreBackend)
	return ok && backend != nil
}
