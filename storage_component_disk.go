//go:build !js && !sidecar_http && !sidecar_page && !ios_extension

// Where the storage component finds a disk for the store when its host gave no StorageFs (storage_component.go): the
// instance's own directory, the OS backend's, on every leg with a disk. storage_component_js.go answers the js leg,
// whose Worker keeps no directory.

package sidecar

// <state>, where the instance keeps a directory: "" for one that does not, such as a memory backend.
func (self *Sidecar) storageStateDirectory() string {
	if self.instance == nil {
		return ""
	}
	if backend, ok := self.instance.backend.(*osStoreBackend); ok {
		return backend.directory
	}
	return ""
}
