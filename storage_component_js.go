//go:build js && !sidecar_http && !ios_extension

// Where the storage component finds a disk on the js legs (storage_component.go): nowhere, since a browser Worker keeps
// no directory on a disk, so a store opens there only on the StorageFs its host gives, ur.io's page Worker's over the
// origin private file system (sdk's cmd/sidecarwasm; D-SDK-36); storage_component_disk.go answers every leg with a disk.

package sidecar

// See storage_component_disk.go: the js leg has no directory.
func (self *Sidecar) storageStateDirectory() string {
	return ""
}
