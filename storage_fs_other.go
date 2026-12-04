//go:build !darwin && !linux && !windows && !sidecar_http && !sidecar_page && !ios_extension

// No local store on a system these files have no calls for. That is js, until the page Worker's islands at M13a
// (§11.13.1's runs row), and any system but darwin, Linux and Windows. A store here refuses to open, since it could not
// keep what it took.

package sidecar

// Refuses.
func NewStorageOsFs(directory string) (StorageFs, error) {
	return nil, ErrStorageUnsupported
}
