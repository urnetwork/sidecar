//go:build !darwin && !linux && !windows && !sidecar_http && !ios_extension

// No disk on a system these files have no calls for: any but darwin, Linux and Windows. A store here refuses to open,
// since it could not keep what it took. js is one of them: a browser's store is kept through the StorageFs that the page
// Worker's main gives (sdk's cmd/sidecarwasm; §11.13.1's runs row, §18.8's Islands row).

package sidecar

// Refuses.
func NewStorageOsFs(directory string) (StorageFs, error) {
	return nil, ErrStorageUnsupported
}
