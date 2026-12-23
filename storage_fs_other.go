//go:build !darwin && !linux && !windows && !sidecar_http && !ios_extension

// No local store on a system these files have no calls for: js, whose page Worker brings a StorageFs of its own for its
// island (sdk's cmd/sidecarwasm; §11.13.1's runs row), and any system but darwin, Linux and Windows. A store here
// refuses to open, since it could not keep what it took.

package sidecar

// Refuses.
func NewStorageOsFs(directory string) (StorageFs, error) {
	return nil, ErrStorageUnsupported
}
