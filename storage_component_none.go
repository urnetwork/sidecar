//go:build sidecar_http || sidecar_page || ios_extension

// The legs with no storage service (storage_engines_none.go): the extension, the page Worker until M13a, and the
// sidecar_http leg hold no store, so they add no storage component and a cap the person sets applies to nothing here.

package sidecar

// No storage component on this leg.
func sidecarStorageComponentFor(sidecar *Sidecar, settings *SidecarSettings) SidecarComponent {
	return nil
}

// No store is held on this leg.
func (self *Sidecar) applyStorageCap(capByteCount int64) error {
	return nil
}
