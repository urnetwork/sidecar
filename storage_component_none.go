//go:build !sidecar_http && ios_extension

// The forwarding extension holds no store, so it adds no storage component and has no storage cap to apply.

package sidecar

// No storage component on this leg.
func sidecarStorageComponentFor(sidecar *Sidecar, settings *SidecarSettings) SidecarComponent {
	return nil
}

// No store is held on this leg.
func (self *Sidecar) applyStorageCap(capByteCount int64) error {
	return nil
}
