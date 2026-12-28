//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

// Gives every Sidecar opened with these settings its times for full copies, so a case doesn't wait for the minutes after which
// a silent holder is lost. Set it before the Sidecar is made.
func (self *SidecarStorageSettings) SetStorageCopiesForTest(copies *StorageCopiesSettings) {
	self.copies = copies
}
