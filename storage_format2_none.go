//go:build (sidecar_http || sidecar_page) && !ios_extension

// The page and HTTP Workers hold and dial no store of their own (storage_page.go), so they know no holder's format 2.

package sidecar

// Unknown: the Worker's own setting alone decides.
func (self *Sidecar) heldStoreFormat2() (format2 StorageFormat2, known bool) {
	return StorageFormat2{}, false
}
