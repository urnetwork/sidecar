//go:build sidecar_testhooks

package sidecar

// store's scratch twin, whose files no store a component holds can name, for a test that reads all a device keeps.
func ScratchStoreForTest(store SidecarStore) SidecarStore {
	return scratchStoreOf(store)
}
