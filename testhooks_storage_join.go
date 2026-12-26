//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

// Has this device change over to another store, or has it end, with no store to go over to: a test of a caller then
// holds the time in which the new store's clients are being made (AwaitStoreClients).
func (self *Sidecar) SetStorageJoinRebindingForTest(rebinding bool) {
	self.storageJoin().rebinding.Store(rebinding)
	self.memberReplicaChanged()
}
