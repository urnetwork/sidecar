//go:build !sidecar_http && ios_extension

// The forwarding extension has no ServiceHost or local disk. SidecarConnectSettings still names these storage
// types on every connect leg (§5.4).

package sidecar

// No engine runs on this leg: the only value a host can give is nil.
type SidecarStorageEngines func(host *storageEnginesNoHost) (evs storageEnginesNoEngine, gkm storageEnginesNoEngine, err error)

// No store's disk is on this leg: the only value a host can give is nil.
type StorageFs interface {
	storageFsNone()
}

// Nothing keeps a store on this leg: the only value a host can give is nil.
type StorageKeeper interface {
	storageKeeperNone()
}

// Stands where the ServiceHost would: this leg has none, and nothing here makes one.
type storageEnginesNoHost struct{}

// Stands where an HttpEngine would: nothing implements it, so its only value is nil.
type storageEnginesNoEngine interface {
	storageEngineNone()
}
