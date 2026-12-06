//go:build !sidecar_http && (ios_extension || sidecar_page)

// The forwarding extension's and the page Worker's stand-ins for the storage seam (§5.4): neither leg has a
// ServiceHost or a local disk, so neither holds a store. SidecarConnectSettings names both types on every connect leg;
// here they are types no host can fill with anything but nil.

package sidecar

// No engine runs on this leg: the only value a host can give is nil.
type SidecarStorageEngines func(host *storageEnginesNoHost) (evs storageEnginesNoEngine, gkm storageEnginesNoEngine, err error)

// No store's disk is on this leg: the only value a host can give is nil.
type StorageFs interface {
	storageFsNone()
}

type storageEnginesNoHost struct{}

type storageEnginesNoEngine interface {
	storageEngineNone()
}
