//go:build !sidecar_http && !ios_extension && sidecar_page && !sidecar_store

// The page's program without the store (storage_held.go).

package sidecar

// None: this program opens no store itself.
func newStorageLocalKeeper(sidecar *Sidecar, engines SidecarStorageEngines, storageFs StorageFs) StorageKeeper {
	return nil
}
