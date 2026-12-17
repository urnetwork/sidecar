//go:build sidecar_page && !sidecar_http && !ios_extension

// The page Worker has no store, engine host or local disk. Keep its stand-ins here so the forwarding
// extension and the HTTP Worker select their own files independently of the page tag (§18.10).

package sidecar

import (
	"context"
)

// Forwarding and Worker roles open standing designations with installed
// config keys alone. They never ask a store join for another generation.
func (*Sidecar) indexerHeldConfigKey(Id, uint64) *EvsRepoKey {
	return nil
}

// No storage component on this leg.
func sidecarStorageComponentFor(sidecar *Sidecar, settings *SidecarSettings) SidecarComponent {
	return nil
}

// No store is held on this leg.
func (self *Sidecar) applyStorageCap(capByteCount int64) error {
	return nil
}

// No engine runs on this leg: the only value a host can give is nil.
type SidecarStorageEngines func(host *storageEnginesNoHost) (evs storageEnginesNoEngine, gkm storageEnginesNoEngine, err error)

// No store's disk is on this leg: the only value a host can give is nil.
type StorageFs interface {
	storageFsNone()
}

// Stands where the ServiceHost would: this leg has none, and nothing here makes one.
type storageEnginesNoHost struct{}

// Stands where an HttpEngine would: nothing implements it, so its only value is nil.
type storageEnginesNoEngine interface {
	storageEngineNone()
}

// No island is held on this leg, so the receiver's paired wake (mail_remote_wake.go) wakes no one.
func (self *Sidecar) mailRemoteWakePeers() []Id {
	return nil
}

// See mailRemoteWakePeers: no island to send through.
func (self *MailClient) mailRemoteWakeSend(ctx context.Context, sidecarIds []Id, topic string, version uint64) error {
	return ErrMailRemoteWakeNoIsland
}
