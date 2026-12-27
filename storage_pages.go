//go:build !sidecar_http && !ios_extension

// The pages of bringing files into the network's storage and of its full copies, over this device's own Sidecar: what an app
// in this process and ur.io's page Worker call, and what ur daemon answers with (daemon_storage_pages.go).

package sidecar

import (
	"context"
)

// The join of this device's own storage to its network's, now.
func (self *Sidecar) StorageJoinPage(ctx context.Context) (*StorageJoinPage, error) {
	return nil, errStorageNoEngines
}

// One act of the person's on that page.
func (self *Sidecar) ActOnStorageJoin(ctx context.Context, act *StorageJoinAct, origin SidecarActOrigin) error {
	return errStorageNoEngines
}

// Bringing an export or a takeout back, now.
func (self *Sidecar) StorageBringBackPage(ctx context.Context) (*StorageBringBackPage, error) {
	return nil, errStorageNoEngines
}

// One act of the person's on that page.
func (self *Sidecar) ActOnStorageBringBack(ctx context.Context, act *StorageBringBackAct, origin SidecarActOrigin) error {
	return errStorageNoEngines
}

// The network's storage and its full copies, now.
func (self *Sidecar) StorageCopies(ctx context.Context) (*StorageCopies, error) {
	return nil, errStorageNoEngines
}

// One act of the person's on that page.
func (self *Sidecar) ActOnStorageCopies(ctx context.Context, act *StorageCopiesAct, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return errStorageNoEngines
}
