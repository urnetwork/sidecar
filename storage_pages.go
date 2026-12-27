//go:build !sidecar_http && !ios_extension

// The page of the full copies of the network's storage, over this device's own Sidecar: what an app
// in this process and ur.io's page Worker call, and what ur daemon answers with (daemon_storage_pages.go).

package sidecar

import (
	"context"
)

// The network's storage and its full copies, now.
func (self *Sidecar) StorageCopies(ctx context.Context) (*StorageCopies, error) {
	return nil, errStorageNoEngines
}

// One act of the person's on that page.
func (self *Sidecar) ActOnStorageCopies(ctx context.Context, act *StorageCopiesAct, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return errStorageNoEngines
}
