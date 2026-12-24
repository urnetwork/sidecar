//go:build !sidecar_http && !ios_extension && !js

package sidecar

import "context"

func init() {
	sidecarStartOverStored = func(ctx context.Context, sidecar *Sidecar, record SidecarNetworkRecord) (bool, error) {
		storage := sidecar.storageComponent()
		if storage == nil {
			return sidecar.unreadReplacementStored(record)
		}
		return storage.startOverStored(ctx, record)
	}
}
