//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import "context"

// EraseSidecarInstanceLeft for the daemon that had instance: once Run has returned and all its host had open is closed,
// and before ReleaseLock, so no other daemon has the state in between. The daemon's settings hold the lock (HoldLock).
func (self *Daemon) EraseInstanceLeft(ctx context.Context, instance string, networkIds []Id, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || !self.settings.HoldLock {
		return ErrSidecarActMode
	}
	return eraseInstanceLeftWithLock(ctx, instance, networkIds, origin)
}
