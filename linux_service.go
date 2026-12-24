//go:build !ios_extension && !sidecar_http && !js

// Whether this Linux computer's URnetwork service can ask for the computer's password (§15.8; owner decision 1233). The
// prompt is ur-unlock's, a root helper on the system bus that the packages and the install archive bring; an AppImage or
// a Flatpak can't. sidecar/cli speaks to the bus, so it registers the look, as it does the in-app daemon.

package sidecar

import (
	"context"
	"sync/atomic"
)

// Whether the helper is there for this process to ask. An error is a bus that didn't answer.
type LinuxUnlockLook func(ctx context.Context) (installed bool, err error)

var linuxUnlockLook atomic.Pointer[LinuxUnlockLook]

// Registers the look, from cli's init on Linux.
func RegisterLinuxUnlockLook(look LinuxUnlockLook) {
	linuxUnlockLook.Store(&look)
}

// Asks the registered look; false in a build that has none.
func LookLinuxUnlock(ctx context.Context) (bool, error) {
	look := linuxUnlockLook.Load()
	if look == nil {
		return false, nil
	}
	return (*look)(ctx)
}
