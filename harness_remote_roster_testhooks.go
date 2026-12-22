//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// A source-build test reaches a person's other device over a pipe of its own.
// The roster, both SSH identities and every check on them stay as shipped.
package sidecar

import (
	"errors"
	"testing"
)

// Dials this member's devices over dial in place of the app's overlay window,
// which needs the platform's VPN component, and restores the app's at cleanup.
func (self *Sidecar) UseDeviceSshDialForTest(t testing.TB, dial SshDeviceDial) {
	t.Helper()
	if !testing.Testing() {
		panic("UseDeviceSshDialForTest runs only in a test binary")
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	swap := func(host *RemoteHarnessHost) *RemoteHarnessHost {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		previous := component.host
		if !component.closed {
			component.host = host
		}
		return previous
	}
	previous := swap(nil)
	remove, err := self.InstallDeviceSshRoster(dial, func(func()) func() { return func() {} })
	if errors.Is(err, ErrRemoteHarnessUnavailable) {
		// the app bound its own between the two steps, which it does once
		previous = swap(nil)
		remove, err = self.InstallDeviceSshRoster(dial, func(func()) func() { return func() {} })
	}
	if err != nil {
		swap(previous)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		remove()
		swap(previous)
	})
}
