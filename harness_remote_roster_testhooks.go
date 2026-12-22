//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// A source-build test reaches a person's other device over a pipe of its own.
// The roster, both SSH identities and every check on them stay as shipped.
package sidecar

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Dials this member's devices over dial in place of the app's overlay window,
// which needs the platform's VPN component, and restores the app's at cleanup.
func (self *Sidecar) UseDeviceSshDialForTest(t testing.TB, dial SshDeviceDial) {
	t.Helper()
	self.useSshDialsForTest(t, dial, nil)
}

// The same for this member's agents' enclaves. No other device answers.
func (self *Sidecar) UseEnclaveSshDialForTest(t testing.TB, dial SshDeviceDial) {
	t.Helper()
	self.useSshDialsForTest(t, func(context.Context, Id, Id) (net.Conn, error) { return nil, ErrRemoteHarnessUnavailable }, dial)
}

// Puts both dials in place of the member's own, until the test ends.
func (self *Sidecar) useSshDialsForTest(t testing.TB, dial, dialEnclave SshDeviceDial) {
	t.Helper()
	if !testing.Testing() {
		panic("a test's own dials run only in a test binary")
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
	remove, err := self.InstallSshRoster(dial, dialEnclave, func(func()) func() { return func() {} })
	if errors.Is(err, ErrRemoteHarnessUnavailable) {
		// the app bound its own between the two steps, which it does once
		previous = swap(nil)
		remove, err = self.InstallSshRoster(dial, dialEnclave, func(func()) func() { return func() {} })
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
