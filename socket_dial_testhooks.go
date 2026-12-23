//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// A modified client for a test outside this package (HOME-10). On two islands, the reach answer a paired device gives
// names its sockets by their token paths, and a client that kept one dials it on whatever its own rules say. In a
// network with its own store, a client dials and lists what its own copy of the policy refuses. The registration, the
// ticket, the Hello and the listener's admission are the shipping code; only the client's own checks are left out.
//
// Only the sidecar_testhooks build has it, which no release leg is (§22.4).

package sidecar

import (
	"context"
	"slices"
	"testing"
)

// Has this device judge its own dials and listens no more, or again: a modified client, which the other devices still
// judge (socket_own_policy.go).
func (self *Sidecar) IgnoreOwnPolicyForTest(t testing.TB, ignored bool) {
	t.Helper()
	component := self.socketComponent()
	if component == nil {
		t.Fatal("the device has no sockets component")
	}
	component.ownPolicyIgnored.Store(ignored)
}

// Dials name on sidecarId's listener by tokenPath, a path its reach answer named, with no listen grant asked and this
// device's own keys unread. Errors are Dial's own values.
func (self *Sidecar) DialTokenPathForTest(ctx context.Context, t testing.TB, name string, tokenPath []byte, sidecarId Id) (*SocketConn, error) {
	t.Helper()
	component := self.socketComponent()
	if component == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	if err := component.prepareSocketNetwork(ctx, ""); err != nil {
		return nil, err
	}
	dialer, err := component.dialer()
	if err != nil {
		return nil, err
	}
	dialer.listenerSidecarId = &sidecarId
	dialer.skipListenGrant = true
	dialer.pairedToken = slices.Clone(tokenPath)
	return dialer.dial(ctx, &SocketAddress{Name: name}, nil, false)
}
