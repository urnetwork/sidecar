//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// A modified client's dial for a test outside this package (HOME-10 on two islands): the reach answer a paired device
// gives names its sockets by their token paths, and a client that kept one dials it on whatever its own rules say. The
// ticket, the Hello and the listener's admission are the shipping code; only the dialer's own checks are left out.
//
// Only the sidecar_testhooks build has it, which no release leg is (§22.4).

package sidecar

import (
	"context"
	"slices"
	"testing"
)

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
	if dialer.labels == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	dialer.listenerSidecarId = &sidecarId
	dialer.skipListenGrant = true
	return dialer.dialTarget(ctx, &socketDialTarget{
		networkId:    dialer.networkId,
		namespace:    SocketNamespaceApplication,
		name:         name,
		nameToken:    slices.Clone(tokenPath),
		streamTarget: dialer.labels.Label + ":" + name,
	}, nil)
}
