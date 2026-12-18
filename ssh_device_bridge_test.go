//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A device binding can recover a principal only on the connection it
// received. No socket address or parallel registration identifies it.

package sidecar

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// Deny a raw pipe, an expired or foreign principal and another binding's
// connection even where the two services share an enrollment.
func TestSshDeviceFlowBoundToConnection(t *testing.T) {
	ctx := t.Context()
	network, client := NewId(), NewId()
	binding := &sshDeviceBridge{ctx: ctx, network: network}
	other := &sshDeviceBridge{ctx: ctx, network: network}
	raw, remote := net.Pipe()
	defer raw.Close()
	defer remote.Close()
	conn := &sshDeviceConn{Conn: raw, binding: binding, who: connect.BridgePrincipal{
		Network: connect.Id(network), Subject: connect.Id(client), NotAfter: time.Now().Add(time.Minute),
	}}
	if id, subject, err := binding.flow(ctx, conn); err != nil || id != network || subject.Kind != AclSubjectSidecar || subject.Id != client || subject.Deny != 0 {
		t.Fatalf("identity %+v, %v", subject, err)
	}
	if _, _, err := binding.flow(ctx, raw); err == nil {
		t.Fatal("raw connection supplied an identity")
	}
	if _, _, err := other.flow(ctx, conn); err == nil {
		t.Fatal("changed the connection's service")
	}
	for _, change := range []func(*connect.BridgePrincipal){
		func(p *connect.BridgePrincipal) { p.Network = connect.NewId() },
		func(p *connect.BridgePrincipal) { p.ShareId = connect.NewId() },
		func(p *connect.BridgePrincipal) { p.Subject = connect.Id{} },
		func(p *connect.BridgePrincipal) { p.NotAfter = time.Now() },
	} {
		candidate := *conn
		change(&candidate.who)
		if _, _, err := binding.flow(ctx, &candidate); err == nil {
			t.Fatal("invalid principal accepted")
		}
	}
}

// Put a bounded buffer between the peers, as on the real TCP bridge.
// Both SSH handshakes write their identification before reading it.
func testDeviceBridgePeer(t *testing.T, upstream net.Conn) net.Conn {
	t.Helper()
	caller, transport := NewHarnessAttachPipe(nil, nil)
	pump := func(dst, src io.ReadWriteCloser) {
		defer dst.Close()
		defer src.Close()
		_, _ = io.Copy(dst, src)
	}
	go pump(transport, upstream)
	go pump(upstream, transport)
	t.Cleanup(func() { caller.Close() })
	return &testSshDeviceConn{HarnessAttachLink: caller}
}

// The same key and signed origin are accepted only when the verified
// delegation on this very connection names that key's sidecar.
func TestSshDeviceBridgeAuthenticatesPeer(t *testing.T) {
	for _, same := range []bool{true, false} {
		world := newTestSshDevices(t)
		ctx, cancel := context.WithTimeout(t.Context(), world.local.settings.ExecTimeout)
		binding := &sshDeviceBridge{ctx: ctx, network: world.net.networkId, endpoint: world.server}
		world.server.flow = binding.flow
		principal := connect.BridgePrincipal{
			Subject: connect.Id(world.local.device), Network: connect.Id(world.net.networkId),
			NotAfter: time.Now().Add(time.Minute),
		}
		if !same {
			principal.Subject = connect.NewId()
		}
		upstream, err := binding.accept(ctx, principal)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		conn := testDeviceBridgePeer(t, upstream)
		_, err = world.local.openDeviceChannel(ctx, conn, world.desktop.sidecarId, Id{}, world.sign, HarnessPersonOrigin(), true)
		cancel()
		if same != (err == nil) {
			t.Fatalf("matching principal %t: %v", same, err)
		}
	}
}
