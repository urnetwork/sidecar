//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Require both signed policy and a valid, independent VPN witness
// throughout the SSH channel lifetime, including the first delegation.
func TestAppSshRouteRequiresBothCompiles(t *testing.T) {
	world := newTestPageOverlayWorld(t, nil)
	world.link.TargetMemberId = NewId().Bytes()
	var dropped, revoked atomic.Bool
	route := &AppSshRoute{Sender: world.network.identity.SidecarId, Address: world.address, Link: proto.CloneOf(world.link), Current: func() bool { return !dropped.Load() }}
	proof := &appSshNetwork{pageOverlayNetwork: world.network, route: route, target: world.peerId, authorized: func() bool { return !revoked.Load() }}
	compile := func(want bool) {
		t.Helper()
		result, err := proof.Compile(t.Context(), world.peerId)
		if (err == nil) != want || (result != nil) != want {
			t.Fatalf("compile allowed %v, wanted %v: %v", result != nil, want, err)
		}
	}
	compile(true)
	revoked.Store(true)
	compile(false)
	revoked.Store(false)
	dropped.Store(true)
	compile(false)
	dropped.Store(false)
	route.Address = netip.MustParseAddrPort("100.64.7.9:23")
	compile(false)
	route.Address = world.address
	route.Sender = NewId()
	compile(false)
	route.Sender = world.network.identity.SidecarId
	for _, edit := range []func(*bridge.BridgeRuleLink){
		func(link *bridge.BridgeRuleLink) { link.TargetSidecarId = NewId().Bytes() },
		func(link *bridge.BridgeRuleLink) { link.TargetMemberId = NewId().Bytes() },
		func(link *bridge.BridgeRuleLink) { link.TargetMemberId = nil },
		func(link *bridge.BridgeRuleLink) { link.TargetClientId = NewId().Bytes() },
		func(link *bridge.BridgeRuleLink) { link.TargetIdentityKeySha256[0] ^= 1 },
		func(link *bridge.BridgeRuleLink) { link.TargetClientPublicKey = []byte("not a host") },
		func(link *bridge.BridgeRuleLink) { link.RuleId = []byte("advertised") },
		func(link *bridge.BridgeRuleLink) { link.ShareId = NewId().Bytes() },
		func(link *bridge.BridgeRuleLink) { link.DrainUntil = 1 },
	} {
		changed := proto.CloneOf(world.link)
		edit(changed)
		world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), changed)}, []Id{world.peerId}, nil)
		compile(false)
	}
	world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), world.link, world.link)}, []Id{world.peerId}, nil)
	compile(false)
	world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), world.link)}, []Id{world.peerId}, nil)
	compile(true)
	overlay, err := newPageOverlay(t.Context(), world.overlay.sidecar, proof, world.links, DefaultPageOverlaySettings())
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.close()
	conn, err := overlay.DialContext(t.Context(), "tcp4", world.peerId, world.address)
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int64
	session := &appSshConn{Conn: conn, proof: proof, ctx: t.Context(), close: func() { closed.Add(1) }}
	defer session.Close()
	sent := []byte("SSH-2.0-app\r\n")
	if _, err := session.Write(sent); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(sent))
	session.SetReadDeadline(time.Now().Add(testPageTimeout))
	if _, err := io.ReadFull(session, reply); err != nil || !bytes.Equal(reply, sent) {
		t.Fatalf("private overlay exchange failed: %v", err)
	}
	dropped.Store(true)
	if n, err := session.Write(sent); err == nil || n != 0 {
		t.Fatal("sent on lost route")
	}
	session.Close()
	if closed.Load() != 1 {
		t.Fatal("did not release exactly one private window")
	}
}
