//go:build !ios_extension && !sidecar_http && !js

// The native and page builders must never turn an ordinary VPN route into a private app route.
package harnesslink

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
)

// Every private route needs both revocation callbacks and the unchanged target evidence.
func TestPrivateRouteRetainsWitness(t *testing.T) {
	peer := sidecar.NewId()
	route := device.BridgeSshRoute{Agents: true, Sender: connect.NewId(), Address: netip.MustParseAddrPort("100.64.7.9:22"),
		Target: device.BridgeLinkTarget{SidecarId: connect.Id(peer), ClientId: connect.NewId()}}
	route.Target.IdentityKeySha256[0] = 1
	live := true
	current := func() bool { return live }
	watch := func(changed, lost func()) func() { return func() {} }
	opened, err := PrivateRoute(route, peer, current, watch)
	if err != nil || opened == nil || !opened.Agents || !opened.Current() || opened.Watch == nil ||
		opened.Sender != sidecar.Id(route.Sender) || opened.Address != route.Address ||
		string(opened.Link.GetTargetClientId()) != string(route.Target.ClientId[:]) {
		t.Fatalf("valid witness: %v", err)
	}
	live = false
	if opened.Current() {
		t.Fatal("route survived its caller")
	}
	live = true
	if _, err := PrivateRoute(route, peer, nil, watch); !errors.Is(err, ErrLink) {
		t.Fatal("no current check")
	}
	if _, err := PrivateRoute(route, peer, current, nil); !errors.Is(err, ErrLink) {
		t.Fatal("no revocation signal")
	}
	if _, err := PrivateRoute(route, sidecar.NewId(), current, watch); !errors.Is(err, ErrLink) {
		t.Fatal("different target")
	}
	for name, edit := range map[string]func(*device.BridgeSshRoute){
		"ordinary":      func(v *device.BridgeSshRoute) { v.Agents = false },
		"member":        func(v *device.BridgeSshRoute) { v.Member = connect.NewId() },
		"sender":        func(v *device.BridgeSshRoute) { v.Sender = v.Target.SidecarId },
		"other network": func(v *device.BridgeSshRoute) { v.Target.TargetNetworkId = connect.NewId() },
		"share":         func(v *device.BridgeSshRoute) { v.Target.ShareId = connect.NewId() },
		"identity":      func(v *device.BridgeSshRoute) { v.Target.IdentityKeySha256[0] = 0 },
		"host key":      func(v *device.BridgeSshRoute) { v.Target.HostClientPublicKey[0] = 1 },
		"port":          func(v *device.BridgeSshRoute) { v.Address = netip.AddrPortFrom(v.Address.Addr(), 23) },
	} {
		altered := route
		edit(&altered)
		if _, err := PrivateRoute(altered, peer, current, watch); !errors.Is(err, ErrLink) {
			t.Errorf("accepted %s", name)
		}
	}
}
