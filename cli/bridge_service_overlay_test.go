package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// A zone of one name.
type testUrServiceZone struct {
	host    string
	address netip.Addr
}

// See connect.LocalZone.
func (self *testUrServiceZone) Answer(host string, qtype uint16) ([]netip.Addr, uint32, bool) {
	switch host {
	case self.host:
		return []netip.Addr{self.address}, 60, true
	case "_services." + self.host:
		// a name of the zone that holds no address, as DNS-SD's are
		return nil, 60, true
	}
	return nil, 0, false
}

// A private name is known by the network's zones alone, before its bridge stands too, but for one the network publishes
// there; only one the bridge's zone gives an address resolves, a sidecar's where one of this network holds it; and nothing is dialed, or stays open, that the bridge does not route.
func TestUrServiceOverlayStaysInsideTheNetwork(t *testing.T) {
	address := netip.MustParseAddr("100.80.1.14")
	routes := []netip.Prefix{netip.MustParsePrefix("100.80.0.0/16")}
	var zone connect.LocalZone
	dials := 0
	var opened net.Conn
	onDial := func() {}
	overlay := &urServiceOverlay{
		zones:     func() []string { return []string{"a7q2m9x4k1.ur.example", ""} },
		published: func() []string { return []string{"www"} },
		localZone: func() connect.LocalZone { return zone },
		resolve: func(ctx context.Context, held string) (sidecar.Id, error) {
			if held != address.String() {
				return sidecar.Id{}, errUrServiceOverlayUnreached
			}
			return sidecar.NewId(), nil
		},
		routes: func() []netip.Prefix { return routes },
		dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			dials += 1
			near, far := net.Pipe()
			t.Cleanup(func() { far.Close() })
			opened = near
			onDial()
			return near, nil
		},
	}
	const name = "calendar.a7q2m9x4k1.ur.example"
	for host, private := range map[string]bool{
		name: true, "nobody.a7q2m9x4k1.ur.example": true, "www.a7q2m9x4k1.ur.example": false,
		"a7q2m9x4k1.ur.example": false, "xa7q2m9x4k1.ur.example": false, "calendar.example": false, "": false,
	} {
		if overlay.PrivateName(host) != private {
			t.Fatalf("%q private: %v", host, !private)
		}
	}
	ctx := context.Background()
	if _, _, err := overlay.Resolve(ctx, name); !errors.Is(err, errUrServiceOverlayUnreached) {
		t.Fatalf("before the bridge has a state: %v", err)
	}
	zone = &testUrServiceZone{host: name, address: address}
	resolved, ofNetwork, err := overlay.Resolve(ctx, name)
	if err != nil || resolved != address || !ofNetwork {
		t.Fatalf("the name resolves to %s, a sidecar's %v: %v", resolved, ofNetwork, err)
	}
	for _, host := range []string{"nobody.a7q2m9x4k1.ur.example", "_services." + name} {
		if _, _, err := overlay.Resolve(ctx, host); !errors.Is(err, errUrServiceOverlayUnreached) {
			t.Fatalf("%s, which has no address: %v", host, err)
		}
	}
	conn, err := overlay.Dial(ctx, netip.AddrPortFrom(address, 443))
	if err != nil || dials != 1 {
		t.Fatalf("a routed address: %v, %d dials", err, dials)
	}
	conn.Close()
	if _, err := overlay.Dial(ctx, netip.MustParseAddrPort("100.81.1.14:443")); !errors.Is(err, errUrServiceOverlayUnreached) || dials != 1 {
		t.Fatalf("an address the bridge does not route: %v, %d dials", err, dials)
	}
	// the route goes while the dial is under way
	onDial = func() { routes = nil }
	if _, err := overlay.Dial(ctx, netip.AddrPortFrom(address, 443)); !errors.Is(err, errUrServiceOverlayUnreached) {
		t.Fatalf("a route that went: %v", err)
	}
	if _, err := opened.Write([]byte("x")); err == nil {
		t.Fatal("a connection whose route went stays open")
	}
}

// ur tun's dial to an address no route of its own holds would leave by the device's own network, so it is refused: a
// block two networks share, which the tun leaves to the other one.
func TestUrForwardOverTunStaysOnItsRoutes(t *testing.T) {
	status := &urTunStatus{Routes: []string{"100.80.0.0/17", "100.80.128.0/18", "not a route"}}
	for address, carried := range map[string]bool{
		"100.80.1.14": true, "100.80.129.1": true, "::ffff:100.80.1.14": true, "100.80.200.1": false, "100.81.1.14": false, "192.0.2.1": false,
	} {
		if urTunCarries(status, netip.MustParseAddr(address)) != carried {
			t.Fatalf("%s carried: %v", address, !carried)
		}
	}
	if urTunCarries(&urTunStatus{}, netip.MustParseAddr("100.80.1.14")) {
		t.Fatal("a tun with no route yet carries an address")
	}
}

// The daemon gives connected services its network's private names with the network's bridge, and takes them back with
// it: a name of the network is then one no device holds, in place of one no overlay reaches, and a public name stays
// refused.
func TestUrDaemonGivesServicesItsPrivateNames(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	labels, err := running.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	const label = "a7q2m9x4k1"
	if err := labels.SetNetwork(sidecar.NetworkLabelRow{Root: testUrLabelRoot, NetworkId: network.NetworkId(), Label: label}); err != nil {
		t.Fatal(err)
	}
	egress, err := running.ServiceEgress()
	if err != nil {
		t.Fatal(err)
	}
	var control *sidecar.DaemonBridges
	bridges := newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "test",
		System:   world.system,
		Settings: testUrTunSettings(),
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: t.TempDir(),
			Settings:       sidecar.DefaultSidecarSettings(),
			Log:            sidecar.NewNoopLogger(),
			DaemonBridges:  func() *sidecar.DaemonBridges { return control },
		}),
	})
	defer bridges.close()
	control, err = newUrDaemonBridges(bridges, sidecar.DaemonLocalListen)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	refusal := func(name string) sidecar.ServiceErrorCode {
		t.Helper()
		if _, err = egress.PrivateKeyPin(world.ctx, name, 443); err == nil {
			t.Fatalf("%s showed a key", name)
		}
		return sidecar.ServiceErrorCodeOf(err)
	}
	const name = "calendar." + label + "." + testUrLabelRoot
	if code := refusal(name); code != sidecar.ServiceCodeAddressRefused {
		t.Fatalf("with no bridge: %v", err)
	}
	if _, err := bridges.bridgeNetwork(network.NetworkId(), running); err != nil {
		t.Fatal(err)
	}
	if code := refusal(name); code != sidecar.ServiceCodeUnreachable {
		t.Fatalf("a name of the network no device holds: %v", err)
	}
	if code := refusal("calendar.example"); code != sidecar.ServiceCodeAddressRefused {
		t.Fatalf("a public name: %v", err)
	}
	bridges.close()
	if code := refusal(name); code != sidecar.ServiceCodeAddressRefused {
		t.Fatalf("once the bridge ended: %v", err)
	}
}
