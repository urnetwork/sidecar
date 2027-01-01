// Exercise the real userspace resolver against a bridge with no host
// sockets. Only a tunnel packet can satisfy the observation.

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/device"
)

// Records the destination port without sending anything out.
type testTunDnsBridge struct {
	urTunBridge
	upstream device.BridgeResolverUpstream
	port     chan uint16
}

// Record the current upstream for the next request.
func (self *testTunDnsBridge) SetTunnelResolver(upstream device.BridgeResolverUpstream) {
	self.upstream = upstream
}

// Observe the destination port and return each borrowed packet.
func (self *testTunDnsBridge) RouteBurst(packets [][]byte, send func(client connect.UserNatClient, packets [][]byte)) {
	for _, packet := range packets {
		var offset int
		if len(packet) >= 20 && packet[0]>>4 == 4 {
			offset = int(packet[0]&15) * 4
		}
		if len(packet) >= 40 && packet[0]>>4 == 6 {
			offset = 40
		}
		if 0 < offset && offset+4 <= len(packet) {
			select {
			case self.port <- binary.BigEndian.Uint16(packet[offset+2 : offset+4]):
			default:
			}
		}
		connect.MessagePoolReturn(packet)
	}
}

// Device only, no exit, an exit, a lost exit and device only again.
// No lookups can succeed outside the test bridge.
func TestTunDnsFollowsDefault(t *testing.T) {
	settings := urTunResolverSettings()
	if !settings.EnableRemoteDoh || settings.EnableLocalDns || settings.EnableLocalDoh || settings.EnableRemoteDns {
		t.Fatal("ordinary DNS can leave the tunnel or use a plain resolver")
	}
	bridge := &testTunDnsBridge{port: make(chan uint16, 8)}
	tun := &urTun{ctx: t.Context(), settings: defaultUrTunSettings(), bridge: bridge}
	change := func(plan urTunDefaultPlan) {
		t.Helper()
		if err := tun.routeDns(plan); err != nil {
			t.Fatal(err)
		}
	}
	defer change(urTunDefaultPlan{})
	change(urTunDefaultPlan{})
	if bridge.upstream != nil {
		t.Fatal("a device-only connection took ordinary names")
	}
	message := &dnsmessage.Message{Header: dnsmessage.Header{ID: 733, RecursionDesired: true}, Questions: []dnsmessage.Question{
		{Name: dnsmessage.MustNewName("network.example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
	}}
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		if bridge.upstream == nil {
			t.Fatal("no refusal installed")
		}
		if _, err := bridge.upstream(t.Context(), wire); !errors.Is(err, errUrTunDns) {
			t.Fatalf("wanted a refusal, got %v", err)
		}
	}
	change(urTunDefaultPlan{Take: true})
	refused()
	full := urTunDefaultPlan{Take: true, Destination: true}
	change(full)
	before := tun.dns.Load()
	change(full)
	if tun.dns.Load() != before {
		t.Fatal("recreated the resolver on an unchanged plan")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func(ask device.BridgeResolverUpstream) {
		_, err := ask(ctx, wire)
		finished <- err
	}(bridge.upstream)
	select {
	case <-ctx.Done():
		t.Fatal("no connection through the tunnel")
	case err := <-finished:
		t.Fatalf("lookup ended before the first tunnel packet, %v", err)
	case port := <-bridge.port:
		if port != 443 {
			t.Fatalf("unexpected destination port %d", port)
		}
	}
	cancel()
	if err := <-finished; !errors.Is(err, errUrTunDns) {
		t.Fatalf("unexpected result, %v", err)
	}
	change(urTunDefaultPlan{Take: true})
	refused()
	change(urTunDefaultPlan{})
	if bridge.upstream != nil || tun.dns.Load() != nil {
		t.Fatal("kept taking ordinary names on release")
	}
}

// A route can change without changing the local addresses. Coalesce
// those notices on the regular sync queue while carrying default traffic.
func TestTunRefreshesDefaultOnRouteChange(t *testing.T) {
	system := newTestTunSystem()
	ctx, cancel := context.WithCancel(t.Context())
	tun := &urTun{
		ctx: ctx, system: system, settings: defaultUrTunSettings(),
		syncWake: make(chan struct{}, 1), localWake: make(chan struct{}, 1), localDone: make(chan struct{}),
	}
	tun.settings.LocalDelay = time.Hour
	go tun.runLocal()
	defer func() { cancel(); <-tun.localDone }()
	changed := <-system.changed
	changed()
	if len(tun.syncWake) != 0 {
		t.Fatal("a device-only connection requested a default refresh")
	}
	tun.dns.Store(&urTunDns{})
	changed()
	changed()
	if len(tun.syncWake) != 1 {
		t.Fatal("a new public route did not request one refresh")
	}
	<-tun.syncWake
	tun.wantLocal()
	if len(tun.syncWake) != 0 {
		t.Fatal("the sync would request itself again")
	}
}
