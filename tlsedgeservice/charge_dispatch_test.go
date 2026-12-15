// The charge bind on real dispatchers (§13.7; owner decisions 812 and 813): the handler RegisterChargeHandlers puts
// on one of tlsedge's platform clients, a pool that took Inbound, answers a sidecar's TLS_CHARGE_BIND marked for the
// edge, with no Hello, over sidecartest's Net on connect's Required sessions and Service contracts both ways, as the
// front sends it (tls-signin-front-charge). The connection's own listener binds; another sidecar on the same Net,
// authenticated by connect as itself, gets BAD_GRANT for the same connection and grant. Every wait is on what the run
// delivers, bounded by the test's context.

package tlsedgeservice_test

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/tlsedgeservice"
)

func TestTlsChargeBindOverARealDispatcher(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	sidecars, _, err := net.AddSubprotocolSidecars("listener", "stranger")
	if err != nil {
		t.Fatal(err)
	}
	args, err := net.EdgeClientPoolArgs(sidecar.NewId())
	if err != nil {
		t.Fatal(err)
	}
	args.Settings = sidecar.DefaultEdgeClientPoolSettings()
	args.Settings.ClientCount = 1
	args.Inbound = tlsedgeservice.Inbound
	pool, err := sidecar.NewEdgeClientPool(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	edgeClient := pool.Clients()[0]
	edgeClientId := connect.Id(edgeClient.ClientId)
	for _, sidecarOnNet := range sidecars {
		net.SetContractProvideMode(sidecarOnNet.ClientId(), edgeClientId, connectprotocol.ProvideMode_Service)
		net.SetContractProvideMode(edgeClientId, sidecarOnNet.ClientId(), connectprotocol.ProvideMode_Service)
		release, err := sidecarOnNet.Subprotocol().HoldProvideMode(connectprotocol.ProvideMode_Service)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
	listener, stranger := sidecars[0], sidecars[1]

	world := newTestChargeWorld(t, nil)
	remove, err := world.service.RegisterChargeHandlers(edgeClient.Subprotocol)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	if _, err := world.service.RegisterChargeHandlers(nil); err == nil {
		t.Fatal("a handler went on no dispatcher")
	}
	world.dialer.setListener(sidecar.Id(listener.ClientId()))
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	body, err := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: visitor.connectionId.Bytes(), Grant: world.grant(t, claims)})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(from *sidecartest.SubprotocolSidecar) protocol.TlsChargeBindStatus {
		t.Helper()
		answer, err := from.Subprotocol().Call(t.Context(), sidecar.Id(edgeClientId), protocol.MessageType_TLS_CHARGE_BIND, body, &sidecar.CallOptions{Edge: true})
		if err != nil {
			t.Fatalf("the call failed: %v", err)
		}
		result := &protocol.TlsChargeBindResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		return result.GetStatus()
	}
	if status := bind(stranger); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
		t.Fatalf("another sidecar's bind answered %v", status)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("another sidecar bound %v", counts)
	}
	if status := bind(listener); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the listener's bind answered %v", status)
	}
	world.roundTrip(t, visitor, 100)
	world.closeClean(t, visitor, 1)
	if _, visitorBytes := world.usedBytes(t); visitorBytes != 100 {
		t.Fatalf("the visitor's network paid %d", visitorBytes)
	}
}
