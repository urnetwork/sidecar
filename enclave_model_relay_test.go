//go:build !ios_extension && !sidecar_http

// Sponsor and host admission, and one opaque stream through an enclave.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Exercise both directions of admission after replay and restore.
func TestEnclaveRelayOwnDevicesOnly(t *testing.T) {
	network := newTestEnclaveNet(t)
	device := network.sponsorDevice.sidecarId
	incarnation := network.incarnation("relay agents")
	id := testConfigId("relay")
	network.mustPost(network.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.enclaveAdmission(incarnation, network.member, id))
	for _, phase := range testEnclaveAclStartAndRestore(t, network.testConfigNet) {
		state := phase.state
		now := time.UnixMilli(state.TimeMs())
		if !modelEnclavePair(state, device, incarnation.sidecarId, now) {
			t.Fatal("sponsor was refused")
		}
		for _, other := range []Id{network.owner.sidecarId, incarnation.sidecarId, NewId()} {
			if modelEnclavePair(state, other, incarnation.sidecarId, now) {
				t.Fatal("a different device used the relay")
			}
		}
		expires := time.UnixMilli(state.SidecarRow(incarnation.sidecarId).GetNotAfter())
		if modelEnclavePair(state, device, incarnation.sidecarId, expires) {
			t.Fatal("a lapsed incarnation served")
		}
	}
}

// Match exact origins, including explicit HTTPS ports, in one policy version.
func TestEnclaveRelayListedHostsOnly(t *testing.T) {
	on := true
	policy := &ComputePolicy{Version: 3, Direct: ComputePolicyDirectLine{Providers: []*ComputePolicyDirect{{ApiHost: "direct.example"}}}}
	definitions := &PlanDefinitions{PolicyVersion: 3, definitions: []*PlanDefinition{{On: &on, Hosts: PlanHosts{Api: "https://api.example", Issuer: "https://login.example:443"}}}}
	for _, host := range []string{"api.example", "direct.example", "login.example"} {
		if !modelRelayHostListed(host, policy, definitions) {
			t.Fatalf("refused %s", host)
		}
	}
	for _, host := range []string{"", "127.0.0.1", "api.example.evil", "api.example/", "api.example:443", "user@api.example", "API.example", "api.example."} {
		if modelRelayHostListed(host, policy, definitions) {
			t.Fatalf("accepted %s", host)
		}
	}
	definitions.PolicyVersion++
	if modelRelayHostListed("api.example", policy, definitions) {
		t.Fatal("kept a stale plans line")
	}
	definitions.PolicyVersion--
	on = false
	if modelRelayHostListed("api.example", policy, definitions) {
		t.Fatal("kept a disabled plan")
	}
}

// A window whose DNS and socket stay on this fixture.
type testPlanRelayWindow struct {
	t      *testing.T
	target net.Conn
	closed bool
}

// Synthetic public address chosen on the relay.
func (self *testPlanRelayWindow) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if host != "api.example" {
		self.t.Fatal("wrong host")
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.4")}, nil
}

// No substitution of a different address, host or port.
func (self *testPlanRelayWindow) DialPinned(ctx context.Context, host string, port uint16, addresses []netip.Addr) (net.Conn, error) {
	if host != "api.example" || port != 443 || len(addresses) != 1 || addresses[0].String() != "192.0.2.4" {
		self.t.Fatal("unpinned relay")
	}
	return self.target, nil
}

// Remember release of the session.
func (self *testPlanRelayWindow) Close() error { self.closed = true; return nil }

// A valid open and a relay for just one peer.
func testPlanRelay(t *testing.T, window *testPlanRelayWindow) (*enclaveModelRelay, *StreamIncoming) {
	t.Helper()
	device := NewId()
	metadata, err := proto.Marshal(&protocol.EnclaveModelOpen{Host: "api.example"})
	if err != nil {
		t.Fatal(err)
	}
	relay := &enclaveModelRelay{ctx: t.Context(), authorize: func(ctx context.Context, id Id) bool { return ctx.Err() == nil && id == device }, listed: func(host string) bool { return host == "api.example" }, open: func(ctx context.Context) (FetchSession, error) {
		if window == nil {
			t.Fatal("rejected open reached the socket")
		}
		return window, nil
	}}
	return relay, &StreamIncoming{Peer: &SubprotocolPeerIdentity{SidecarId: device, Admission: &AclSidecar{}}, Target: enclaveModelTarget, Metadata: metadata}
}

// No ticket, edge, restricted, anonymous or unlisted destination path.
func TestEnclaveRelayNotFromContainer(t *testing.T) {
	for _, change := range []func(*StreamIncoming){
		func(open *StreamIncoming) { open.Edge = true },
		func(open *StreamIncoming) { open.Peer = nil },
		func(open *StreamIncoming) { open.Peer.Admission = nil },
		func(open *StreamIncoming) { open.Peer.SidecarId = NewId() },
		func(open *StreamIncoming) { open.Peer.Restricted = true },
		func(open *StreamIncoming) { open.Ticket = []byte{1} },
		func(open *StreamIncoming) { open.Target = "container" },
		func(open *StreamIncoming) { open.Metadata = append(open.Metadata, 16, 1) },
		func(open *StreamIncoming) { open.Metadata = append(open.Metadata, open.Metadata...) },
		func(open *StreamIncoming) {
			open.Metadata = bytes.ReplaceAll(open.Metadata, []byte("api"), []byte("bad"))
		},
	} {
		relay, incoming := testPlanRelay(t, nil)
		change(incoming)
		if _, _, err := relay.connect(t.Context(), incoming); err == nil || relay.refused.Load() != 1 {
			t.Fatal("refusal missing")
		}
	}
}

// The opener sends only the listed host. A single opaque TLS record comes
// through byte for byte and no company address is resolved on the device.
func TestEnclaveRelaySeesNoContent(t *testing.T) {
	edge, company := net.Pipe()
	defer company.Close()
	window := &testPlanRelayWindow{t: t, target: edge}
	relay, incoming := testPlanRelay(t, window)
	done := make(chan struct{})
	device := &modelEnclaveSession{choice: "enclave:lab", current: func(ctx context.Context, host string) bool { return relay.listed(host) }, open: func(ctx context.Context, metadata []byte) (net.Conn, error) {
		if !bytes.Equal(metadata, incoming.Metadata) {
			t.Fatal("metadata beyond the company name")
		}
		conn, session, err := relay.connect(ctx, incoming)
		if err != nil {
			t.Fatal(err)
		}
		server, client := net.Pipe()
		go func() {
			defer close(done)
			defer session.Close()
			enclaveModelCopy(t.Context(), server, conn)
		}()
		return client, nil
	}}
	defer device.Close()
	addrs, err := device.Resolve(t.Context(), "api.example")
	if err != nil || len(addrs) != 0 {
		t.Fatal("the device resolved an address")
	}
	if _, err := device.DialPinned(t.Context(), "api.example", 80, nil); err == nil {
		t.Fatal("allowed cleartext port")
	}
	conn, err := device.DialPinned(t.Context(), "api.example", 443, addrs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.DialPinned(t.Context(), "api.example", 443, nil); err == nil {
		t.Fatal("reused a stream")
	}
	company.SetDeadline(time.Now().Add(5 * time.Second))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	record := []byte{23, 3, 3, 0, 4, 1, 2, 3, 4}
	go func() { conn.Write(record) }()
	got := make([]byte, len(record))
	if _, err := io.ReadFull(company, got); err != nil || !bytes.Equal(record, got) {
		t.Fatal("uplink")
	}
	go func() { company.Write(record) }()
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(record, got) {
		t.Fatal("downlink")
	}
	device.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream stayed up")
	}
	if !window.closed {
		t.Fatal("retained a stopped session")
	}
}

// An answer streams on through the relay past the time an open may take, up to the whole answer's bound, which ends both
// halves.
func TestEnclaveRelayCarriesAWholeAnswer(t *testing.T) {
	edge, company := net.Pipe()
	defer company.Close()
	relay, incoming := testPlanRelay(t, &testPlanRelayWindow{t: t, target: edge})
	clock, settings := newTlsCertTestClock(), DefaultPlanSettings()
	relay.clock, relay.dialTimeout, relay.streamTimeout = clock, settings.CallTimeout, settings.ResponseMaxDuration
	server, device := net.Pipe()
	defer device.Close()
	conn, session, err := relay.connect(t.Context(), incoming)
	if err != nil {
		t.Fatal(err)
	}
	go relay.carry(server, conn, session)
	clock.awaitTimer(t, settings.ResponseMaxDuration)
	// a guard against a broken test, never the proof
	guard := time.Now().Add(testScaled(30 * time.Second))
	company.SetDeadline(guard)
	device.SetDeadline(guard)

	clock.advance(settings.ResponseMaxDuration - time.Second)
	record := []byte{23, 3, 3, 0, 4, 1, 2, 3, 4}
	wrote := make(chan error, 1)
	go func() {
		_, err := company.Write(record)
		wrote <- err
	}()
	got := make([]byte, len(record))
	if _, err := io.ReadFull(device, got); err != nil || !bytes.Equal(record, got) {
		t.Fatalf("a record of a long answer: %x, %v", got, err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}

	clock.advance(time.Second)
	for name, conn := range map[string]net.Conn{"device": device, "company": company} {
		if n, err := conn.Read(got); n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("the %s's half past the answer's bound: %d bytes, %v", name, n, err)
		}
	}
}

// A stale incarnation between resolution and dial names the route, with no fallback.
func TestEnclaveRelayStoppedFailsNamingIt(t *testing.T) {
	up := true
	session := &modelEnclaveSession{choice: "enclave:lab", current: func(ctx context.Context, host string) bool { return up }, open: func(ctx context.Context, metadata []byte) (net.Conn, error) {
		t.Fatal("opened a stopped route")
		return nil, nil
	}}
	if _, err := session.Resolve(t.Context(), "api.example"); err != nil {
		t.Fatal(err)
	}
	up = false
	if _, err := session.DialPinned(t.Context(), "api.example", 443, nil); err == nil || !strings.Contains(err.Error(), "enclave:lab") {
		t.Fatal("lost selected route")
	}
}
