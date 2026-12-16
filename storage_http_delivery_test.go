//go:build !sidecar_http && !ios_extension && !js

// Egress-free stream dispatch and offset tests. Only the isolated offset
// fixtures inject carrier observations. Synthetic peer labels stay unverified.
package sidecar

import (
	"bytes"
	"math"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

const testDeliveryTarget = "examplenet:" + SocketStoreName

// Check one interval, including a fully direct delivery with zero relay bytes.
func testDeliveryBytes(t *testing.T, start, end streamDeliveryCut, relay, direct uint64) {
	t.Helper()
	got, ok := end.bytesSince(start)
	if !ok || got.relay != relay || got.direct != direct {
		t.Fatalf("bytes in [%d,%d) = %+v, available %t, want relay %d, direct %d", start.offset, end.offset, got, ok, relay, direct)
	}
}

// Both open paths, the dispatcher's Peer handoff and the socket wrappers. A
// complete request and response arrive with familiar labels but no provenance.
func TestStorageHttpDeliveryCarriers(t *testing.T) {
	_, holder, dialer := newTestStreamSides(t, nil)
	header, err := storeOpenEarlyData(protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		t.Fatal(err)
	}
	incoming := testStreamAccepting(t, holder, testDeliveryTarget)
	opened, accepted := testStreamOpen(t, dialer, holder, incoming, &StreamOpenRequest{Target: testDeliveryTarget, EarlyData: header})
	defer opened.Close()
	defer accepted.Close()
	ticket := &protocol.SocketTicket{Name: SocketStoreName}
	client := newSocketConn(newSubprotocolSocketStream(opened), nil, nil, ticket, nil)
	server := newSocketConn(&socketListenerStream{stream: newSubprotocolSocketStream(accepted)}, nil, nil, ticket, nil)
	if got := testStreamReadFull(t, accepted, len(header)); !bytes.Equal(got, header) {
		t.Fatalf("StoreOpen %x", got)
	}
	if _, ok := server.storageHttpCut(1); ok {
		t.Fatal("StoreOpen became HTTP")
	}
	requestStart, _ := server.storageHttpCut(2)
	responseStart, _ := client.storageHttpCut(0)
	dialer.setDeliver(func(from, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if envelope.Type != uint32(protocol.MessageType_STREAM_DATA) {
			return envelope
		}
		peer := from.peerTo(to)
		if from == dialer {
			peer.TransportType = connect.TransportTypeP2p
		} else {
			peer.TransportType = connect.TransportTypeH3DnsPump
		}
		to.subprotocol.receive(connect.SourceId(from.clientId), envelope, peer)
		return nil
	})
	request := []byte("GET / HTTP/1.1\r\nHost: evs-store.invalid\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n")
	if n, err := client.Write(request); n != len(request) || err != nil {
		t.Fatalf("request %d, %v", n, err)
	}
	if got := testStreamReadFull(t, accepted, len(request)); !bytes.Equal(got, request) {
		t.Fatal("request bytes changed")
	}
	if n, err := server.Write(response); n != len(response) || err != nil {
		t.Fatalf("response %d, %v", n, err)
	}
	if got := testStreamReadFull(t, opened, len(response)); !bytes.Equal(got, response) {
		t.Fatal("response bytes changed")
	}
	requestEnd, _ := server.storageHttpCut(2 + uint64(len(request)))
	responseEnd, _ := client.storageHttpCut(uint64(len(response)))
	for _, interval := range []struct {
		start, end streamDeliveryCut
		length     uint64
	}{
		{start: requestStart, end: requestEnd, length: uint64(len(request))},
		{start: responseStart, end: responseEnd, length: uint64(len(response))},
	} {
		start, end := interval.start, interval.end
		if start.owner == nil || start.owner != end.owner || start.unknown != 0 ||
			end.unknown != interval.length || end.relay != 0 {
			t.Fatalf("missing or misclassified delivery from %+v to %+v", start, end)
		}
		if _, ok := end.bytesSince(start); ok {
			t.Fatal("a label alone proved a carrier")
		}
	}
	if _, ok := responseEnd.bytesSince(requestStart); ok || requestStart.owner == responseStart.owner {
		t.Fatal("mixed directions on one stream")
	}
	// A header sent by Write instead of OPEN remains readable without a meter.
	legacyDialer, legacyHolder := testStreamOpen(t, dialer, holder, incoming, &StreamOpenRequest{Target: testDeliveryTarget})
	defer legacyDialer.Close()
	defer legacyHolder.Close()
	payload := append(bytes.Clone(header), request...)
	if n, err := legacyDialer.Write(payload); n != len(payload) || err != nil {
		t.Fatalf("legacy request %d, %v", n, err)
	}
	if got := testStreamReadFull(t, legacyHolder, len(payload)); !bytes.Equal(got, payload) {
		t.Fatal("unobserved data changed")
	}
	if legacyDialer.delivery != nil || legacyHolder.delivery != nil {
		t.Fatal("legacy stream supplied an observation")
	}
}

// A single opener with local credit, no sender goroutine and no network.
// Injecting frames here permits overlap, replay and partial consumption.
func testDeliveryOpener(t *testing.T) *SubprotocolStream {
	t.Helper()
	header, err := storeOpenEarlyData(protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		t.Fatal(err)
	}
	pair := newTestStreamPair(t, testStreamSettings(), header)
	frames, err := pair.acceptor.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testStreamDeliver(t, pair.opener, frames); err != nil {
		t.Fatal(err)
	}
	stream := newSubprotocolStream(&Subprotocol{log: NewNoopLogger()}, &streamPeer{}, pair.opener.streamId, pair.opener)
	stream.identity = &SubprotocolPeerIdentity{}
	stream.target = testDeliveryTarget
	stream.delivery = newStorageHttpDelivery(stream, header)
	return stream
}

// A saved prefix survives a carrier change. Only the suffix that actually
// advances receivedOffset counts. Recover a cut after read-ahead in the last
// run, and refuse a lost cut in an older run.
func TestStorageHttpDeliveryBoundaries(t *testing.T) {
	s := testDeliveryOpener(t)
	start, _ := s.deliveryCut(0)
	s.receive(&protocol.StreamData{Data: []byte("abcd")}, connect.ReceiveCarrierRelay)
	if _, ok := s.deliveryCut(4); ok {
		t.Fatal("unconsumed bytes gave a cut")
	}
	if got := testStreamReadFull(t, s, 4); string(got) != "abcd" {
		t.Fatalf("first data %q", got)
	}
	saved, _ := s.deliveryCut(3)
	s.receive(&protocol.StreamData{Data: []byte("abcd")}, connect.ReceiveCarrierUnknown)
	s.receive(&protocol.StreamData{Offset: 2, Data: []byte("cdefg")}, connect.ReceiveCarrierDirect)
	s.receive(&protocol.StreamData{Offset: 7, Data: []byte("hi")}, connect.ReceiveCarrierRelay)
	s.receive(&protocol.StreamData{Offset: 9, Data: []byte("j")}, connect.ReceiveCarrierRelay)
	if got := testStreamReadFull(t, s, 6); string(got) != "efghij" {
		t.Fatalf("suffix %q", got)
	}
	if _, ok := s.deliveryCut(4); ok {
		t.Fatal("guessed an old prefix")
	}
	runStart, _ := s.deliveryCut(7)
	testDeliveryBytes(t, saved, runStart, 1, 3)
	cut, _ := s.deliveryCut(8)
	end, _ := s.deliveryCut(10)
	testDeliveryBytes(t, start, saved, 3, 0)
	testDeliveryBytes(t, saved, cut, 2, 3)
	testDeliveryBytes(t, cut, end, 2, 0)
	testDeliveryBytes(t, start, end, 7, 3)
	otherStart, _ := testDeliveryOpener(t).deliveryCut(0)
	for _, wrong := range []streamDeliveryCut{otherStart, {}, end} {
		if _, ok := end.bytesSince(wrong); ok {
			t.Fatal("accepted a different lifetime, absent or empty interval")
		}
	}
	if _, ok := saved.bytesSince(end); ok {
		t.Fatal("accepted a reversed interval")
	}
}

// Unknown carriers invalidate precisely the affected intervals. Reset, a dropped
// read, a rejected frame or an offset beyond the delivered prefix cannot supply a cut.
func TestStorageHttpDeliveryUnavailable(t *testing.T) {
	s := testDeliveryOpener(t)
	start, _ := s.deliveryCut(0)
	for i, carrier := range []connect.ReceiveCarrier{connect.ReceiveCarrierUnknown, 254, 255} {
		s.receive(&protocol.StreamData{Offset: uint64(i), Data: []byte("x")}, carrier)
		testStreamReadFull(t, s, 1)
	}
	partial, ok := s.deliveryCut(2)
	if !ok || partial.unknown != 2 {
		t.Fatal("unknown suffix attributed across a read-ahead boundary")
	}
	unknown, ok := s.deliveryCut(3)
	if !ok || unknown.unknown != 3 {
		t.Fatalf("unknown prefix %+v", unknown)
	}
	s.receive(&protocol.StreamData{Offset: 3, Data: []byte("a")}, connect.ReceiveCarrierDirect)
	testStreamReadFull(t, s, 1)
	end, _ := s.deliveryCut(4)
	if _, ok := end.bytesSince(start); ok {
		t.Fatal("unknown interval reported")
	}
	testDeliveryBytes(t, unknown, end, 0, 1)
	if _, ok := s.deliveryCut(math.MaxUint64); ok {
		t.Fatal("future cut")
	}
	s.receive(&protocol.StreamData{Offset: 5, Data: []byte("gap")}, connect.ReceiveCarrierRelay)
	if _, ok := s.deliveryCut(4); ok || s.delivery.relay != 0 || s.state.err == nil {
		t.Fatal("rejected data contributed or reset left a live cut")
	}
	testDeliveryBytes(t, unknown, end, 0, 1)
	stopped := testDeliveryOpener(t)
	stopped.state.stopReading()
	stopped.receive(&protocol.StreamData{Data: []byte("dropped")}, connect.ReceiveCarrierRelay)
	if _, ok := stopped.deliveryCut(7); ok || stopped.delivery.relay != 0 || stopped.state.consumedOffset != 7 {
		t.Fatal("a discarded interval looked delivered")
	}
}

// Only canonical store HTTP with a peer, the right stream role and the
// admitted socket ticket can supply an observation.
func TestStorageHttpDeliveryScope(t *testing.T) {
	s := testDeliveryOpener(t)
	header := []byte{storeOpenWireVersion, byte(protocol.StoreOpenKind_STORE_OPEN_HTTP)}
	for _, invalid := range [][]byte{nil, header[:1], {2, 1}, {1, byte(protocol.StoreOpenKind_STORE_OPEN_HINTS)}, {1, 1, 'G'}} {
		if newStorageHttpDelivery(s, invalid) != nil {
			t.Fatalf("observed unsupported early data %x", invalid)
		}
	}
	for _, target := range []string{"", ":" + SocketStoreName, testStreamTarget, "bad:prefix:" + SocketStoreName} {
		s.target = target
		if newStorageHttpDelivery(s, header) != nil {
			t.Fatalf("observed target %q", target)
		}
	}
	s.target = testDeliveryTarget
	s.edge = true
	if newStorageHttpDelivery(s, header) != nil {
		t.Fatal("observed edge")
	}
	s.edge = false
	s.identity = nil
	if newStorageHttpDelivery(s, header) != nil {
		t.Fatal("observed stream without identity")
	}
	s = testDeliveryOpener(t)
	transport := newSubprotocolSocketStream(s)
	for _, ticket := range []*protocol.SocketTicket{nil, {Name: "other"}, {Name: SocketStoreName, NameToken: []byte("opaque")}} {
		if _, ok := newSocketConn(transport, nil, nil, ticket, nil).storageHttpCut(0); ok {
			t.Fatal("accepted a missing, unrelated or blinded ticket")
		}
	}
	wrongRole := newSocketConn(&socketListenerStream{stream: transport}, nil, nil, &protocol.SocketTicket{Name: SocketStoreName}, nil)
	if _, ok := wrongRole.storageHttpCut(0); ok {
		t.Fatal("accepted mismatched direction")
	}
}

// Exercise every sequence of three observations. Saved prefixes isolate the
// exact interval even across provenance changes, including an unknown between
// two known carriers or an unknown entirely outside the requested interval.
func TestStorageHttpDeliveryProvenance(t *testing.T) {
	carriers := []connect.ReceiveCarrier{connect.ReceiveCarrierUnknown, connect.ReceiveCarrierRelay, connect.ReceiveCarrierDirect}
	for _, first := range carriers {
		for _, second := range carriers {
			for _, third := range carriers {
				testDeliveryPath(t, [3]connect.ReceiveCarrier{first, second, third})
			}
		}
	}
}

// Compare each interval between saved cuts with the individual deliveries.
func testDeliveryPath(t *testing.T, path [3]connect.ReceiveCarrier) {
	t.Helper()
	s := testDeliveryOpener(t)
	var cuts [4]streamDeliveryCut
	cuts[0], _ = s.deliveryCut(0)
	if cuts[0].owner == nil {
		t.Fatal("missing origin")
	}
	for i, carrier := range path {
		s.receive(&protocol.StreamData{Offset: uint64(i), Data: []byte("x")}, carrier)
		testStreamReadFull(t, s, 1)
		cut, ok := s.deliveryCut(uint64(i + 1))
		if !ok {
			t.Fatalf("missing prefix %d on %v", i+1, path)
		}
		cuts[i+1] = cut
	}
	for start := range path {
		var relay, direct uint64
		for end := start + 1; end <= len(path); end++ {
			switch path[end-1] {
			case connect.ReceiveCarrierRelay:
				relay++
			case connect.ReceiveCarrierDirect:
				direct++
			}
			if relay+direct == uint64(end-start) {
				testDeliveryBytes(t, cuts[start], cuts[end], relay, direct)
			} else if _, ok := cuts[end].bytesSince(cuts[start]); ok {
				t.Fatalf("available interval [%d,%d) on %v", start, end, path)
			}
		}
	}
}
