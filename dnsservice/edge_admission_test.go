package dnsservice_test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar/dnsservice"
)

// A borrowed packet socket with a controlled start for each write.
type admissionTestPacketConn struct {
	*testPacketConn
	beforeWrite func()
}

func (self *admissionTestPacketConn) WriteTo(packet []byte, addr net.Addr) (int, error) {
	self.beforeWrite()
	return self.testPacketConn.WriteTo(packet, addr)
}

// A real signer with a barrier for answers. Self-checks sign immediately.
type admissionTestSigner struct {
	*dnsservice.DnsZskLocal
	beforeAnswer func(context.Context) error
}

func (self *admissionTestSigner) SignRrsets(ctx context.Context, purpose dnsservice.DnsSignPurpose, root string, zsk *dns.DNSKEY,
	notAfter time.Time, rrsets [][]dns.RR) ([]*dns.RRSIG, error) {
	if purpose == dnsservice.DnsSignPurposeAnswer {
		if err := self.beforeAnswer(ctx); err != nil {
			return nil, err
		}
	}
	return self.DnsZskLocal.SignRrsets(ctx, purpose, root, zsk, notAfter, rrsets)
}

// A query for the fixture's SOA, with an ID to identify the exact reply.
func admissionTestQuery(t testing.TB, id uint16, signed bool) []byte {
	t.Helper()
	message := edgeTestQuery(edgeTestRoot, dns.TypeSOA, signed)
	message.Id = id
	packet, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

// Waits for an event at the controlled boundary before advancing the test.
func awaitAdmissionTestEvent(t testing.TB, ctx context.Context, event <-chan struct{}, message string) {
	t.Helper()
	select {
	case <-event:
	case <-ctx.Done():
		t.Fatal(message)
	}
}

// Reads the next response and checks that it went back to the matching source.
func receiveAdmissionTestReply(t testing.TB, ctx context.Context, conn *testPacketConn, id uint16, addr net.Addr) *dns.Msg {
	t.Helper()
	select {
	case packet := <-conn.outbound:
		response := &dns.Msg{}
		if err := response.Unpack(packet.data); err != nil {
			t.Fatal(err)
		}
		if packet.addr == nil || packet.addr.String() != addr.String() || response.Id != id ||
			response.Rcode != dns.RcodeSuccess || !response.Authoritative {
			t.Fatalf("the socket did not return authoritative response %d to its source, got ID %d and rcode %d", id, response.Id, response.Rcode)
		}
		return response
	case <-ctx.Done():
		t.Fatalf("the socket did not write response %d", id)
		return nil
	}
}

func TestDnsEdgeAdmissionDropsPastTheQueueAndKeepsAnswering(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	settings := edgeTestSettings(t)
	settings.Edge.WorkerCount = 1
	settings.Edge.QueueCount = 1
	edge := newTestEdge(t, settings)
	edge.publish(t, edgeTestView(t, settings, 7, edgeTestRows()))
	admission, err := dnsservice.NewDnsEdgeAdmission(ctx, edge.edge, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admission.Close)
	writing := make(chan struct{})
	allowWrite := make(chan struct{})
	release := sync.OnceFunc(func() { close(allowWrite) })
	t.Cleanup(release)
	conn := &admissionTestPacketConn{testPacketConn: newTestPacketConn(), beforeWrite: sync.OnceFunc(func() {
		close(writing)
		<-allowWrite
	})}
	handler := admission.Handler(conn)
	peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.57:5353"))
	first := admissionTestQuery(t, 101, true)
	firstReturned := make(chan struct{})
	go func() {
		defer close(firstReturned)
		handler(first, peer)
	}()
	awaitAdmissionTestEvent(t, ctx, writing, "the first query did not reach its socket write")
	awaitAdmissionTestEvent(t, ctx, firstReturned, "the decoder callback waited for the held answer")

	queued := admissionTestQuery(t, 102, true)
	refused := admissionTestQuery(t, 103, true)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		handler(queued, peer)
		handler(refused, peer)
	}()
	awaitAdmissionTestEvent(t, ctx, returned, "a callback waited when the queue was full")
	if dropped := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "queue_full"); dropped != 1 {
		t.Fatalf("the full queue dropped %v datagrams, want one", dropped)
	}
	standalone := edge.serveUdp(t)
	standalone.sendBytes(t, admissionTestQuery(t, 104, true), "203.0.113.3")
	standalonePeer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.3:5353"))
	edge.wantSigned(t, receiveAdmissionTestReply(t, ctx, standalone, 104, standalonePeer))

	release()
	edge.wantSigned(t, receiveAdmissionTestReply(t, ctx, conn.testPacketConn, 101, peer))
	edge.wantSigned(t, receiveAdmissionTestReply(t, ctx, conn.testPacketConn, 102, peer))
	recoveryPeer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.57:5354"))
	handler(admissionTestQuery(t, 105, true), recoveryPeer)
	edge.wantSigned(t, receiveAdmissionTestReply(t, ctx, conn.testPacketConn, 105, recoveryPeer))
}

func TestDnsEdgeAdmissionCloseCancelsSigningAndDiscardsPendingQueries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	settings := edgeTestSettings(t)
	settings.Edge.WorkerCount = 1
	settings.Edge.QueueCount = 1
	edge := newTestEdge(t, settings)
	local, err := dnsservice.NewDnsZskLocal(edge.keys.zsk, settings, edge.clock)
	if err != nil {
		t.Fatal(err)
	}
	signing := make(chan struct{})
	signingCanceled := make(chan struct{})
	signer := &admissionTestSigner{DnsZskLocal: local, beforeAnswer: func(answerCtx context.Context) error {
		close(signing)
		select {
		case <-answerCtx.Done():
			close(signingCanceled)
			return answerCtx.Err()
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	view := edgeTestView(t, settings, 7, edgeTestRows())
	keys, err := dnsservice.SelfCheckSigner(ctx, view, edge.keys.window, signer, edge.keys.anchors, edge.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	edge.edge.PublishForTest(view, keys)
	admission, err := dnsservice.NewDnsEdgeAdmission(ctx, edge.edge, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admission.Close)
	conn := newTestPacketConn()
	defer conn.Close()
	handler := admission.Handler(conn)
	peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.57:5353"))
	handler(admissionTestQuery(t, 201, true), peer)
	awaitAdmissionTestEvent(t, ctx, signing, "the worker did not start signing the answer")
	handler(admissionTestQuery(t, 202, false), peer)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		admission.Close()
	}()
	awaitAdmissionTestEvent(t, ctx, signingCanceled, "closing the pool did not cancel the signer call")
	awaitAdmissionTestEvent(t, ctx, closed, "the canceled admission worker did not exit")
	handler(admissionTestQuery(t, 203, false), peer)
	admission.Close()
	if count := conn.pending(); count != 0 {
		t.Fatalf("the admission socket received %d replies during or after close", count)
	}
	select {
	case <-conn.closed:
		t.Fatal("closing the admission closed the decoder's socket")
	default:
	}
	standalone := edge.serveUdp(t)
	standalone.sendBytes(t, admissionTestQuery(t, 204, false), "203.0.113.3")
	standalonePeer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.3:5353"))
	receiveAdmissionTestReply(t, ctx, standalone, 204, standalonePeer)
}

func TestDnsEdgeAdmissionContainsAQueryPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	settings := edgeTestSettings(t)
	settings.Edge.WorkerCount = 1
	settings.Edge.QueueCount = 1
	edge := newTestEdge(t, settings)
	edge.publish(t, edgeTestView(t, settings, 7, edgeTestRows()))
	admission, err := dnsservice.NewDnsEdgeAdmission(ctx, edge.edge, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admission.Close)
	writing := make(chan struct{})
	var firstWrite sync.Once
	conn := &admissionTestPacketConn{testPacketConn: newTestPacketConn(), beforeWrite: func() {
		firstWrite.Do(func() {
			close(writing)
			panic("synthetic socket failure")
		})
	}}
	handler := admission.Handler(conn)
	peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.57:5353"))
	handler(admissionTestQuery(t, 301, false), peer)
	awaitAdmissionTestEvent(t, ctx, writing, "the first query did not reach its socket write")
	handler(admissionTestQuery(t, 302, false), peer)
	receiveAdmissionTestReply(t, ctx, conn.testPacketConn, 302, peer)
	if dropped := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "panic"); dropped != 1 {
		t.Fatalf("the query panic counted %v drops, want one", dropped)
	}
}
