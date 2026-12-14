package dnsservice_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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

// An edge serving edgeTestRows at serial 3, with workers and a queue as given, and its admission under ctx,
// closed when the test ends.
func newAdmissionTestEdgeIn(t testing.TB, ctx context.Context, workerCount int, queueCount int) (*testEdge, *dnsservice.DnsEdgeAdmission) {
	t.Helper()
	return newAdmissionTestEdgeWith(t, ctx, func(settings *dnsservice.DnsSettings) {
		settings.Edge.WorkerCount = workerCount
		settings.Edge.QueueCount = queueCount
	})
}

// An edge serving edgeTestRows at serial 3 under settings change made, and its admission under ctx, closed when
// the test ends.
func newAdmissionTestEdgeWith(t testing.TB, ctx context.Context, change func(settings *dnsservice.DnsSettings)) (*testEdge, *dnsservice.DnsEdgeAdmission) {
	t.Helper()
	settings := edgeTestSettings(t)
	settings.Rrl.ResponsesPerSecond = 1000
	change(settings)
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	edge := newTestEdge(t, settings)
	edge.publish(t, edgeTestView(t, settings, 3, edgeTestRows()))
	admission, err := dnsservice.NewDnsEdgeAdmission(ctx, edge.edge, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admission.Close)
	return edge, admission
}

// newAdmissionTestEdgeIn under the test's context.
func newAdmissionTestEdge(t testing.TB, workerCount int, queueCount int) (*testEdge, *dnsservice.DnsEdgeAdmission) {
	t.Helper()
	return newAdmissionTestEdgeIn(t, t.Context(), workerCount, queueCount)
}

// A query's bytes as a resolver sends them, and the source it sends them from.
func admissionSourceQuery(t testing.TB, name string, id uint16, source string) ([]byte, net.Addr) {
	t.Helper()
	query := edgeTestQuery(name, dns.TypeA, true)
	query.Id = id
	data, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(source), 5353))
}

// A socket whose writes wait until the test lets them go, each write announced as it begins.
type admissionHeldConn struct {
	*testPacketConn
	entered chan struct{}
	release chan struct{}
}

// A held socket with nothing written yet.
func newAdmissionHeldConn() *admissionHeldConn {
	return &admissionHeldConn{testPacketConn: newTestPacketConn(), entered: make(chan struct{}, 64), release: make(chan struct{})}
}

// Announces the write, then waits until the test lets writes go.
func (self *admissionHeldConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	self.entered <- struct{}{}
	<-self.release
	return self.testPacketConn.WriteTo(buffer, addr)
}

// A socket whose first write panics, as a fault anywhere in a query's answer would.
type admissionPanickingConn struct {
	*testPacketConn
	panicked atomic.Bool
}

// Panics the first time, and writes after.
func (self *admissionPanickingConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	if self.panicked.CompareAndSwap(false, true) {
		panic("a fault in one query's answer")
	}
	return self.testPacketConn.WriteTo(buffer, addr)
}

// Each query the decoder hands over is answered to its own source on the socket it came from: a name under
// the root signed from the view, a name in no root REFUSED, and a datagram that is no query nothing at all.
func TestDnsEdgeAdmissionAnswersEachQueryToItsSource(t *testing.T) {
	edge, admission := newAdmissionTestEdge(t, 1, 8)
	conn := newTestPacketConn()
	handler := admission.Handler(conn)

	zoneQuery, zoneSource := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 101, "192.0.2.1")
	handler(zoneQuery, zoneSource)
	reply, addr := conn.receive(t)
	if reply.Id != 101 || reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) != 2 || addr.String() != zoneSource.String() {
		t.Fatalf("a zone query got %v to %v", reply, addr)
	}
	edge.wantSigned(t, reply)

	otherQuery, otherSource := admissionSourceQuery(t, "www.other.example.", 102, "198.51.100.7")
	handler(otherQuery, otherSource)
	reply, addr = conn.receive(t)
	if reply.Id != 102 || reply.Rcode != dns.RcodeRefused || len(reply.Answer) != 0 || addr.String() != otherSource.String() {
		t.Fatalf("a name in no root got %v to %v", reply, addr)
	}

	// one worker answers in order, so the next reply after a response's is the query after it
	response := &dns.Msg{}
	response.SetQuestion("www.net1."+edgeTestRoot, dns.TypeA)
	response.Id = 103
	response.Response = true
	responseData, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	handler(responseData, zoneSource)
	nextQuery, _ := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 104, "192.0.2.1")
	handler(nextQuery, zoneSource)
	reply, _ = conn.receive(t)
	if reply.Id != 104 || conn.pending() != 0 {
		t.Fatalf("a response was answered, or the query after it was not: %v", reply)
	}
	if refused := edge.host.Metrics.Value("urnetwork_dnsedge_answers_total", dns.RcodeToString[dns.RcodeRefused]); refused != 1 {
		t.Errorf("refused answers %v", refused)
	}
}

// The decoder never waits: with the one worker held in a write and the queue full, every further query is
// dropped and counted at once, and what was admitted is answered in order once the write is let go.
func TestDnsEdgeAdmissionNeverBlocksItsCaller(t *testing.T) {
	edge, admission := newAdmissionTestEdge(t, 1, 2)
	conn := newAdmissionHeldConn()
	handler := admission.Handler(conn)
	queries := [][]byte{}
	var source net.Addr
	for id := range uint16(5) {
		query, addr := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 200+id, "192.0.2.1")
		queries = append(queries, query)
		source = addr
	}
	handler(queries[0], source)
	select {
	case <-conn.entered:
	case <-t.Context().Done():
		t.Fatal("the worker never wrote the first answer")
	}
	// the worker is held in its write: two fill the queue and the rest have no room
	for _, query := range queries[1:] {
		handler(query, source)
	}
	if dropped := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "queue_full"); dropped != 2 {
		t.Fatalf("dropped %v past the queue, want 2", dropped)
	}
	close(conn.release)
	for _, id := range []uint16{200, 201, 202} {
		if reply, _ := conn.receive(t); reply.Id != id {
			t.Fatalf("answered %d, want %d", reply.Id, id)
		}
	}
	// a query after the three answers is answered next, so the two dropped never were
	last, _ := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 299, "192.0.2.1")
	handler(last, source)
	if reply, _ := conn.receive(t); reply.Id != 299 || conn.pending() != 0 {
		t.Fatalf("after the drops %v", reply)
	}
}

// A panic in one query's answer ends that query alone: it is counted, nothing is written for it, and the
// same worker answers the next.
func TestDnsEdgeAdmissionEndsOnlyThePanickingQuery(t *testing.T) {
	edge, admission := newAdmissionTestEdge(t, 1, 4)
	conn := &admissionPanickingConn{testPacketConn: newTestPacketConn()}
	handler := admission.Handler(conn)
	first, source := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 301, "192.0.2.1")
	second, _ := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 302, "192.0.2.1")
	handler(first, source)
	handler(second, source)
	reply, _ := conn.receive(t)
	if reply.Id != 302 || conn.pending() != 0 {
		t.Fatalf("after a panic %v", reply)
	}
	if panics := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "panic"); panics != 1 {
		t.Errorf("panics %v", panics)
	}
	for _, line := range edge.log.capture.all() {
		for _, part := range []string{"www.net1", "192.0.2.1", "a fault in one query"} {
			if strings.Contains(line, part) {
				t.Errorf("logged %q", line)
			}
		}
	}
}

// The admission's end lets the worker finish the answer in hand, drops what waits, counted, and admits
// nothing after; Close returns once the worker has ended.
func TestDnsEdgeAdmissionEndDropsWhatWaits(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	edge, admission := newAdmissionTestEdgeIn(t, ctx, 1, 4)
	conn := newAdmissionHeldConn()
	handler := admission.Handler(conn)
	for id := range uint16(3) {
		query, source := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 400+id, "192.0.2.1")
		handler(query, source)
		if id == 0 {
			select {
			case <-conn.entered:
			case <-t.Context().Done():
				t.Fatal("the worker never wrote the first answer")
			}
		}
	}
	// the admission's context ends at once, with the worker held in its write and two waiting
	cancel()
	close(conn.release)
	admission.Close()
	if reply, _ := conn.receive(t); reply.Id != 400 || conn.pending() != 0 {
		t.Fatalf("after the end %v, %d more", reply, conn.pending())
	}
	late, source := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 499, "192.0.2.1")
	handler(late, source)
	if dropped := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "closed"); dropped != 3 {
		t.Errorf("dropped at the end %v, want 3", dropped)
	}
	if conn.pending() != 0 {
		t.Error("a query was answered after the end")
	}
}

// The queue holds at most edge.queue_bytes of queries together, whatever its count allows: with the one worker
// held in a write, two queries fill the bytes and a third is dropped and counted though the count has room, and
// the bytes a worker takes leave the bound, so a query after the answers is admitted again.
func TestDnsEdgeAdmissionBoundsTheBytesItHolds(t *testing.T) {
	probe, _ := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 600, "192.0.2.1")
	edge, admission := newAdmissionTestEdgeWith(t, t.Context(), func(settings *dnsservice.DnsSettings) {
		settings.Edge.WorkerCount = 1
		settings.Edge.QueueCount = 8
		settings.Edge.QueueByteCount = 2*len(probe) + 1
	})
	conn := newAdmissionHeldConn()
	handler := admission.Handler(conn)
	for id := range uint16(4) {
		query, source := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 600+id, "192.0.2.1")
		handler(query, source)
		if id == 0 {
			select {
			case <-conn.entered:
			case <-t.Context().Done():
				t.Fatal("the worker never wrote the first answer")
			}
		}
	}
	if dropped := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "queue_full"); dropped != 1 {
		t.Fatalf("dropped %v past edge.queue_bytes, want 1", dropped)
	}
	close(conn.release)
	for _, id := range []uint16{600, 601, 602} {
		if reply, _ := conn.receive(t); reply.Id != id {
			t.Fatalf("answered %d, want %d", reply.Id, id)
		}
	}
	last, source := admissionSourceQuery(t, "www.net1."+edgeTestRoot, 699, "192.0.2.1")
	handler(last, source)
	if reply, _ := conn.receive(t); reply.Id != 699 || conn.pending() != 0 {
		t.Fatalf("after the bytes were taken %v", reply)
	}
}
