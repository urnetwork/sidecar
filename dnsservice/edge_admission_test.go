package dnsservice_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar/dnsservice"
)

// An edge serving edgeTestRows at serial 3, with workers and a queue as given, and its admission under ctx,
// closed when the test ends.
func newAdmissionTestEdgeIn(t testing.TB, ctx context.Context, workerCount int, queueCount int) (*testEdge, *dnsservice.DnsEdgeAdmission) {
	t.Helper()
	settings := edgeTestSettings(t)
	settings.Rrl.ResponsesPerSecond = 1000
	settings.Edge.WorkerCount = workerCount
	settings.Edge.QueueCount = queueCount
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
func admissionTestQuery(t testing.TB, name string, id uint16, source string) ([]byte, net.Addr) {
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

func newAdmissionHeldConn() *admissionHeldConn {
	return &admissionHeldConn{testPacketConn: newTestPacketConn(), entered: make(chan struct{}, 64), release: make(chan struct{})}
}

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

	zoneQuery, zoneSource := admissionTestQuery(t, "www.net1."+edgeTestRoot, 101, "192.0.2.1")
	handler(zoneQuery, zoneSource)
	reply, addr := conn.receive(t)
	if reply.Id != 101 || reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) != 2 || addr.String() != zoneSource.String() {
		t.Fatalf("a zone query got %v to %v", reply, addr)
	}
	edge.wantSigned(t, reply)

	otherQuery, otherSource := admissionTestQuery(t, "www.other.example.", 102, "198.51.100.7")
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
	nextQuery, _ := admissionTestQuery(t, "www.net1."+edgeTestRoot, 104, "192.0.2.1")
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
		query, addr := admissionTestQuery(t, "www.net1."+edgeTestRoot, 200+id, "192.0.2.1")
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
	last, _ := admissionTestQuery(t, "www.net1."+edgeTestRoot, 299, "192.0.2.1")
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
	first, source := admissionTestQuery(t, "www.net1."+edgeTestRoot, 301, "192.0.2.1")
	second, _ := admissionTestQuery(t, "www.net1."+edgeTestRoot, 302, "192.0.2.1")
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
		query, source := admissionTestQuery(t, "www.net1."+edgeTestRoot, 400+id, "192.0.2.1")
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
	late, source := admissionTestQuery(t, "www.net1."+edgeTestRoot, 499, "192.0.2.1")
	handler(late, source)
	if dropped := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "closed"); dropped != 3 {
		t.Errorf("dropped at the end %v, want 3", dropped)
	}
	if conn.pending() != 0 {
		t.Error("a query was answered after the end")
	}
}
