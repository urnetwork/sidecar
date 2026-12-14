//go:build sidecar_testhooks

package dnsservice_test

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A panic inside a query's answer, past the decoder's hand-off and before anything is written, ends that query
// alone: the worker counts it and answers the next.
func TestDnsEdgeAdmissionRecoversAPanicInsideTheAnswer(t *testing.T) {
	var answers atomic.Int64
	remove, err := sidecartest.InstallTestHooks(nil, func(name string, key string) {
		if name == "dnsservice.edge_admission_answer.before" && answers.Add(1) == 1 {
			panic("a fault inside the edge's answer")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	edge, admission := newAdmissionTestEdge(t, 1, 4)
	conn := newTestPacketConn()
	handler := admission.Handler(conn)
	first, source := admissionBarrierTestQuery(t, "www.net1."+edgeTestRoot, 501, "192.0.2.1")
	second, _ := admissionBarrierTestQuery(t, "www.net1."+edgeTestRoot, 502, "192.0.2.1")
	handler(first, source)
	handler(second, source)
	reply, addr := conn.receive(t)
	if reply.Id != 502 || addr.String() != source.String() || conn.pending() != 0 {
		t.Fatalf("after a panic in the answer %v to %v", reply, addr)
	}
	edge.wantSigned(t, reply)
	if panics := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "panic"); panics != 1 {
		t.Errorf("panics %v", panics)
	}
}

// A packed signed A query for name with the given id, and the address it arrives from.
func admissionBarrierTestQuery(t testing.TB, name string, id uint16, source string) ([]byte, net.Addr) {
	t.Helper()
	query := edgeTestQuery(name, dns.TypeA, true)
	query.Id = id
	data, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(source), 5353))
}
