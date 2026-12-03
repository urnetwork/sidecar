package dnsservice_test

// A panic answering a TCP query ends its connection alone (owner decision 810): the edge runs in connect's
// process behind the lb_alt front's TCP 53 (W9), so a fault in one query must never reach the process.

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// A listener whose first accepted connection panics on its first write, as a fault anywhere in a query's
// answer would; every later connection is the socket's own.
type edgeTcpPanickingListener struct {
	net.Listener
	panicked atomic.Bool
}

// The next connection, the first one panicking on its write.
func (self *edgeTcpPanickingListener) Accept() (net.Conn, error) {
	conn, err := self.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if self.panicked.CompareAndSwap(false, true) {
		return &edgeTcpPanickingConn{Conn: conn}, nil
	}
	return conn, nil
}

// A connection whose writes panic.
type edgeTcpPanickingConn struct {
	net.Conn
}

// Panics, as a fault while answering would.
func (self *edgeTcpPanickingConn) Write(p []byte) (int, error) {
	panic("a fault in one tcp query's answer")
}

// The panic is counted and its connection closed, with nothing of the query or its source logged, and the edge
// answers the next connection as before.
func TestEdgeTcpEndsOnlyThePanickingConnection(t *testing.T) {
	edge := newTestEdge(t, edgeTestSettings(t))
	edge.publish(t, edgeTestView(t, edge.settings, 7, edgeTestRows()))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		served <- edge.edge.Serve(&edgeTcpPanickingListener{Listener: listener})
	}()
	t.Cleanup(func() {
		listener.Close()
		<-served
	})

	first := edgeTcpDial(t, listener.Addr().String())
	query := edgeTestQuery("www.net1."+edgeTestRoot, dns.TypeA, true)
	query.Id = 11
	edgeTcpWrite(t, first, query)
	if !edgeTcpClosed(first) {
		t.Fatal("the panicking connection was not closed")
	}
	edge.awaitTcpCount(t, 0)
	if panics := edge.host.Metrics.Value("urnetwork_dnsedge_dropped_total", "panic"); panics != 1 {
		t.Errorf("panics %v", panics)
	}

	second := edgeTcpDial(t, listener.Addr().String())
	query.Id = 12
	edgeTcpWrite(t, second, query)
	reply, err := edgeTcpRead(second)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Id != 12 || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
		t.Fatalf("the next connection got %v", reply)
	}
	edge.wantSigned(t, reply)

	for _, line := range edge.log.capture.all() {
		for _, part := range []string{"www.net1", "127.0.0.1", "a fault in one tcp query"} {
			if strings.Contains(line, part) {
				t.Errorf("logged %q", line)
			}
		}
	}
}
