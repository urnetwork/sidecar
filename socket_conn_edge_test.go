//go:build !sidecar_http && !ios_extension && !js

// SocketConn.CallEdge on real dispatchers (§13.7's charge bind; owner decisions 624 and 812): a tls/ listener's stream
// that admission took as an edge's calls the edge client that opened it, on the dispatcher of the generation that
// admitted it, with no Hello, and the edge's handler hears the listener's own client; a sidecar's stream, and an edge's
// on a generation with no dispatcher, are refused before anything is sent.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A tls/ listener on the listen fixture's scripted registrar, and the rpc pair's two dispatchers: the listener's own
// generation, a sidecar's, and the tlsedge client that dials it, an edge's.
type socketConnEdgeWorld struct {
	fixture      *testListenFixture
	listener     *SocketListener
	listenerSide *testRpcSide
	edge         *testRpcSide
	// the fixture's generation with listenerSide's dispatcher and client
	generation *socketGeneration
}

// A world whose listener serves tls/443/blog.
func newSocketConnEdgeWorld(t *testing.T) *socketConnEdgeWorld {
	t.Helper()
	fixture := newTestListenFixture(t)
	fixture.component.listenAction = func(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
		return &SidecarAction{Kind: SidecarActionListen, Canonical: []byte(name), Risk: SidecarRiskNormal}, nil
	}
	listener := fixture.listen(t, "tls/443/blog", nil)
	t.Cleanup(func() { listener.Close() })
	pair := newTestRpcPair(t)
	listenerSide := pair.add(nil, nil)
	edge := pair.addEdge(nil)
	identity := *fixture.generation.identity
	identity.ClientId = Id(listenerSide.clientId)
	return &socketConnEdgeWorld{
		fixture:      fixture,
		listener:     listener,
		listenerSide: listenerSide,
		edge:         edge,
		generation: &socketGeneration{
			ctx:         t.Context(),
			seq:         fixture.generation.seq,
			subprotocol: listenerSide.subprotocol,
			identity:    &identity,
			authorize:   fixture.generation.authorize,
		},
	}
}

// The conn of an open of the listener on generation, which admission takes.
func (self *socketConnEdgeWorld) accept(t *testing.T, generation *socketGeneration, request *socketAdmissionRequest) *SocketConn {
	t.Helper()
	_, listenerEnd := newSocketStreamPipe(1024)
	if err := self.listener.acceptStream(t.Context(), generation, request, func() socketStream { return listenerEnd }, nil); err != nil {
		t.Fatalf("the open: %v", err)
	}
	conn, err := self.listener.AcceptSocket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// An edge's open of the listener from the world's edge client, on a ticket naming listenerClientId as its listener.
func (self *socketConnEdgeWorld) edgeRequest(t *testing.T, listenerClientId Id) *socketAdmissionRequest {
	t.Helper()
	ticket := self.fixture.ticket(t, self.listener, func(ticket *protocol.SocketTicket) {
		ticket.DialerNetworkId = self.fixture.service.urnetworkEdge.Bytes()
		ticket.DialerClientId = self.edge.clientId.Bytes()
		ticket.ListenerClientId = listenerClientId.Bytes()
	})
	return &socketAdmissionRequest{ticketBytes: ticket, sourceId: Id(self.edge.clientId), edge: true}
}

// A listener's conn whose stream the edge opened calls that edge on the admitting generation's dispatcher: the edge's
// handler hears the listener's own client with no peer identity, no Hello goes either way, and the answer is the
// call's.
func TestSocketConnCallEdgeReachesTheEdgeThatOpenedItsStream(t *testing.T) {
	world := newSocketConnEdgeWorld(t)
	requests := make(chan *SubprotocolRequest, 4)
	remove, err := world.edge.subprotocol.Handle(protocol.MessageType_TLS_CHARGE_BIND, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		requests <- &SubprotocolRequest{SourceId: request.SourceId, Peer: request.Peer, Body: bytes.Clone(request.Body)}
		return proto.Marshal(&protocol.TlsChargeBindResult{Status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND})
	}, &HandleOptions{Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	conn := world.accept(t, world.generation, world.edgeRequest(t, world.generation.identity.ClientId))
	body, err := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: NewId().Bytes(), Grant: "a.b.c"})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := conn.CallEdge(t.Context(), protocol.MessageType_TLS_CHARGE_BIND, body, 0)
	if err != nil {
		t.Fatalf("the call: %v", err)
	}
	result := &protocol.TlsChargeBindResult{}
	if err := proto.Unmarshal(answer, result); err != nil || result.GetStatus() != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the answer %v, %v", result, err)
	}
	request := testAwait(t, requests, "the edge's request")
	if request.SourceId != Id(world.listenerSide.clientId) || request.Peer != nil || !bytes.Equal(request.Body, body) {
		t.Errorf("the edge heard %v from %s", request.Peer, request.SourceId)
	}
	for _, side := range []*testRpcSide{world.listenerSide, world.edge} {
		if hellos := testSentOfType(side, protocol.MessageType_HELLO); len(hellos) != 0 {
			t.Errorf("%d Hellos went", len(hellos))
		}
	}
}

// A conn admitted for a sidecar's dial, an edge's conn on a generation with no dispatcher, and one whose ticket's network
// the registrar no longer names as urnetwork-edge call no edge, nor does a stream admission did not take as an edge's
// whatever its ticket says: each is refused ErrSocketConnNoEdge and nothing reaches the wire.
func TestSocketConnCallEdgeRefusedBeforeAnythingIsSent(t *testing.T) {
	world := newSocketConnEdgeWorld(t)
	// a sidecar's own stream: an application name a sidecar of the network dials, after its Hello
	application := world.fixture.listen(t, "db/primary", nil)
	defer application.Close()
	ticket := world.fixture.ticket(t, application, func(ticket *protocol.SocketTicket) {
		ticket.ListenerClientId = world.generation.identity.ClientId.Bytes()
	})
	_, listenerEnd := newSocketStreamPipe(1024)
	if err := application.acceptStream(t.Context(), world.generation, world.fixture.request(ticket), func() socketStream { return listenerEnd }, nil); err != nil {
		t.Fatalf("the sidecar's open: %v", err)
	}
	sidecarConn, err := application.AcceptSocket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// an edge's stream on a generation with no dispatcher
	orphanConn := world.accept(t, world.fixture.generation, world.edgeRequest(t, world.fixture.generation.identity.ClientId))
	// streams no open makes: an edge's ticket on a request that is not an edge's, and on one that came with a Hello
	edgeConn := world.accept(t, world.generation, world.edgeRequest(t, world.generation.identity.ClientId))
	edgeStream := edgeConn.stream.(*socketListenerStream)
	streamOf := func(request *socketAdmissionRequest) *SocketConn {
		stream := &socketListenerStream{listener: edgeStream.listener, stream: edgeStream.stream, ticket: edgeStream.ticket, request: request, generation: edgeStream.generation}
		return newSocketConn(stream, &SocketAddr{}, &SocketAddr{}, edgeStream.ticket, nil)
	}
	for name, conn := range map[string]*SocketConn{
		"a sidecar's":                  sidecarConn,
		"an edge's with no dispatcher": orphanConn,
		"a source that is no edge":     streamOf(&socketAdmissionRequest{sourceId: edgeStream.request.sourceId}),
		"a source that sent a Hello":   streamOf(&socketAdmissionRequest{sourceId: edgeStream.request.sourceId, edge: true, peer: world.fixture.dialer}),
		"a stream with no request":     streamOf(nil),
	} {
		if _, err := conn.CallEdge(t.Context(), protocol.MessageType_TLS_CHARGE_BIND, []byte("bind"), 0); !errors.Is(err, ErrSocketConnNoEdge) {
			t.Errorf("%s conn: %v", name, err)
		}
	}
	// the registrar names another network, and then none, as urnetwork-edge now
	otherNetworkId := NewId()
	for _, urnetworkEdge := range []*Id{&otherNetworkId, nil} {
		registrar := world.fixture.component.registrar
		func() {
			registrar.stateLock.Lock()
			defer registrar.stateLock.Unlock()
			registrar.state.admission.urnetworkEdge = urnetworkEdge
		}()
		if _, err := edgeConn.CallEdge(t.Context(), protocol.MessageType_TLS_CHARGE_BIND, []byte("bind"), 0); !errors.Is(err, ErrSocketConnNoEdge) {
			t.Errorf("an edge's conn once urnetwork-edge is %v: %v", urnetworkEdge, err)
		}
	}
	if sent := testSentOfType(world.listenerSide, protocol.MessageType_TLS_CHARGE_BIND); len(sent) != 0 {
		t.Errorf("%d binds went", len(sent))
	}
}
