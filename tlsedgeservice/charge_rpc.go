// TLS_CHARGE_BIND's handler (§13.7; owner decisions 812 and 813): the front's call, on the pair's Service
// contract, to the tlsedge client that opened a connection, naming TlsEdgeOpen's connection id and the visitor's
// TlsChargeGrant. smtpedge's proof_rpc.go is the model: Inbound opens the pool's clients to the call, and
// RegisterChargeHandlers puts the handler on one client's dispatcher, which the host does for each of its K.
//
// The handler refuses a body past ChargeBindMaxByteCount before decoding it. It finds the connection by id and
// acts only for the connection's own listener, the client its stream reaches: any other caller, and a connection
// that is not live here, gets BAD_GRANT and learns nothing more, so a stranger cannot learn which connection ids
// are live. Then, in order:
//
//  1. the grant's signature under api's chg- keys as last loaded, and its claims' form: BAD_GRANT, as for no keys;
//  2. its host and port against the connection's normalized SNI and listening port, and its endpoint network
//     against the connection's: OTHER_ENDPOINT;
//  3. the visitor's address, TlsEdgeOpen's client_ip, inside the grant's /32 or /64: OUTSIDE_PREFIX;
//  4. its exp: BAD_GRANT;
//  5. the grant's {tcr_} mark, through ServiceHost.Redis: REVOKED. A Redis that does not answer gives an Error,
//     UNAVAILABLE, never BOUND.
//
// Statuses 2 to 5 bind nothing. Past them the visitor's network's lease is asked for (meter tls); refused, the
// answer is BALANCE_EMPTY and the connection stays the listening network's, unreset, so the front shows its
// top-up page under required. Taken, the binding commits and the answer is BOUND: every later chunk, both ways,
// is spent from it (charge_payer.go). A caller that gave up meanwhile, its timeout or its Cancel, gets nothing
// bound. A bind of the grant a connection holds live answers BOUND again, and any other bind of a bound
// connection BAD_GRANT, since a connection has one payer.
//
// The path reads Redis and asks Quota, never Postgres (I-12): it is a call beside the splice, not the bytes'
// path. Nothing here logs a grant, a claim or an address (I-7, I-13), and the metrics count statuses alone.
//
// Safe for concurrent use: the dispatcher runs each request on a goroutine of its own.

package tlsedgeservice

import (
	"context"
	"errors"
	"net"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A store the bind needs did not answer: the call answers an Error, UNAVAILABLE, and binds nothing.
var errTlsChargeUnavailable = errors.New("tlsedge could not check the charge grant")

// What tlsedge's platform clients take: what an edge that only dials takes (sidecar.EdgeDialInbound), and a
// listener's charge binds and their cancels, which the handler binds to the caller's own connection. The host
// passes it as EdgeClientPoolArgs.Inbound.
func Inbound(inbound sidecar.SubprotocolInbound) bool {
	switch inbound.MessageType {
	case protocol.MessageType_TLS_CHARGE_BIND, protocol.MessageType_CANCEL:
		return !inbound.Response && inbound.StreamId == 0
	default:
		return sidecar.EdgeDialInbound(inbound)
	}
}

// Registers TLS_CHARGE_BIND's handler on subprotocol, one platform client's dispatcher in the edge role whose pool
// took Inbound: mutating, so a bind sent again under its request_id runs once. remove takes it away. The host calls
// it once for each of its clients.
func (self *TlsEdgeService) RegisterChargeHandlers(subprotocol *sidecar.Subprotocol) (remove func(), err error) {
	if subprotocol == nil {
		return nil, errors.New("tlsedge registers its charge handler on a dispatcher")
	}
	return subprotocol.Handle(protocol.MessageType_TLS_CHARGE_BIND, self.handleChargeBind, &sidecar.HandleOptions{Mutating: true})
}

// The listener a stream reaches, when the stream can say: see TlsEdgeStream's note.
func tlsEdgeStreamListener(stream TlsEdgeStream) (sidecar.Id, bool) {
	zero := sidecar.Id{}
	if addressed, ok := stream.(interface{ RemoteAddr() net.Addr }); ok {
		switch address := addressed.RemoteAddr().(type) {
		case *sidecar.SocketAddr:
			if clientId := sidecar.Id(address.ClientId); clientId != zero {
				return clientId, true
			}
		case *sidecar.StreamAddr:
			if address.ClientId != zero {
				return address.ClientId, true
			}
		}
	}
	if ticketed, ok := stream.(interface{ Ticket() *protocol.SocketTicket }); ok {
		if ticket := ticketed.Ticket(); ticket != nil {
			if clientId, err := sidecar.IdFromBytes(ticket.GetListenerClientId()); err == nil && clientId != zero {
				return clientId, true
			}
		}
	}
	return zero, false
}

// TLS_CHARGE_BIND's handler.
func (self *TlsEdgeService) handleChargeBind(ctx context.Context, request *sidecar.SubprotocolRequest) ([]byte, error) {
	status, label, err := self.chargeBind(ctx, request.SourceId, request.Body)
	if err != nil {
		self.metrics.chargeBinds.Add(1, tlsChargeBindStatusUnavailable)
		// an error that is no SubprotocolError answers UNAVAILABLE and names nothing
		return nil, err
	}
	self.metrics.chargeBinds.Add(1, label)
	return proto.Marshal(&protocol.TlsChargeBindResult{Status: status})
}

// The live connection whose listener is sourceId, by connection id, or nil.
func (self *TlsEdgeService) callerConnection(sourceId sidecar.Id, connectionIdBytes []byte) *tlsEdgeConnection {
	connectionId, err := sidecar.IdFromBytes(connectionIdBytes)
	if err != nil {
		return nil
	}
	connection := func() *tlsEdgeConnection {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.connectionIdSplices[connectionId]
	}()
	if connection == nil || !connection.listenerKnown || connection.listenerClientId != sourceId {
		return nil
	}
	return connection
}

// A context for one Redis read on the engine's clock, ended by ctx too.
func (self *TlsEdgeService) redisContext(ctx context.Context) (context.Context, func()) {
	callCtx, cancel := context.WithCancel(ctx)
	stopEngine := context.AfterFunc(self.ctx, cancel)
	stopTimeout := self.clock.AfterFunc(self.settings.RedisTimeout, cancel)
	return callCtx, func() {
		stopTimeout()
		stopEngine()
		cancel()
	}
}

// One bind from sourceId: its answer and the answer's metric label, or an error when a store did not answer.
func (self *TlsEdgeService) chargeBind(ctx context.Context, sourceId sidecar.Id, body []byte) (protocol.TlsChargeBindStatus, string, error) {
	badGrant := func(label string) (protocol.TlsChargeBindStatus, string, error) {
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT, label, nil
	}
	if self.settings.ChargeBindMaxByteCount < len(body) {
		return badGrant(tlsChargeBindStatusOversized)
	}
	bind := &protocol.TlsChargeBind{}
	if err := proto.Unmarshal(body, bind); err != nil {
		return badGrant(tlsChargeBindStatusBadGrant)
	}
	connection := self.callerConnection(sourceId, bind.GetConnectionId())
	if connection == nil {
		return badGrant(tlsChargeBindStatusBadGrant)
	}
	testHookBarrier("tlsedge.charge_bind.checks", connection.connectionId.String())

	// 1. the signature and the claims' form
	keys := self.chargeKeys.Load()
	if keys == nil {
		return badGrant(tlsChargeBindStatusBadGrant)
	}
	claims, err := sidecar.ParseTlsChargeGrant(bind.GetGrant(), keys, self.settings.ChargeGrant)
	if err != nil {
		return badGrant(tlsChargeBindStatusBadGrant)
	}
	// 2. the endpoint
	host, ok := NormalizeSni(claims.Host)
	if !ok || host != connection.serverName || claims.Port != connection.port || claims.EndpointNetworkId != connection.target.NetworkId {
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT, tlsChargeBindStatusOtherEndpoint, nil
	}
	// 3. the visitor's address
	if !sidecar.TlsChargeGrantPrefixContains(claims.Prefix, connection.visitor.Addr()) {
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, tlsChargeBindStatusOutsidePrefix, nil
	}
	// 4. exp
	if claims.CheckTime(self.clock.Now(), self.settings.ChargeGrant) != nil {
		return badGrant(tlsChargeBindStatusBadGrant)
	}

	// pending from here, so a revocation that lands during the read and the lease finds the binding
	binding := &tlsChargeBinding{
		connection:       connection,
		grantId:          claims.GrantId,
		visitorNetworkId: claims.NetworkId,
		required:         claims.Required(),
		expireTime:       claims.ExpireTime(),
	}
	switch self.reserveBinding(binding) {
	case tlsChargeReserveBound:
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, tlsChargeBindStatusBound, nil
	case tlsChargeReserveRefused:
		return badGrant(tlsChargeBindStatusBadGrant)
	}

	// 5. the mark
	revoked, err := func() (bool, error) {
		callCtx, done := self.redisContext(ctx)
		defer done()
		_, found, err := self.host.Redis.Get(callCtx, sidecar.TlsChargeRevokedKey(claims.GrantId))
		return found, err
	}()
	if err != nil {
		self.dropPending(binding)
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED, "", errTlsChargeUnavailable
	}
	if revoked {
		self.dropPending(binding)
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED, tlsChargeBindStatusRevoked, nil
	}

	// the visitor's network's lease, meter tls
	lease, err := self.leases.Acquire(claims.NetworkId)
	if err != nil {
		self.dropPending(binding)
		if errors.Is(err, errTlsLeaseSpent) {
			return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY, tlsChargeBindStatusBalanceEmpty, nil
		}
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED, "", errTlsChargeUnavailable
	}
	if lease.writeLease == nil {
		self.dropPending(binding)
		self.leases.Release(lease)
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED, "", errTlsChargeUnavailable
	}
	testHookBarrier("tlsedge.charge_bind.commit", connection.connectionId.String())
	if ctx.Err() != nil {
		// the caller gave up, its timeout or its Cancel, while the lease was asked for: it was told nothing, so
		// nothing binds and the visitor pays for nothing the front does not know of
		self.dropPending(binding)
		self.leases.Release(lease)
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED, "", errTlsChargeUnavailable
	}
	switch self.commitBinding(binding, lease, self.clock.Now()) {
	case tlsChargeCommitRevoked:
		self.leases.Release(lease)
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED, tlsChargeBindStatusRevoked, nil
	case tlsChargeCommitRefused:
		self.leases.Release(lease)
		return badGrant(tlsChargeBindStatusBadGrant)
	case tlsChargeCommitSpent:
		self.leases.Release(lease)
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY, tlsChargeBindStatusBalanceEmpty, nil
	}
	self.armBindingExpiry(binding)
	return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, tlsChargeBindStatusBound, nil
}
