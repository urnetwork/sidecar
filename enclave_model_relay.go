//go:build !ios_extension && !sidecar_http

// The enclave end of one model stream (§30.8, QD-2023). The listener belongs
// to the daemon, outside the agents' container. Nothing here terminates TLS,
// accepts an address from the client or needs access to a login.
package sidecar

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The data-class stream's target. A stream open has no separate signature.
const enclaveModelTarget = "ur/enclave/model"

// Match only an entire DNS name in this policy. Disabled plans are not
// among the parsed definitions. The device and enclave each check their own.
func modelRelayHostListed(host string, policy *ComputePolicy, definitions *PlanDefinitions) bool {
	if policy == nil || !computePolicyHostPattern.MatchString(host) {
		return false
	}
	for _, direct := range policy.Direct.Providers {
		if direct != nil && direct.ApiHost == host {
			return true
		}
	}
	if definitions == nil || definitions.PolicyVersion != policy.Version {
		return false
	}
	for _, definition := range definitions.definitions {
		if definition.AllowsUrl("https://" + host) {
			return true
		}
	}
	return false
}

// Read the current verified policy, keeping direct providers independent of
// a missing or invalid plans line.
func (self *Sidecar) modelRelayHost(host string) bool {
	policy := self.inferCurrentPolicy()
	if policy == nil {
		return false
	}
	if modelRelayHostListed(host, policy, nil) {
		return true
	}
	source, err := self.PlanDefinitionSource()
	if err != nil {
		return false
	}
	definitions, err := source.PlanDefinitions()
	return err == nil && modelRelayHostListed(host, policy, definitions)
}

// One incarnation's listener. Its only statistic is the number of refusals.
type enclaveModelRelay struct {
	ctx       context.Context
	authorize func(context.Context, Id) bool
	listed    func(string) bool
	open      FetchSessionOpener
	clock     Clock
	// How long an open may take, and how long its stream may then run: a whole answer, which a model that reasons
	// streams for minutes.
	dialTimeout   time.Duration
	streamTimeout time.Duration
	refused       atomic.Uint64
}

// Refuse an edge, a container socket, a restricted session, any ticket, or
// metadata beyond one canonical company hostname. Recheck authority after
// the enclave's address checks and immediately before handing back a stream.
func (self *enclaveModelRelay) connect(ctx context.Context, incoming *StreamIncoming) (net.Conn, FetchSession, error) {
	refuse := func() (net.Conn, FetchSession, error) {
		self.refused.Add(1)
		return nil, nil, ErrServiceEgressUnavailable
	}
	if incoming == nil || incoming.Edge || incoming.Target != enclaveModelTarget || len(incoming.Ticket) != 0 ||
		incoming.Peer == nil || incoming.Peer.Restricted || incoming.Peer.Admission == nil ||
		incoming.Peer.SidecarId == (Id{}) || self.ctx.Err() != nil || !self.authorize(ctx, incoming.Peer.SidecarId) {
		return refuse()
	}
	open := &protocol.EnclaveModelOpen{}
	if proto.Unmarshal(incoming.Metadata, open) != nil || len(open.ProtoReflect().GetUnknown()) != 0 {
		return refuse()
	}
	canonical, err := proto.Marshal(open)
	if err != nil || !bytes.Equal(canonical, incoming.Metadata) || open.Host == "" || !self.listed(open.Host) {
		return refuse()
	}
	session, err := self.open(ctx)
	if err != nil {
		return refuse()
	}
	addresses, err := session.Resolve(ctx, open.Host)
	if err != nil || len(addresses) == 0 || self.ctx.Err() != nil || !self.authorize(ctx, incoming.Peer.SidecarId) || !self.listed(open.Host) {
		session.Close()
		return refuse()
	}
	conn, err := session.DialPinned(ctx, open.Host, serviceEgressHttpsPort, addresses)
	if err != nil {
		session.Close()
		return refuse()
	}
	if ctx.Err() != nil || self.ctx.Err() != nil || !self.authorize(ctx, incoming.Peer.SidecarId) || !self.listed(open.Host) {
		conn.Close()
		session.Close()
		return refuse()
	}
	return conn, session, nil
}

// Accept owns the stream only on success. Stopping the role cancels a
// pending connect as well as both halves of every live relay.
func (self *enclaveModelRelay) accept(ctx context.Context, incoming *StreamIncoming) error {
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer self.clock.AfterFunc(self.dialTimeout, cancel)()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	conn, session, err := self.connect(dialCtx, incoming)
	if err != nil {
		return err
	}
	go self.carry(incoming.Stream, conn, session)
	return nil
}

// One accepted stream, until either half ends it, the role stops or it reaches its own bound, which is not the open's.
func (self *enclaveModelRelay) carry(device net.Conn, company net.Conn, session FetchSession) {
	defer session.Close()
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	defer self.clock.AfterFunc(self.streamTimeout, cancel)()
	enclaveModelCopy(ctx, device, company)
}

// Forward the TLS records unchanged. Closing both connections wakes a
// blocked reader or writer in either direction. Wait for both to return.
func enclaveModelCopy(ctx context.Context, device net.Conn, company net.Conn) {
	done := make(chan struct{}, 2)
	copyStream := func(to, from net.Conn) {
		io.Copy(to, from)
		done <- struct{}{}
	}
	go copyStream(company, device)
	go copyStream(device, company)
	pending := 2
	select {
	case <-ctx.Done():
	case <-done:
		pending--
	}
	device.Close()
	company.Close()
	for range pending {
		<-done
	}
}

// Bind the agents' service lifetime to the daemon's
// authenticated dispatcher. Only the installed enclave route may open a socket.
func (self *Sidecar) StartEnclaveModelRelay(ctx context.Context, sidecarId Id) error {
	dispatcher := self.runningSubprotocol()
	if dispatcher == nil || !self.webFetchEnclave() || ctx.Err() != nil {
		return ErrServiceEgressUnavailable
	}
	relay := &enclaveModelRelay{
		ctx:           ctx,
		clock:         self.clock,
		dialTimeout:   self.planSettings().CallTimeout,
		streamTimeout: self.planSettings().ResponseMaxDuration,
		authorize: func(ctx context.Context, deviceId Id) bool {
			identity := self.Identity()
			return identity != nil && identity.SidecarId == sidecarId && self.settledModelEnclavePair(ctx, deviceId, sidecarId) &&
				dispatcher == self.runningSubprotocol() && self.webFetchEnclave()
		},
		listed: self.modelRelayHost,
		open:   self.fetchSessionOpener(nil),
	}
	remove, err := dispatcher.Listen(enclaveModelTarget, relay.accept)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, remove)
	return nil
}
