//go:build !sidecar_http && !ios_extension

// §9.9's listener (R-SOCK-1, R-SOCK-8, D-SOCK-4, D-SOCK-8, D-SOCK-14, C9, X1): Sidecar.Listen registers a name through
// the component's registrar (§9.5) and takes its stream target, <label>:<name>, on each generation's §6 dispatcher, where
// every open runs admission (socket_admission.go) before a byte of it reaches AcceptSocket (FI-11).
//
// Which names. An application name listens as its token paths, so it needs the K_sock ring (D-SOCK-13). tls/ and smtp/
// are outward (I-8): Listen calls §5.4's Authorize first, which may answer *ApprovalPendingError, and holds the
// dispatcher's Service mode only while the registration is held (§13.6), so edges' contracts reach it. §13.9's system
// publish, tls/443/mta-sts, is a mail receiver's own component's alone, through ListenSystemPublish: it takes no tls/
// grant or approval of its own, so that entry asks this device's config for the receiver's approved smtp/25/mx listen
// grant instead, which stands in (SOCK-M8-01; socket_admission.go), and refuses with no approval filed. A program share
// host, tls/443/programs-<h>[.<scope>], is ProgramShareServer's alone, through ListenProgramSharePublish (DESIGN-COMPUTE
// §29.11; PROG-M13-16): it takes no tls/ grant or approval either, the member's consent standing in at the sockets
// service, and registers only while the share server says this device serves an active share naming the host. Every
// other listen refuses a programs- host label. share/ is `ur share add`'s alone (SOCK-M5-15), ur/ the platform's
// (SOCK-M9-01), the system publish its entry's, and a reserved name has no owner: each is refused here. A <net> must be
// this sidecar's own network.
//
// The gate's action (§9.10, §16.6's grant row; QD-772, QD-740). A tls/ or smtp/ listen goes through Authorize as kind
// listen with a grant's fields alone, as a server may see them: this sidecar as subject, the socket as sock:<name> and
// listen allowed, with the rule_id of the requests rule that takes it and the expiry the listen asks, Expires from now,
// else the rule's expiresDefault (AclGrantFiler.Action; owner decision 687). MatchAclRequest holds an expiry asked to
// the rule's maxExpiry, so a listen asking past it is refused, saying so, as tls_publish's --expires is; its name and
// weight ride the request beside it. Its effect is the grant component's. A standing grant, a document's rule or a
// grant already activated, passes it under an empty key with nothing to do; else the request is filed for the rule's
// approvers, and the listen asked again once a person approves spends the decision, whose use files the GrantActivate
// the approval fixes and is done with its grant_id, which the listen kind's Lookup finds again after a restart. That
// use is done only once this device's engine holds the grant in force, waited on in the host's config client up to the
// GrantActivate's receipt within ListenGrantLandTimeout (AclGrantFiler.landedEffect, the one wait §13.10's publish and
// MCP's socket_listen take; acl_grant_keep.go's landed row), so the registration that follows rests on a grant the log
// holds where the sockets service's gate reads it, and a fresh grant's first registration needs no second ask; a grant
// the engine does not hold by then leaves the use uncertain, and the listen answers unavailable naming the grant
// (AclGrantUnconfirmedError), registering nothing. A listen no requests rule takes names no rule and no expiry, so no
// decision could activate a grant for it: a standing grant alone passes it, and with none it is refused here
// (ErrSocketDenied), filing nothing. A use that came to not_done refuses the listen, and an uncertain one answers
// unavailable, which the same listen asked again completes under its key (AU4), or, once the engine holds the grant,
// passes on it as standing. A listener the gate passed keeps when its grant ends: its action's expiry, where the grant is
// the one a decision on that action activated, now or before, and none where a standing grant of the config's passed
// it, whose end it did not ask; the daemon's reply carries it to ur socket listen. The expiry asked moves with the
// clock, a rule's default as much as Expires from now, so each listen's action is kept as its request was filed, by
// name, weight and the lifetime asked, until that expiry, and the listen asked again presents the bytes a decision
// names (GrantActionKeeper, acl_grant_keep.go). A kept action whose decision activated a grant that has since been
// revoked or ended is asked afresh, filing a new request: presented, its spent decision would answer done for a grant
// that no longer stands (AU4), and the sockets service would refuse the registration. The copy is in memory alone, so
// a request filed before a restart is filed again after it.
//
// What a tls/ registration states (D-TLS-16, D-SOCK-19; QD-1576; owner decision 816). A Community network's publish
// grants never reach the sockets service, so its time box reads the expiry each registration states,
// SocketRegistration.GrantExpireMillis: when this device's own config ends the publish, the end of its publish grant
// for the name in the mode it registers, by §8's agreement rule, as the service reads a grant's from a projection it
// holds, or the end of the listen grant the listen asked where that is sooner (socketListenStatedExpireMillis). None
// where the config holds no such grant, which the service refuses there, and SocketPublishNoEndMillis where neither
// ends, which it takes only where the network's plan caps no publish. The listener states it at the listen and again at
// each PolicyChanged, so a publish renewed, revoked or ended reaches the service with the next call, which the
// registrar sends at once; Pro's and Team's service reads its own projection and ignores it. The service keeps what the newest call stated with the lease and signs it into a Community ticket as its
// grant_expire_time_millis (QD-1576), so a stream this listener admits there ends at it, as a Pro stream ends at its
// grant's, and the first call past it is answered revoked, which resets every stream of the entry. The system publish,
// which holds no tls/ grant of its own, and every other namespace state none.
//
// evs/store is a Community store holder's (§9.9, D-SOCK-17; owner decision 816), reached only from storage_listen.go
// through listenStore: its registration carries the store's mark in app_mode and its Genesis digest in store_genesis,
// both under the claim the registrar signs, protocol evs-store version 1 and max_streams Storage.ListenStreamCount. It
// asks no grant on any tier, so it calls no Authorize, holds no Service, and needs no K_sock ring, its name going in the
// clear. Its target opts into restricted Hellos (D-PROTO-25), and its admission's step 6 is the storage service's
// classifier (socket_admission.go). Listen and every other entry refuse the name.
//
// smtp/ is a receiver's (§15.5; SOCK-M7-01): smtp/25/mx, or a Team scope's smtp/25/mx.<scope>, protocol smtp-starttls,
// 16 streams unless the settings say otherwise. A receiver listens not serving, so its lease takes no ticket until §15
// has published its mail host key and calls SetServing(true): the closed direction until it can terminate TLS.
//
// What a listener does with its streams. An admitted stream counts in flight until its conn is closed or aborted, a
// reset ends it, or the listener resets it; the count goes to the registrar's load reports. A stream ends at its
// ticket's grant_expire_time_millis, and PolicyChanged re-derives each stream's grant (D-SOCK-14), resetting with
// RST_REVOKED those it no longer allows, as the registrar's revoked answer resets every stream of the entry. The
// ticket's end is the service's word, so the grant is derived again too when the one this device's own config allowed
// the stream by ends, or the admission of the sidecar it was given to (I-5): with nothing else to allow it, the stream ends
// there, whatever end its ticket names.
//
// Each end is a wall-clock time, the ticket's this device's reading of the service's milliseconds at admission
// (socketGrantEndTime), and the wait for it a runtime timer, which stops while the system sleeps, so a stream the
// device slept past, or a step of its clock passed, would stay open for the timer's remaining awake time (§17.8's after
// sleep or a clock step, owner decision 789's seam; QD-1422). SocketComponent.CheckClock arms each stream's wait again
// from the clock's now, resetting with RST_REVOKED at once each whose end has passed; the daemon calls it when the host
// resumes and at its desktop cap (core_clock_check.go). A new stream is never admitted past its end either way, since
// its ticket's expiry is read on the clock at admission.
//
//   - Close unlistens at once: the registration leaves the set and each dispatcher drops the target, so a racing ticket
//     answers retry. Accepted conns stay open; ones admitted but not yet taken are reset, as a socket's backlog is,
//     and a pending AcceptSocket answers net.ErrClosed.
//   - Drain sets draining, so no new tickets are issued while issued ones are still admitted, and ends at zero in
//     flight or the earlier of ctx and ListenDrainTimeout (30 s), resetting what remains with RST_DRAINING, then
//     closes (plan reading 6). SOCKET_HINT_DRAIN forces the same.
//   - SetServing(false) keeps the lease and takes no tickets; the listener then answers busy to a ticket issued
//     before, so its dialer tries the backup rather than a target that refuses (a reading).
//
// Nothing here logs a name (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A name another listener holds: an exclusive one, or another protocol in the group (§9.5). It reaches EADDRINUSE,
// as a socket's bind does, since §9.9's six values have none for it (a reading).
var errSocketNameTaken error = &socketErrorValue{text: "socket name taken", errno: syscall.EADDRINUSE}

// §9.9's listen settings, defaults as §9.5 gives them: protocol "tcp" ("tls" on tls/, "smtp-starttls" on smtp/), the
// registration format's weight and max_streams (SocketFormatSettings: 100 and 256) or a receiver's on smtp/
// (SidecarSocketSettings.ReceiverMaxStreams: 16, §15.5), app_mode "http" on tls/, and on tls/ and smtp/ a grant asked
// for the requests rule's expiresDefault (§8.6).
type SocketListenSettings struct {
	Protocol string
	Version  int
	// tls/: the ALPN ids served.
	Alpn []string
	// tls/: "http" (default) or "raw" (§9.5).
	AppMode string
	// 1 to the format's MaxWeight. 0 takes its DefaultWeight.
	Weight int
	// At least 1. 0 takes the format's DefaultMaxStreams, or ReceiverMaxStreams on smtp/.
	MaxStreams int
	Exclusive  bool
	Affinity   bool
	// The ApprovalDecision for a tls/ or smtp/ listen (§5.4's gate).
	Decision *bridge.Signed
	// tls/ and smtp/: how long the grant the listen asks lasts, filed as an absolute expiry, now plus this, which
	// MatchAclRequest holds to the requests rule's maxExpiry: a listen asking past it is refused, as tls_publish's is
	// (§8.6; owner decision 687). 0 takes the rule's expiresDefault. A standing grant asks nothing, so it passes a
	// listen whatever this asks. Only tls/ and smtp/ ask a grant, so another name refuses a non-zero one, and negative
	// is refused.
	Expires time.Duration
	// In place of Expires, the grant's end itself, for a caller that keeps the end it asked beside its own state, as the
	// mail receiver does (mail_receiver_ask.go): the listen asked again after a restart is the same request, so one
	// that waits is not filed twice and a decision made meanwhile is found. A grant so asked that ended before its end,
	// a revoked one, is not asked again: ErrAclGrantEnded beside ErrSocketDenied. Zero asks by Expires.
	ExpiresAt time.Time
	// The listener doesn't count as at work (SocketComponent.Active): the idle lock ends it, as it does a phone's mail
	// receiver.
	YieldsToIdleLock bool
}

// §9.5's protocol and app mode names, and §8.4's action name a listen's grant allows.
const (
	socketListenDefaultProtocol   = "tcp"
	socketListenTlsProtocol       = "tls"
	socketListenSmtpProtocol      = "smtp-starttls"
	socketListenDefaultTlsAppMode = "http"
	socketListenTlsAppModeRaw     = "raw"
	socketListenNoAppMode         = ""
	socketListenGrantAllow        = "listen"
)

// One generation's part of a listener: the target on its dispatcher, and the Service hold.
type socketListenerAttachment struct {
	generation *socketGeneration
	remove     func()
	release    func()
}

// §9.9's listener. Sidecar.Listen makes one.
type SocketListener struct {
	component *SocketComponent
	settings  *SidecarSocketSettings
	clock     Clock
	networkId Id
	listenId  Id
	namespace SocketNamespace
	name      string
	target    string
	admission *socketAdmission
	// when the grant a tls/ or smtp/ listen registered under ends (SocketComponent.listenGrantExpires), zero for none
	// it asked; fixed at the listen
	grantExpireTime time.Time
	// a tls/ listen but the system publish's: its registration states an expiry (socketListenStatedExpireMillis), for
	// the sidecar that listened and in the app mode it registers; fixed at the listen
	statesExpiry    bool
	statedSidecarId Id
	statedAppMode   string
	// SocketListenSettings.YieldsToIdleLock, fixed at the listen
	yieldsToIdleLock bool
	// the conns admitted and not yet taken, at most max_streams, which in flight bounds
	accepted chan *SocketConn
	// closed by Close
	closed chan struct{}

	stateLock    sync.Mutex
	registration *socketRegistration
	closing      bool
	serving      bool
	draining     bool
	// stops the wait for the end of the listen grant this device holds itself to (holdListenGrant), nil for none
	stopListenGrant func() bool
	// the registration's lease is held, so a tls/ or smtp/ listener holds Service
	held        bool
	attachments map[uint64]*socketListenerAttachment
	streams     map[*socketListenerStream]bool
	// closed and replaced at each change of streams, which Drain waits on
	streamsChanged chan struct{}
	// how many reads of what the registration reports have been numbered (nextReadWithLock)
	readCount uint64
}

var _ net.Listener = (*SocketListener)(nil)

// One admitted stream, counted in flight until it ends.
type socketListenerStream struct {
	listener *SocketListener
	stream   socketStream
	ticket   *protocol.SocketTicket
	request  *socketAdmissionRequest
	// the generation it was admitted on, whose sidecar its live check reads
	generation *socketGeneration
	// when its ticket's grant ends on this device's clock, fixed at admission; zero for a ticket that names no end
	grantEndTime time.Time

	// the listener's stateLock guards what follows

	// when to judge it again by this device's own config: as the grant that allowed it at the last look ends, zero for
	// one with no end; and the count of looks begun, the newest of which alone says when
	judgeTime  time.Time
	judgeCount uint64
	// stops the wait for the sooner of the two; and the count of waits set, the newest of which alone acts
	stopExpiry func() bool
	waitCount  uint64
}

// The sooner of the stream's two times, zero for neither, under the listener's stateLock.
func (self *socketListenerStream) waitTimeWithLock() time.Time {
	if self.judgeTime.IsZero() || (!self.grantEndTime.IsZero() && self.grantEndTime.Before(self.judgeTime)) {
		return self.grantEndTime
	}
	return self.judgeTime
}

var _ socketStream = (*socketListenerStream)(nil)

// Takes the stream out of its listener's count, once.
func (self *socketListenerStream) end() {
	self.listener.untrack(self)
}

// Ends the count when err says the stream is gone.
func (self *socketListenerStream) observe(err error) {
	var resetErr *socketStreamResetError
	if errors.As(err, &resetErr) || errors.Is(err, net.ErrClosed) {
		self.end()
	}
}

// See socketStream.
func (self *socketListenerStream) Read(b []byte) (int, error) {
	n, err := self.stream.Read(b)
	if err != nil {
		self.observe(err)
	}
	return n, err
}

// See socketStream.
func (self *socketListenerStream) Write(b []byte) (int, error) {
	n, err := self.stream.Write(b)
	if err != nil {
		self.observe(err)
	}
	return n, err
}

// See socketStream.
func (self *socketListenerStream) CloseWrite() error {
	return self.stream.CloseWrite()
}

// See socketStream. The stream leaves the count.
func (self *socketListenerStream) Close() error {
	defer self.end()
	return self.stream.Close()
}

// See socketStream. The stream leaves the count.
func (self *socketListenerStream) Reset(code protocol.StreamResetCode) error {
	defer self.end()
	return self.stream.Reset(code)
}

// See socketStream.
func (self *socketListenerStream) SetReadDeadline(t time.Time) error {
	return self.stream.SetReadDeadline(t)
}

// See socketStream.
func (self *socketListenerStream) SetWriteDeadline(t time.Time) error {
	return self.stream.SetWriteDeadline(t)
}

// Whether a name of namespace holds Service while it is registered (§13.6).
func socketNamespaceProvidesService(namespace SocketNamespace) bool {
	return namespace == SocketNamespaceTls || namespace == SocketNamespaceSmtp
}

// Takes the target on generation's dispatcher and, while the lease is held, Service there.
func (self *SocketListener) attach(generation *socketGeneration) {
	if generation == nil || generation.subprotocol == nil {
		return
	}
	// evs/store alone takes opens from a restricted session (D-PROTO-25): its admission asks the store
	remove, err := generation.subprotocol.Listen(self.target, func(ctx context.Context, incoming *StreamIncoming) error {
		return self.accept(ctx, generation, incoming)
	}, StreamListenOptions{AcceptsRestricted: self.namespace == SocketNamespaceStore})
	if err != nil {
		return
	}
	attachment := &socketListenerAttachment{generation: generation, remove: remove, release: func() {}}
	previous, keep := func() (*socketListenerAttachment, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closing {
			return nil, false
		}
		previous := self.attachments[generation.seq]
		self.attachments[generation.seq] = attachment
		return previous, true
	}()
	if previous != nil {
		previous.remove()
		previous.release()
	}
	if !keep {
		remove()
		return
	}
	self.holdService()
	go func() {
		select {
		case <-generation.ctx.Done():
			self.detach(generation.seq, attachment)
		case <-self.closed:
			// which has taken it off
		}
	}()
}

// Ends one generation's part, if it is still the one attached.
func (self *SocketListener) detach(seq uint64, attachment *socketListenerAttachment) {
	stillAttached := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.attachments[seq] != attachment {
			return false
		}
		delete(self.attachments, seq)
		return true
	}()
	if stillAttached {
		attachment.remove()
		attachment.release()
	}
}

// Holds Service on each attached generation that lacks it, while the lease is held (§13.6, C9).
func (self *SocketListener) holdService() {
	if !socketNamespaceProvidesService(self.namespace) {
		return
	}
	attachments := func() []*socketListenerAttachment {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.held || self.closing {
			return nil
		}
		attachments := []*socketListenerAttachment{}
		for _, attachment := range self.attachments {
			attachments = append(attachments, attachment)
		}
		return attachments
	}()
	for _, attachment := range attachments {
		release, err := attachment.generation.subprotocol.HoldProvideMode(connectprotocol.ProvideMode_Service)
		if err != nil {
			continue
		}
		previous, replaced := func() (func(), bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closing || self.attachments[attachment.generation.seq] != attachment {
				return nil, false
			}
			previous := attachment.release
			attachment.release = release
			return previous, true
		}()
		if !replaced {
			release()
			continue
		}
		previous()
	}
}

// The token paths the registration goes under now, newest first: what a ticket's name_token must be one of.
func (self *SocketListener) nameTokens() [][]byte {
	ring := func() *SocketKeyRing {
		registrar := self.component.registrar
		registrar.stateLock.Lock()
		defer registrar.stateLock.Unlock()
		return registrar.state.ring
	}()
	if ring == nil {
		return nil
	}
	tokenPaths, err := ring.RegisterTokenPaths(self.name, self.clock.Now().UnixMilli())
	if err != nil {
		return nil
	}
	return tokenPaths
}

// The token paths an open stream is judged by as the state moves: this listener's name under each key of the ring that
// stands, or of the last one that stood while the newest config's detail is read, and the path its ticket named. The
// ticket's path alone reads as a grant taken once a head drops the key the stream was opened under, which any save
// past a rotation's overlap does (§9.4), and the stream outlives that (D-SOCK-14).
func (self *SocketListener) streamNameTokens(ticket *protocol.SocketTicket) [][]byte {
	if !self.namespace.blinded() {
		return nil
	}
	nameTokens := [][]byte{ticket.GetNameToken()}
	if ring := self.component.standingKeyRing(); ring != nil {
		if tokenPaths, err := ring.CompileTokenPaths(self.name); err == nil {
			nameTokens = append(tokenPaths, nameTokens...)
		}
	}
	return nameTokens
}

// One open of the target on generation's dispatcher: admission, then the accept queue.
func (self *SocketListener) accept(ctx context.Context, generation *socketGeneration, incoming *StreamIncoming) error {
	request := &socketAdmissionRequest{
		ticketBytes: incoming.Ticket,
		sourceId:    incoming.SourceId,
		peer:        incoming.Peer,
		edge:        incoming.Edge,
	}
	return self.acceptStream(ctx, generation, request, func() socketStream {
		return newSubprotocolSocketStream(incoming.Stream)
	}, incoming.Metadata)
}

// accept's logic on the seam: request admitted on generation, then the stream newStream makes, which carries nothing
// to its reader until this answers nil, queued for AcceptSocket. A refusal is a *StreamRejectError.
func (self *SocketListener) acceptStream(ctx context.Context, generation *socketGeneration, request *socketAdmissionRequest, newStream func() socketStream, metadata []byte) error {
	_, policy, _ := self.component.current()
	inflight, serving, closing := func() (int, bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return len(self.streams), self.serving, self.closing
	}()
	if closing {
		return &StreamRejectError{Code: protocol.StreamRejectCode_SR_RETRY}
	}
	verdict := self.admission.admit(ctx, request, &socketAdmissionInputs{
		admission:        self.component.registrar.admission(),
		listenTicketKeys: self.component.registrar.listenTicketKeys(self.admission.listenId, self.admission.clock.Now()),
		clientId:         generation.identity.ClientId,
		sidecarId:        generation.identity.SidecarId,
		policy:           policy,
		inflight:         inflight,
		serving:          serving,
	})
	if verdict.code != protocol.StreamRejectCode_SR_UNSPECIFIED {
		return &StreamRejectError{Code: verdict.code}
	}

	// the grant's end as this device reads it now, fixed before the stream is visible to a check of the clock
	var grantEndTime time.Time
	if grantExpireMillis := verdict.ticket.GetGrantExpireTimeMillis(); grantExpireMillis != 0 {
		grantEndTime = socketGrantEndTime(self.component.registrar.admission(), grantExpireMillis)
	}
	tracked := &socketListenerStream{
		listener:     self,
		stream:       newStream(),
		ticket:       verdict.ticket,
		request:      request,
		generation:   generation,
		grantEndTime: grantEndTime,
	}
	// the count's check and its increment in one step, so two opens never pass max_streams between them
	code := func() protocol.StreamRejectCode {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.closing:
			return protocol.StreamRejectCode_SR_RETRY
		case self.admission.maxStreams <= len(self.streams):
			return protocol.StreamRejectCode_SR_BUSY
		}
		self.streams[tracked] = true
		self.notifyStreamsWithLock()
		return protocol.StreamRejectCode_SR_UNSPECIFIED
	}()
	if code != protocol.StreamRejectCode_SR_UNSPECIFIED {
		return &StreamRejectError{Code: code}
	}
	// A policy update can finish its live-stream scan between the ticket check and tracking this stream. Check again,
	// as that scan does and by what it goes by, once the stream is visible to every later one: a save under way takes
	// away what new opens are admitted by until its detail is read, and refuses this dialer nothing.
	judgment := self.beginJudgment(tracked)
	if !self.judge(tracked, self.component.openStreamPolicy(), judgment) {
		tracked.end()
		if self.namespace == SocketNamespaceStore {
			if err := self.admission.storeCallerError(request); err == nil || errors.Is(err, ErrStoragePeerUnknown) {
				// a store whose state is not loaded, or was not a moment ago, refused nobody: as at step 6
				return &StreamRejectError{Code: protocol.StreamRejectCode_SR_RETRY}
			}
		}
		return &StreamRejectError{Code: protocol.StreamRejectCode_SR_DENIED}
	}
	self.reportInflight()
	self.armGrantEnd(tracked)

	localAddr := &SocketAddr{NetworkId: connect.Id(self.networkId), ClientId: connect.Id(generation.identity.ClientId)}
	remoteAddr := &SocketAddr{ClientId: connect.Id(request.sourceId)}
	if dialerNetworkId, err := IdFromBytes(verdict.ticket.GetDialerNetworkId()); err == nil {
		remoteAddr.NetworkId = connect.Id(dialerNetworkId)
	}
	conn := newSocketConn(tracked, localAddr, remoteAddr, verdict.ticket, metadata)
	conn.signedTicket = append([]byte(nil), request.ticketBytes...)
	select {
	case self.accepted <- conn:
		if request.peer != nil {
			self.component.noteGoApp(self, conn, request.peer.SidecarId)
		}
	default:
		// in flight bounds the queue, so this is a close racing the accept
		tracked.end()
		return &StreamRejectError{Code: protocol.StreamRejectCode_SR_BUSY}
	}
	closing = func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closing
	}()
	if closing && self.resetAccepted(conn) {
		// a close emptied the queue before this conn joined it, so nobody would ever take it: another listener may
		tracked.end()
		return &StreamRejectError{Code: protocol.StreamRejectCode_SR_RETRY}
	}
	return nil
}

// Resets every conn that waits to be taken, as a socket's backlog is at its close, but conn, which it takes out and
// leaves to its caller, whose answer still goes to the dialer. Whether conn was there; nil resets them all.
func (self *SocketListener) resetAccepted(conn *SocketConn) bool {
	found := false
	for {
		select {
		case waiting := <-self.accepted:
			if waiting == conn {
				found = true
				continue
			}
			waiting.stream.Reset(protocol.StreamResetCode_RST_CANCELLED)
		default:
			return found
		}
	}
}

// Closes the old channel and arms a new one, under the lock.
func (self *SocketListener) notifyStreamsWithLock() {
	close(self.streamsChanged)
	self.streamsChanged = make(chan struct{})
}

// Takes a stream out of the count and reports the load.
func (self *SocketListener) untrack(stream *socketListenerStream) {
	stopExpiry, removed := func() (func() bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.streams[stream] {
			return nil, false
		}
		delete(self.streams, stream)
		self.notifyStreamsWithLock()
		return stream.stopExpiry, true
	}()
	if stopExpiry != nil {
		stopExpiry()
	}
	if removed {
		self.reportInflight()
	}
}

// The number of a look at stream by the config, drawn before the config is read, so that of two looks at once the one
// that read the newer config says when the next is (judge).
func (self *SocketListener) beginJudgment(stream *socketListenerStream) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stream.judgeCount += 1
	return stream.judgeCount
}

// Whether policy allows stream now (D-SOCK-14), keeping when it is judged again: as the grant that allows it ends. A
// grant whose end has passed and which the config still takes, as it does for the clock skew it allows, is looked at
// again each RetryInterval until it takes it no more. The caller resets a stream it refuses and arms one it allows.
func (self *SocketListener) judge(stream *socketListenerStream, policy SocketPolicy, judgment uint64) bool {
	allowed, judgeTime := self.admission.allowsUntil(policy, stream.request, stream.generation.identity.SidecarId, self.streamNameTokens(stream.ticket))
	if !allowed {
		return false
	}
	if now := self.clock.Now(); !judgeTime.IsZero() && !now.Before(judgeTime) {
		judgeTime = now.Add(self.settings.RetryInterval)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stream.judgeCount == judgment {
		stream.judgeTime = judgeTime
	}
	return true
}

// Arms stream's wait for the sooner of its ends, counted from the clock's now, in place of the wait armed before, so a
// wait the device slept through is not left to run late (the file's comment); an end already passed acts at once. A
// stream no longer counted, or with no end, waits for nothing. The clock arms with no lock held, since it may call
// the end at once.
func (self *SocketListener) armGrantEnd(stream *socketListenerStream) {
	var previous func() bool
	var waitTime time.Time
	var wait uint64
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.streams[stream] {
			return
		}
		previous, stream.stopExpiry = stream.stopExpiry, nil
		waitTime = stream.waitTimeWithLock()
		stream.waitCount += 1
		wait = stream.waitCount
	}()
	if previous != nil {
		previous()
	}
	if waitTime.IsZero() {
		return
	}
	// for the end itself (QD-1425), with no lock held, since an end already passed acts here
	stop := ClockAfterFuncAt(self.clock, waitTime, func() {
		self.grantEnded(stream, wait)
	})
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// another wait took its place meanwhile, or the stream ended
		if !self.streams[stream] || stream.waitCount != wait {
			return false
		}
		stream.stopExpiry = stop
		return true
	}()
	if !kept {
		stop()
	}
}

// The end stream's wait stood for has come: its ticket's resets it with RST_REVOKED, and the end of the grant this
// device's config allowed it by has it judged again, by a save's rows while the save's detail is read, as every open
// stream is (openStreamPolicy). With neither, whatever installs the next config judges every stream. Nothing for a wait
// that another has taken the place of.
func (self *SocketListener) grantEnded(stream *socketListenerStream, wait uint64) {
	current, ticketEnded := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		current := self.streams[stream] && stream.waitCount == wait
		return current, !stream.grantEndTime.IsZero() && stream.waitTimeWithLock().Equal(stream.grantEndTime)
	}()
	if !current {
		return
	}
	if ticketEnded {
		stream.Reset(protocol.StreamResetCode_RST_REVOKED)
		return
	}
	judgment := self.beginJudgment(stream)
	policy := self.component.openStreamPolicy()
	if policy == nil {
		return
	}
	if !self.judge(stream, policy, judgment) {
		stream.Reset(protocol.StreamResetCode_RST_REVOKED)
		return
	}
	self.armGrantEnd(stream)
}

// Reads the clock again for each counted stream's ends (the file's comment): armGrantEnd on every stream that waits for
// one. Never waits on a stream: a reset the clock calls at once runs where the clock runs it.
func (self *SocketListener) checkClock() {
	streams := func() []*socketListenerStream {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		streams := []*socketListenerStream{}
		for stream := range self.streams {
			if !stream.waitTimeWithLock().IsZero() {
				streams = append(streams, stream)
			}
		}
		return streams
	}()
	for _, stream := range streams {
		self.armGrantEnd(stream)
	}
}

// Reads the wall clock again after a sleep or a clock step (SidecarClockComponent; core_clock_check.go): each live
// listener arms the wait for each of its streams' grant ends again from now, and resets with RST_REVOKED each whose end
// has passed (socket_listen.go's comment). The registrar looks again at what is due as well: its heartbeat's wait stood
// still through a sleep that outlasted the leases, so the set goes now rather than when the rest of that wait has run.
// Safe from any goroutine; it takes only the listeners' locks and arms timers.
func (self *SocketComponent) CheckClock() {
	self.registrar.wake()
	listeners := func() []*SocketListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listeners := make([]*SocketListener, 0, len(self.listeners))
		for listener := range self.listeners {
			listeners = append(listeners, listener)
		}
		return listeners
	}()
	for _, listener := range listeners {
		listener.checkClock()
	}
}

// Numbers a read of something the registration reports, under the lock it is read under, so that the registration drops
// an older read handed over after a newer one (socketRegistration).
func (self *SocketListener) nextReadWithLock() uint64 {
	self.readCount += 1
	return self.readCount
}

// Hands the count to the registrar, which reports it at the next call, early when it moved enough (§9.5). Of streams
// that open or end at once the newest count stands, whichever is handed over last: an older one would have the edges
// spread visitors by it until the count next moved (§9.7).
func (self *SocketListener) reportInflight() {
	registration, inflight, read := func() (*socketRegistration, int, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.registration, len(self.streams), self.nextReadWithLock()
	}()
	testHookBarrier("socket.listen.inflight.before", self.listenId.String())
	if registration != nil {
		registration.setInflight(inflight, read)
	}
}

// Resets every stream in flight with code.
func (self *SocketListener) resetStreams(code protocol.StreamResetCode) {
	streams := func() []*socketListenerStream {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		streams := make([]*socketListenerStream, 0, len(self.streams))
		for stream := range self.streams {
			streams = append(streams, stream)
		}
		return streams
	}()
	for _, stream := range streams {
		stream.Reset(code)
	}
}

// What a tls/ registration states for a publish that never ends: the start of the year 2200, past every plan's cap and
// near enough that no difference to it overflows a time.Duration. 0 can't say it, since that is a publish with no
// grant, which stays refused.
const SocketPublishNoEndMillis = 7258118400000

// What a tls/ registration states as its expiry (SocketRegistration.GrantExpireMillis; D-TLS-16, QD-1576), in Unix
// milliseconds: when policy, this device's own evaluation of its config, ends sidecarId's publish of name in appMode
// at now, the end of its publish grant by §8's agreement rule (AclState.PublishGrant), which is what §13.9's time box
// reads on a service that holds the network's projection; or listenExpireTime, the end of the listen grant the listen
// asked, where that is sooner or the publish never ends, since nothing else on this device ends the listener with it.
// SocketPublishNoEndMillis where neither ends, which no plan that caps a publish takes. 0, none, where the config gives
// no such grant, which the service refuses for every network that keeps its own log; one that holds the network's
// projection ignores what is stated. A policy that is no engine's answers by the rule its MayPublish allowed on.
func socketListenStatedExpireMillis(policy SocketPolicy, sidecarId Id, name string, appMode string, listenExpireTime time.Time, now time.Time) int64 {
	subject := AclSidecarSubject(sidecarId)
	publishExpireMillis := int64(0)
	switch grants := socketGrantsAt(policy).(type) {
	case nil:
		return 0
	case socketInstalledGrants:
		if grants.state == nil {
			return 0
		}
		mode := protocol.AclAppMode_ACL_APP_MODE_HTTP
		if appMode == socketListenTlsAppModeRaw {
			mode = protocol.AclAppMode_ACL_APP_MODE_RAW
		}
		grant, decision := grants.state.PublishGrant(subject, name, mode, now)
		if grant == nil || !decision.Allowed {
			return 0
		}
		publishExpireMillis = grant.ExpiresMs
	default:
		decision := grants.MayPublish(subject, socketTlsHost(name), now)
		if !decision.Allowed || decision.Rule == nil {
			return 0
		}
		publishExpireMillis = decision.Rule.GetExpires()
	}
	if publishExpireMillis <= 0 {
		publishExpireMillis = SocketPublishNoEndMillis
	}
	if !listenExpireTime.IsZero() && listenExpireTime.UnixMilli() < publishExpireMillis {
		return listenExpireTime.UnixMilli()
	}
	return publishExpireMillis
}

// The number of a read of the config, to state the listen's expiry by (restate): drawn before the config is read, so
// that of two at once the one that read the newer config stands, as a stream's judgments do (beginJudgment).
func (self *SocketListener) beginRestate() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.nextReadWithLock()
}

// States the listen's expiry again as policy, the read-th read, has it now, which the registrar sends at once where it
// moved: a publish grant renewed, revoked or ended moves what the next call states, and so what Community's service
// holds the registration to (D-TLS-16). Nothing for a listen that states none, or before its registration is made.
func (self *SocketListener) restate(policy SocketPolicy, read uint64) {
	if !self.statesExpiry {
		return
	}
	registration := func() *socketRegistration {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.registration
	}()
	if registration == nil {
		return
	}
	grantExpireMillis := socketListenStatedExpireMillis(policy, self.statedSidecarId, self.name, self.statedAppMode, self.grantExpireTime, self.clock.Now())
	testHookBarrier("socket.listen.restate.before", self.listenId.String())
	registration.setGrantExpire(grantExpireMillis, read)
}

// Re-derives each stream's grant at now against policy (D-SOCK-14), resetting with RST_REVOKED each it no longer
// allows, and states a tls/ listen's expiry again (restate). Where this device judges its own names, an application
// listen whose grant is gone ends (holdListenGrant).
func (self *SocketListener) recheck(policy SocketPolicy) {
	self.restate(policy, self.beginRestate())
	self.holdListenGrant(policy)
	streams := func() []*socketListenerStream {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		streams := make([]*socketListenerStream, 0, len(self.streams))
		for stream := range self.streams {
			streams = append(streams, stream)
		}
		return streams
	}()
	for _, stream := range streams {
		if !self.judge(stream, policy, self.beginJudgment(stream)) {
			stream.Reset(protocol.StreamResetCode_RST_REVOKED)
			continue
		}
		self.armGrantEnd(stream)
	}
}

// The service ended the entry it had taken (§9.5's revoked): it closes with its streams. Called on the registrar's
// goroutine, which must not wait, so the work runs on its own.
func (self *SocketListener) ended(status SocketRegistrationStatus) {
	go self.closeWith(protocol.StreamResetCode_RST_REVOKED)
}

// A SOCKET_HINT_DRAIN named this listen: the same drain Drain runs, on its own goroutine.
func (self *SocketListener) drainHinted() {
	go self.Drain(context.Background())
}

// The next admitted conn, or net.ErrClosed once the listener closed, or ctx's error.
func (self *SocketListener) AcceptSocket(ctx context.Context) (*SocketConn, error) {
	select {
	case conn := <-self.accepted:
		return conn, nil
	default:
	}
	select {
	case conn := <-self.accepted:
		return conn, nil
	case <-self.closed:
		return nil, &net.OpError{Op: "accept", Net: "ur", Addr: self.Addr(), Err: net.ErrClosed}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// See net.Listener.
func (self *SocketListener) Accept() (net.Conn, error) {
	conn, err := self.AcceptSocket(context.Background())
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// This listener's network and its current generation's client (§9.9's addresses carry ids alone, I-13).
func (self *SocketListener) Addr() net.Addr {
	generation, _, _ := self.component.current()
	addr := &SocketAddr{NetworkId: connect.Id(self.networkId)}
	if generation != nil {
		addr.ClientId = connect.Id(generation.identity.ClientId)
	}
	return addr
}

// Unlistens at once (§9.9): see the file header. A second Close does nothing.
func (self *SocketListener) Close() error {
	registration, attachments, first := func() (*socketRegistration, []*socketListenerAttachment, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closing {
			return nil, nil, false
		}
		self.closing = true
		if self.stopListenGrant != nil {
			self.stopListenGrant()
			self.stopListenGrant = nil
		}
		attachments := []*socketListenerAttachment{}
		for seq, attachment := range self.attachments {
			attachments = append(attachments, attachment)
			delete(self.attachments, seq)
		}
		return self.registration, attachments, true
	}()
	if !first {
		return nil
	}
	if registration != nil {
		registration.remove()
	}
	for _, attachment := range attachments {
		attachment.remove()
		attachment.release()
	}
	self.component.removeListener(self)
	close(self.closed)
	self.resetAccepted(nil)
	return nil
}

// Close with every stream reset with code. The second reset ends a stream that was admitted while the first ran: no
// stream joins the count once the listener is closing.
func (self *SocketListener) closeWith(code protocol.StreamResetCode) {
	self.resetStreams(code)
	self.Close()
	self.resetStreams(code)
}

// §9.9's Drain: see the file header. nil once in flight reached zero or the drain's time ran out, ctx's error when it
// ended first; the listener is closed either way.
func (self *SocketListener) Drain(ctx context.Context) error {
	registration := func() *socketRegistration {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.draining = true
		return self.registration
	}()
	if registration != nil {
		registration.setDraining(true)
	}
	timeout := self.clock.After(self.settings.ListenDrainTimeout)
	var drainErr error
	for {
		inflight, changed := func() (int, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return len(self.streams), self.streamsChanged
		}()
		if inflight == 0 {
			break
		}
		done := false
		select {
		case <-changed:
		case <-timeout:
			done = true
		case <-ctx.Done():
			drainErr = ctx.Err()
			done = true
		}
		if done {
			break
		}
	}
	self.closeWith(protocol.StreamResetCode_RST_DRAINING)
	return drainErr
}

// §9.9's SetServing: false keeps the lease and takes no tickets (§9.5).
func (self *SocketListener) SetServing(serving bool) {
	registration, read := func() (*socketRegistration, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.serving = serving
		return self.registration, self.nextReadWithLock()
	}()
	testHookBarrier("socket.listen.serving.before", self.listenId.String())
	if registration != nil {
		registration.setServing(serving, read)
	}
}

// Changes a tls/ registration's ALPN ids, certified names and ACME names under the same listen_id and sends the page
// now, through the registrar (DESIGN-DETAILS 17.2.10): what a front calls as its challenges and custom certificates
// come and go. The service keeps only the names its rows bear out (ValidateListen). Refused on a listener of another
// namespace, and with a list past what a registration may carry.
func (self *SocketListener) UpdateTls(alpns []string, certifiedNames []string, acmeNames []*SocketAcmeName) error {
	if self.namespace != SocketNamespaceTls {
		return fmt.Errorf("%w: UpdateTls is a tls/ listener's", errSocketRegistrationInvalid)
	}
	if self.component.format.AlpnMaxCount < len(alpns) || slices.Contains(alpns, "") {
		return fmt.Errorf("%w: too many ALPN ids, or an empty one", errSocketRegistrationInvalid)
	}
	for _, acmeName := range acmeNames {
		if acmeName == nil || acmeName.Name == "" {
			return fmt.Errorf("%w: an ACME name with no name", errSocketRegistrationInvalid)
		}
	}
	registration := func() *socketRegistration {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.registration
	}()
	if registration == nil {
		return &SocketCodeError{Err: ErrSocketUnavailable}
	}
	registration.setTls(alpns, certifiedNames, acmeNames)
	return nil
}

// UpdateTls with a front's update.
func (self *SocketListener) updateTls(update *TlsFrontUpdate) error {
	return self.UpdateTls(update.Alpn, update.CertifiedNames, update.AcmeNames)
}

// How many streams are in flight.
func (self *SocketListener) inflightCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.streams)
}

// When the grant this tls/ or smtp/ listen registered under ends, as its action asked it (owner decision 687): zero for
// a name whose listen asks no grant, and for one a standing grant passed (SocketComponent.listenGrantExpires). The
// service ends the registration once the grant ends, as it would at a revocation. The daemon's reply and the sdk's
// GetGrantExpiresMillis read it (QD-1419).
func (self *SocketListener) GrantExpires() time.Time {
	return self.grantExpireTime
}

// Takes a listener out of the component's set.
func (self *SocketComponent) removeListener(listener *SocketListener) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.listeners, listener)
}

// Re-derives every live stream's grant against the policy as it stands now (D-SOCK-14): the host calls this once a
// newer verified state is installed, so a config change that drops a grant resets its streams.
func (self *SocketComponent) PolicyChanged() {
	_, policy, _ := self.current()
	self.recheckListeners(policy)
}

// Holds every live listener and its streams to policy, nil for none.
func (self *SocketComponent) recheckListeners(policy SocketPolicy) {
	listeners := func() []*SocketListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listeners := make([]*SocketListener, 0, len(self.listeners))
		for listener := range self.listeners {
			listeners = append(listeners, listener)
		}
		return listeners
	}()
	for _, listener := range listeners {
		listener.recheck(policy)
	}
}

// The key a listen's action is kept under (SocketComponent.listenActions): its name, the weight its request binds and
// the lifetime it asks, 0 for the rule's default, or the end it asks where its caller keeps that (ExpiresAt), so a
// listen asking another files its own request rather than presenting one filed for another.
type socketListenActionKey struct {
	name      string
	weight    int32
	expires   time.Duration
	expiresMs int64
}

// The effect of a listen no requests rule takes: a standing grant passes it under an empty key, with nothing to do, and
// no decision's use can activate a grant for it, since a GrantActivate names the requests rule its grant is asked under
// (§8.8), so a use proves that nothing happened.
type socketListenStandingEffect struct{}

// See SidecarEffect.
func (socketListenStandingEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if len(effectKey) == 0 {
		return nil, nil
	}
	return nil, fmt.Errorf("%w: no requests rule takes this listen, so no grant activates for it", ErrSidecarEffectNotDone)
}

// The grant filer a tls/ or smtp/ listen's action is built and activated by, and the config a grant its use activates
// is waited on in before the listen registers (the file header): the ones a host-less component was given, else one
// over the host's standing follower's ACL engine, the engine the host's gate reads its standing grants from (cli's
// bridge_filing_config.go), and that follower's config client, whose follow installs each state in that engine before
// its position shows, taken together from one standing follower for this network alone. Both nil while there is none.
func (self *SocketComponent) listenGrants() (*AclGrantFiler, AclGrantConfig) {
	grants, config := func() (*AclGrantFiler, AclGrantConfig) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.grants, self.grantConfig
	}()
	if grants != nil || self.host == nil {
		return grants, config
	}
	follower := self.host.ConfigFollower()
	if follower == nil {
		return nil, nil
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil || client.NetworkId() != self.networkId {
		return nil, nil
	}
	return NewAclGrantFiler(self.host, engine), client
}

// listenGrants' filer.
func (self *SocketComponent) listenGrantFiler() *AclGrantFiler {
	grants, _ := self.listenGrants()
	return grants
}

// The §5.4 action a tls/ or smtp/ listen on name goes through Authorize as, with its effect (the file header): kind
// listen with the grant's fields for this generation's sidecar, its socket named as a server may see it
// (SocketListenGrantDst), and beside it the name and the weight it registers with, the format's default for none, as
// the request's socket_name and weight (QD-740), and the expiry settings' Expires asks, from now, or none for the
// rule's expiresDefault (owner decision 687). This listener accepts in process and binds no local port, so the request
// carries none. The action a requests rule takes is kept as its request was filed until its expiry, and given up once
// the grant its decision activated has ended, and a use that activates its grant is done only once this device's
// engine holds it, waited on in the config listenGrants answers within ListenGrantLandTimeout (the file header).
// ErrSocketDenied where no requests rule takes the listen and no standing grant covers it, or a requests rule takes it
// but gives no grant as long as Expires asks, which the error says (socketListenDeniedError), and ErrSocketUnavailable
// with no verified ACL state to judge it on.
func (self *SocketComponent) socketListenAction(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
	grants, config := self.listenGrants()
	if grants == nil || grants.engine == nil || grants.engine.State() == nil || generation == nil || generation.identity == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	grantDst, err := SocketListenGrantDst(name, nil)
	if err != nil {
		return nil, err
	}
	weight := self.format.DefaultWeight
	expires := time.Duration(0)
	expiresMs := int64(0)
	if settings != nil {
		if settings.Weight != 0 {
			weight = settings.Weight
		}
		expires = settings.Expires
		if !settings.ExpiresAt.IsZero() {
			expiresMs = settings.ExpiresAt.UnixMilli()
		}
	}
	subject := generation.identity.SidecarId
	now := self.clock.Now()
	// what the request binds beside the action, by which the gate finds a decision on it and priorGrant its grant
	detail := &SidecarActionDetail{SocketName: name, Weight: int32(weight)}
	base := &protocol.CanonicalAction{Kind: uint32(SidecarActionListen)}
	ask := &AclGrantRequest{Subject: subject, GrantDst: []string{grantDst}, GrantAllow: []string{socketListenGrantAllow}}
	switch {
	case expiresMs != 0:
		ask.ExpiresMs = expiresMs
	case 0 < expires:
		// an absolute expiry, which the match holds to the rule's maxExpiry
		ask.ExpiresMs = now.Add(expires).UnixMilli()
	}
	stored, err := grants.Action(ctx, base, ask, now)
	var effect SidecarEffect
	switch {
	case err == nil:
		if expiresMs != 0 && grants.grantEnded(stored, detail, nil, nil, now) {
			// asked with the end its caller kept, this is the very action whose grant was revoked: asking it afresh is
			// the caller's to choose, by another end
			return nil, fmt.Errorf("%w: %w", &SocketCodeError{Err: ErrSocketDenied}, ErrAclGrantEnded)
		}
		// the action its request was filed with, given up once the grant its decision activated no longer stands, since
		// that spent decision would answer done to it (the file header); this listen binds no run and no agent
		stored = self.listenActions.Keep(socketListenActionKey{name: name, weight: int32(weight), expires: expires, expiresMs: expiresMs}, stored, now,
			func(kept *StoredCanonicalAction) bool {
				return grants.grantEnded(kept, detail, nil, nil, now)
			})
		// the grant its use activates is waited on until this device's engine holds it, so the registration after the
		// gate rests on a grant the sockets service's gate can read rather than one it may refuse (the file header)
		effect = grants.landedEffect(stored, func() AclGrantConfig {
			return config
		}, self.settings.ListenGrantLandTimeout)
	case errors.Is(err, ErrAclRequestNoMatch):
		// no requests rule takes it, or none for as long as it asks, so no decision could activate its grant: a standing
		// grant alone passes it, and with none nothing is filed
		stored, err = NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(SidecarActionListen), Subject: subject.Bytes(), GrantDst: ask.GrantDst, GrantAllow: ask.GrantAllow,
		})
		if err != nil {
			return nil, err
		}
		if !grants.engine.ActiveGrant(stored, subject, now) {
			return nil, socketListenDeniedError(ctx, grants, base, ask, now)
		}
		effect = socketListenStandingEffect{}
	default:
		return nil, err
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		return nil, err
	}
	action.Detail = detail
	action.Effect = effect
	return action, nil
}

// The refusal of a listen no grant covers, asked as ask from base: ErrSocketDenied, beside an *AclGrantMaxExpiryError
// that says the expiry asked is past the requests rule's maxExpiry, and what that is, where the rule that takes the
// listen with no expiry asked gives none as long as ask's (MatchAclRequest's bound; owner decision 687), so the caller
// can ask a shorter one. A listen asking no expiry, one no requests rule takes at all and one refused for any other
// reason get the bare refusal. Names no socket (I-13).
func socketListenDeniedError(ctx context.Context, grants *AclGrantFiler, base *protocol.CanonicalAction, ask *AclGrantRequest, now time.Time) error {
	denied := &SocketCodeError{Err: ErrSocketDenied}
	maxExpiry, past := aclGrantPastMaxExpiry(ctx, grants, base, ask, now)
	if !past {
		return denied
	}
	return fmt.Errorf("%w: %w", denied, maxExpiry)
}

// When the grant a tls/ or smtp/ listen the gate passed registers under ends, as its action asked it (owner decision
// 687): the grant its decision activated, at this use, which the outcome names, or at an earlier one
// (AclGrantFiler.priorGrant), ends at the action's expiry. Zero where the gate passed it on a standing grant of the
// config's, a document's rule or another action's grant, whose end this listen did not ask, and for an action that
// names no requests rule.
func (self *SocketComponent) listenGrantExpires(action *SidecarAction) time.Time {
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil || len(stored.Action.GetRuleId()) == 0 || stored.Action.GetExpiresMillis() <= 0 {
		return time.Time{}
	}
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone || len(action.Outcome.EffectRef) == 0 {
		// passed as standing: on the grant its own decision activated before, where that one stands
		grants := self.listenGrantFiler()
		if grants == nil {
			return time.Time{}
		}
		if _, stands := grants.priorGrant(stored, action.Detail, action.RunId, action.AgentId, self.clock.Now()); !stands {
			return time.Time{}
		}
	}
	if AclGrantHasNoEnd(stored.Action.GetExpiresMillis()) {
		return time.Time{}
	}
	return time.UnixMilli(stored.Action.GetExpiresMillis()).UTC()
}

// The listen kind's Lookup (§16.6's grant row), which the host's gate reconciles a reserved use by: the grant
// component's, whether the grant_id the spend fixes is in the log the host's engine installed; a listen no requests
// rule names activated nothing (socketListenStandingEffect).
func (self *SocketComponent) listenLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	if len(stored.Action.GetRuleId()) == 0 {
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	grants := self.listenGrantFiler()
	if grants == nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return grants.Lookup(ctx, canonical, effectKey)
}

// What a listen the gate passed answers for its outcome: nil once its grant stands, a standing grant's included;
// ErrSocketDenied where its use proved the grant did not activate; ErrSocketUnavailable while that is uncertain, which
// the same listen asked again completes under the use's key (AU4), beside the *AclGrantUnconfirmedError that names the
// grant where its use activated one this device's engine did not hold within the wait (the file header). No other
// cause is carried, so the answer names no socket (I-13). A gate that set no outcome passed the listen with nothing
// more to say.
func socketListenOutcomeError(outcome *SidecarOutcome) error {
	if outcome == nil {
		return nil
	}
	switch outcome.State {
	case ApprovalOutcomeDone:
		return nil
	case ApprovalOutcomeNotDone:
		return &SocketCodeError{Err: ErrSocketDenied}
	}
	unavailable := &SocketCodeError{Err: ErrSocketUnavailable}
	var unconfirmed *AclGrantUnconfirmedError
	if errors.As(outcome.Err, &unconfirmed) {
		return fmt.Errorf("%w: %w", unavailable, unconfirmed)
	}
	return unavailable
}

// The registration args for name with settings' defaults applied, from format and from sockets for a receiver, and
// held to format's bounds (§9.5). settings' Expires, which the registration does not carry, is refused negative, and
// non-zero on a namespace whose listen asks no grant. What a tls/ registration states as its expiry is listenAs's to
// fill, once the gate ran.
func socketListenArgs(format *SocketFormatSettings, sockets *SidecarSocketSettings, name string, namespace SocketNamespace, settings *SocketListenSettings) (*socketRegistrationArgs, error) {
	args := &socketRegistrationArgs{
		Name:       name,
		Protocol:   settings.Protocol,
		Version:    settings.Version,
		Alpns:      append([]string(nil), settings.Alpn...),
		AppMode:    settings.AppMode,
		Weight:     settings.Weight,
		MaxStreams: settings.MaxStreams,
		Exclusive:  settings.Exclusive,
		Affinity:   settings.Affinity,
	}
	if args.Protocol == "" {
		args.Protocol = socketListenDefaultProtocol
		switch namespace {
		case SocketNamespaceTls:
			args.Protocol = socketListenTlsProtocol
		case SocketNamespaceSmtp:
			args.Protocol = socketListenSmtpProtocol
		}
	}
	if args.Weight == 0 {
		args.Weight = format.DefaultWeight
	}
	if args.MaxStreams == 0 {
		args.MaxStreams = format.DefaultMaxStreams
		if namespace == SocketNamespaceSmtp {
			args.MaxStreams = sockets.ReceiverMaxStreams
		}
	}
	if namespace == SocketNamespaceSmtp {
		// only a receiver listens on smtp/: mx or mx.<scope>, speaking smtp-starttls (§15.5)
		host := name[strings.LastIndexByte(name, '/')+1:]
		if label, _, _ := strings.Cut(host, "."); label != "mx" || args.Protocol != socketListenSmtpProtocol {
			return nil, fmt.Errorf("%w: smtp/ takes a receiver's mx host and smtp-starttls", errSocketRegistrationInvalid)
		}
		// a receiver takes no ticket until §15 has published its key and calls SetServing
		args.NotServing = true
	}
	if namespace == SocketNamespaceTls {
		if args.AppMode == "" {
			args.AppMode = socketListenDefaultTlsAppMode
		}
		if args.AppMode != socketListenDefaultTlsAppMode && args.AppMode != socketListenTlsAppModeRaw {
			return nil, fmt.Errorf("%w: an app mode is http or raw", errSocketRegistrationInvalid)
		}
		if args.AppMode == socketListenDefaultTlsAppMode && len(args.Alpns) == 0 {
			// what http's visitors offer (§13.7's dispatch): the find gives a visitor no listener without one of its ids,
			// and `ur socket listen`, whose program ends the TLS itself, names none
			args.Alpns = []string{tlsAlpnH2, tlsAlpnHttp11}
		}
	} else if args.AppMode != socketListenNoAppMode || 0 < len(args.Alpns) {
		return nil, fmt.Errorf("%w: only tls/ takes an app mode or ALPN ids", errSocketRegistrationInvalid)
	}
	switch {
	case args.Weight < socketRegistrationMinWeight || format.MaxWeight < args.Weight:
		return nil, fmt.Errorf("%w: a weight is %d to %d", errSocketRegistrationInvalid, socketRegistrationMinWeight, format.MaxWeight)
	case args.MaxStreams < 1:
		return nil, fmt.Errorf("%w: max_streams is at least 1", errSocketRegistrationInvalid)
	case format.AlpnMaxCount < len(args.Alpns), format.ProtocolMaxByteCount < len(args.Protocol):
		return nil, fmt.Errorf("%w: too many ALPN ids or too long a protocol", errSocketRegistrationInvalid)
	case settings.Expires < 0:
		return nil, fmt.Errorf("%w: an expiry is a time from now", errSocketRegistrationInvalid)
	case !settings.ExpiresAt.IsZero() && settings.Expires != 0:
		return nil, fmt.Errorf("%w: a listen asks its grant's length or its end, not both", errSocketRegistrationInvalid)
	case (settings.Expires != 0 || !settings.ExpiresAt.IsZero()) && !socketNamespaceProvidesService(namespace):
		return nil, fmt.Errorf("%w: only a tls/ or smtp/ listen asks a grant, and so an expiry", errSocketRegistrationInvalid)
	}
	return args, nil
}

// A Listen on this component; allowShare lets share/ through for `ur share add` (SOCK-M5-15). §13.9's system publish
// is refused here: only listenSystemPublish takes it.
func (self *SocketComponent) listen(ctx context.Context, address *SocketAddress, settings *SocketListenSettings, allowShare bool) (*SocketListener, error) {
	return self.listenAs(ctx, address, settings, allowShare, false, nil, nil)
}

// What listenStore registers evs/store with: the store's mark and Genesis digest, which its claim covers, its
// max_streams, and the storage service's word on each caller.
type socketStoreListen struct {
	// SocketStoreAppModeNetwork or SocketStoreAppModeIsland.
	mark string
	// The SHA-256 of the store's Signed Genesis.
	storeGenesis []byte
	// Storage.ListenStreamCount.
	maxStreams int
	classifier StorageCallerClassifier
}

// The store socket's listen (storage_listen.go's alone): see the file header's evs/store paragraph.
func (self *SocketComponent) listenStore(ctx context.Context, store *socketStoreListen) (*SocketListener, error) {
	if store == nil || store.classifier == nil {
		return nil, fmt.Errorf("%w: a store listen needs its classifier", errSocketRegistrationInvalid)
	}
	return self.listenAs(ctx, &SocketAddress{Name: SocketStoreName}, nil, false, false, store, nil)
}

// §13.9's system publish on this component (SOCK-M8-01): tls/443/mta-sts in this network, on this sidecar's own
// approved smtp/25/mx listen grant (socket_admission.go).
func (self *SocketComponent) listenSystemPublish(ctx context.Context, settings *SocketListenSettings) (*SocketListener, error) {
	return self.listenAs(ctx, &SocketAddress{Name: SocketSystemPublishName}, settings, false, true, nil, nil)
}

// A program share host's system publish on this component (DESIGN-COMPUTE §29.11): tls/443/<host> in this network,
// registered while share says this device serves an active share naming host (socket_admission.go).
func (self *SocketComponent) listenProgramSharePublish(ctx context.Context, host string, settings *SocketListenSettings, share *socketProgramShareListen) (*SocketListener, error) {
	if share == nil || share.held == nil {
		return nil, fmt.Errorf("%w: a share host's listen needs the share server's word", errSocketRegistrationInvalid)
	}
	if !socketComponentHostName("tls/443/" + host) {
		// the host as a share record names it, canonical, never one the name's parse would rewrite
		return nil, fmt.Errorf("%w: a share host is tls/443/programs-<h>[.<scope>]", errSocketRegistrationInvalid)
	}
	return self.listenAs(ctx, &SocketAddress{Name: "tls/443/" + host}, settings, false, false, nil, share)
}

// listen's body: allowShare lets share/ through, systemPublish is the system publish's own entry, the one way to its
// name, which takes no other, store is listenStore's, the one way to evs/store, and programShare is
// listenProgramSharePublish's, the one way to a programs- host.
func (self *SocketComponent) listenAs(ctx context.Context, address *SocketAddress, settings *SocketListenSettings, allowShare bool, systemPublish bool, store *socketStoreListen, programShare *socketProgramShareListen) (*SocketListener, error) {
	if settings == nil {
		settings = &SocketListenSettings{}
	}
	name, namespace, err := ParseSocketName(address.Name)
	if err != nil {
		return nil, err
	}
	if err := self.settings.Names.checkListen(name); err != nil {
		return nil, err
	}
	switch namespace {
	case SocketNamespaceApplication, SocketNamespaceTls, SocketNamespaceSmtp:
	case SocketNamespaceShare:
		if !allowShare {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
	case SocketNamespaceStore:
		// evs/store is the storage listener's alone (storage_listen.go)
		if store == nil {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
	default:
		// ur/ is the platform's (SOCK-M9-01), and a reserved name has no owner
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if store != nil && namespace != SocketNamespaceStore {
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if (name == SocketSystemPublishName) != systemPublish {
		// the system publish is a mail receiver's own component's, which no other caller reaches
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if namespace == SocketNamespaceTls && socketComponentHostReserved(socketTlsHost(name)) != (programShare != nil) {
		// a programs- host is the share server's alone and an assistant- host the assistants' server's, and the share server's listen takes no other name
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if programShare != nil && (namespace != SocketNamespaceTls || !socketComponentHostName(name)) {
		return nil, fmt.Errorf("%w: a share host is tls/443/programs-<h>[.<scope>]", errSocketRegistrationInvalid)
	}
	if err := self.prepareSocketNetwork(ctx, address.NetworkLabel); err != nil {
		return nil, err
	}
	generation, policy, labels := self.current()
	if labels == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	if address.NetworkLabel != "" && address.NetworkLabel != labels.Label {
		if labels.Resolver == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		networkId, _, err := labels.Resolver.ResolveNetworkLabel(labels.Root, address.NetworkLabel, false)
		if err != nil || networkId != self.networkId {
			// a listener listens in its own network alone
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
	}
	var args *socketRegistrationArgs
	if store != nil {
		// no grant on any tier, so no Authorize below; the name goes in the clear, so no ring
		if store.maxStreams < 1 {
			return nil, fmt.Errorf("%w: max_streams is at least 1", errSocketRegistrationInvalid)
		}
		args = &socketRegistrationArgs{
			Name:         name,
			Protocol:     SocketStoreProtocol,
			Version:      SocketStoreProtocolVersion,
			AppMode:      store.mark,
			StoreGenesis: slices.Clone(store.storeGenesis),
			Weight:       self.format.DefaultWeight,
			MaxStreams:   store.maxStreams,
		}
	} else {
		args, err = socketListenArgs(self.format, self.settings, name, namespace, settings)
		if err != nil {
			return nil, err
		}
	}
	// an outward name goes through §5.4's gate first (I-8), except §13.9's system publish, whose receiver's approved
	// smtp/25/mx listen grant stands in for its tls/ grants and their approval (socket_admission.go)
	if systemPublish {
		if settings.Expires != 0 || !settings.ExpiresAt.IsZero() {
			// it asks no grant of its own, so nothing would bear the expiry
			return nil, fmt.Errorf("%w: the system publish asks no grant, and so no expiry", errSocketRegistrationInvalid)
		}
		if err := socketSystemPublishListenable(generation, policy, args, self.clock.Now()); err != nil {
			return nil, err
		}
	}
	// a share host likewise: the member's consent stands in at the service, and the share server's word here
	if programShare != nil {
		if settings.Expires != 0 || !settings.ExpiresAt.IsZero() {
			return nil, fmt.Errorf("%w: a share host asks no grant, and so no expiry", errSocketRegistrationInvalid)
		}
		if args.AppMode != socketListenDefaultTlsAppMode {
			return nil, fmt.Errorf("%w: a share host serves app mode http", errSocketRegistrationInvalid)
		}
		if generation == nil || generation.identity == nil || policy == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		if !programShare.held(self.clock.Now()) {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
		args.ProgramShare = programShare.origin
	}
	if err := self.ownPolicyListenError(namespace, name, generation, policy); err != nil {
		return nil, err
	}
	grantExpireTime := time.Time{}
	if !systemPublish && programShare == nil && socketNamespaceProvidesService(namespace) {
		if generation == nil || generation.authorize == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		action, err := self.listenAction(ctx, generation, name, settings)
		if err != nil {
			return nil, err
		}
		if err := generation.authorize(ctx, action, settings.Decision); err != nil {
			return nil, err
		}
		// the gate ran the listen's effect: its grant stands, or the use says why the listen cannot register
		if err := socketListenOutcomeError(action.Outcome); err != nil {
			return nil, err
		}
		grantExpireTime = self.listenGrantExpires(action)
	}

	// tls/: the registration states when its publish ends as this device's config reads it, now that the gate ran
	// (the file header's stated expiry). The system publish holds no tls/ grant of its own and states none, and so
	// does a listen whose generation holds no identity to name its sidecar by
	statesExpiry := namespace == SocketNamespaceTls && !systemPublish && programShare == nil && generation != nil && generation.identity != nil
	statedSidecarId := Id{}
	if statesExpiry {
		statedSidecarId = generation.identity.SidecarId
		_, statedPolicy, _ := self.current()
		args.GrantExpireMillis = socketListenStatedExpireMillis(statedPolicy, statedSidecarId, name, args.AppMode, grantExpireTime, self.clock.Now())
	}

	listener := &SocketListener{
		yieldsToIdleLock: settings.YieldsToIdleLock,
		component:        self,
		settings:         self.settings,
		clock:            self.clock,
		networkId:        self.networkId,
		listenId:         NewId(),
		namespace:        namespace,
		name:             name,
		target:           labels.Label + ":" + name,
		grantExpireTime:  grantExpireTime,
		statesExpiry:     statesExpiry,
		statedSidecarId:  statedSidecarId,
		statedAppMode:    args.AppMode,
		accepted:         make(chan *SocketConn, args.MaxStreams),
		closed:           make(chan struct{}),
		serving:          !args.NotServing,
		attachments:      map[uint64]*socketListenerAttachment{},
		streams:          map[*socketListenerStream]bool{},
		streamsChanged:   make(chan struct{}),
	}
	listener.admission = newSocketAdmission(self.settings, self.clock, self.networkId, listener.listenId, namespace, name, listener.nameTokens, args.MaxStreams)
	if store != nil {
		listener.admission.classifier = store.classifier
	}
	if programShare != nil {
		listener.admission.programShareHeld = programShare.held
	}
	args.ListenId = listener.listenId
	args.Ended = listener.ended
	args.DrainHinted = listener.drainHinted

	// The target first, so a ticket that races the first verdict finds it, and on the generation that stands as the
	// listener joins the set: Authorize may have waited for a person past the one this listen began on, and Attach
	// brings a later one only to the listeners it finds in the set.
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listeners[listener] = true
		generation = self.generation
	}()
	if generation != nil {
		listener.attach(generation)
	}
	registration, err := self.registrar.add(args)
	if err != nil {
		listener.Close()
		return nil, err
	}
	testHookBarrier("socket.listen.registered.before", listener.listenId.String())
	func() {
		listener.stateLock.Lock()
		defer listener.stateLock.Unlock()
		listener.registration = registration
	}()
	// a stream opened since the service took the lease found no registration to tell
	listener.reportInflight()
	if statesExpiry {
		// a state installed since the args were made found no registration to tell (PolicyChanged)
		read := listener.beginRestate()
		_, statedPolicy, _ := self.current()
		listener.restate(statedPolicy, read)
	}
	status, err := registration.verdict(ctx)
	if err == nil && status != SocketRegistrationStatusOk {
		switch status {
		case SocketRegistrationStatusTaken:
			err = errSocketNameTaken
		case SocketRegistrationStatusInvalid:
			err = errSocketRegistrationInvalid
		default:
			err = &SocketCodeError{Err: ErrSocketDenied}
		}
	}
	if err != nil {
		listener.Close()
		return nil, err
	}
	func() {
		listener.stateLock.Lock()
		defer listener.stateLock.Unlock()
		listener.held = true
	}()
	listener.holdService()
	_, heldPolicy, _ := self.current()
	listener.holdListenGrant(heldPolicy)
	return listener, nil
}

// §9.9's Listen (§9.5): a registration on address in this sidecar's network, live once the service's first verdict
// takes it. On tls/ and smtp/ it calls §5.4's Authorize first (I-8), which may answer *ApprovalPendingError. §13.9's
// system publish, tls/443/mta-sts, is refused: it is ListenSystemPublish's. Other errors are *net.OpError with Net
// "ur", which never repeat the address (I-13). A locally verified removal denies a new registration immediately.
func (self *Sidecar) Listen(ctx context.Context, address string, settings *SocketListenSettings) (*SocketListener, error) {
	opError := func(err error) error {
		return &net.OpError{Op: "listen", Net: "ur", Err: err}
	}
	component := self.socketComponent()
	if component == nil {
		return nil, opError(&SocketCodeError{Err: ErrSocketUnavailable})
	}
	parsed, err := ParseSocketAddress(address)
	if err != nil {
		return nil, opError(err)
	}
	if self.socketListenRevoked() {
		return nil, opError(&SocketCodeError{Err: ErrSocketDenied})
	}
	listener, err := component.listen(ctx, parsed, settings, false)
	if err != nil {
		var pending *ApprovalPendingError
		if errors.As(err, &pending) {
			return nil, err
		}
		return nil, opError(err)
	}
	return listener, nil
}

// Uses this device's signed lifecycle or its current network's verified log.
// A registrar's HTTP authentication failure can still trigger credential renewal.
func (self *Sidecar) socketListenRevoked() bool {
	if self.lifecycleState() == SidecarStateRevoked {
		return true
	}
	identity := self.currentIdentity()
	authority, ok := self.authority().(*ConfigAuthority)
	if identity == nil || !ok {
		return false
	}
	state := authority.client.State()
	return state != nil && state.NetworkId() == identity.NetworkId && state.SidecarRow(identity.SidecarId).GetRevokedAt() != 0
}

// §13.9's system publish (§9.10, §15.5; SOCK-M8-01): tls/443/mta-sts in this sidecar's network, where a mail
// receiver's own component serves its network's MTA-STS policy, audience public. It registers on this sidecar's own
// approved smtp/25/mx listen grant, which stands in for the name's tls/ listen and publish grants and their approval
// (I-8 was that grant's), so it asks no approval and files none: with no such grant in this device's config it is
// denied, and settings must leave app mode http, the publish's one mode, and ask no Expires, there being no grant of
// its own to last. Listen and the daemon's sockets refuse the name, so only the component the daemon composes for a
// receiver reaches it. The grant's expiry or revocation ends the publish: the service answers revoked, which closes
// the listener, and its streams reset (socket_admission.go). Errors are as Listen's.
func (self *Sidecar) ListenSystemPublish(ctx context.Context, settings *SocketListenSettings) (*SocketListener, error) {
	opError := func(err error) error {
		return &net.OpError{Op: "listen", Net: "ur", Err: err}
	}
	component := self.socketComponent()
	if component == nil {
		return nil, opError(&SocketCodeError{Err: ErrSocketUnavailable})
	}
	listener, err := component.listenSystemPublish(ctx, settings)
	if err != nil {
		return nil, opError(err)
	}
	return listener, nil
}

// A program share host's system publish (DESIGN-COMPUTE §29.11, §13.9's second; PROG-M13-16): tls/443/<host> in this
// sidecar's network, host programs-<h> or programs-<h>.<scope>, where ProgramShareServer serves the member's active
// shares. It takes no tls/ grant and asks no approval, the member's consent standing in at the sockets service
// (PROG-M13-17), and registers only while held says this device serves an active share naming host under a
// programs.share that is not off; each stream's admission asks held again (socket_admission.go). settings must leave
// app mode http and ask no Expires. Listen refuses every programs- host, so only the share server reaches one. Errors
// are as Listen's.
func (self *Sidecar) ListenProgramSharePublish(ctx context.Context, host string, origin *ProgramShareHostOrigin, settings *SocketListenSettings, held func(now time.Time) bool) (*SocketListener, error) {
	opError := func(err error) error {
		return &net.OpError{Op: "listen", Net: "ur", Err: err}
	}
	component := self.socketComponent()
	if component == nil {
		return nil, opError(&SocketCodeError{Err: ErrSocketUnavailable})
	}
	if self.socketListenRevoked() {
		return nil, opError(&SocketCodeError{Err: ErrSocketDenied})
	}
	listener, err := component.listenProgramSharePublish(ctx, host, settings, &socketProgramShareListen{held: held, origin: origin})
	if err != nil {
		return nil, opError(err)
	}
	return listener, nil
}
