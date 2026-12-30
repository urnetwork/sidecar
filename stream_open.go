//go:build !sidecar_http && !ios_extension

// The opener's half of §6.7 (R-PROTO-4, D-PROTO-4, D-PROTO-13): OpenStream sends StreamOpen with its first
// bytes and waits for the acceptor's answer.
//
// A stream to a sidecar runs only after §6.4's Hello with it (ensurePeerVerified), and takes its frames
// only under the C15 key that Hello verified, on this side's own session with the peer, at the epoch that Hello
// proved or one a later Hello proved (stream_session.go); the first stream or RPC with a peer each HeadCheckInterval
// starts a HeadCheck beside it (rpc_headcheck_rounds.go). A stream to an edge, as §14's to smtpedge,
// runs no Hello, since an edge has no binding to show (stream_edge.go), and takes its frames only from a
// Service-mode source.
//
// StreamOpen carries target (at most 128 B), metadata (1,024 B), ticket (512 B), this side's window and
// the first 2,048 B of the request's early data, at most 3,800 B in all (§6.5's budget); the rest of the
// early data, up to the acceptor's initial window, follows at once as StreamData, before the answer, so a
// long PQ ClientHello reaches a listener in one round trip. The window commits StreamMinWindowByteCount of
// this side's credit before it goes, else the open fails here with RESOURCE_EXHAUSTED.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// What OpenStream sends.
type StreamOpenRequest struct {
	// A <net>:<name> socket (§9) or a service target (§13, §15).
	Target string
	// The target's own schema, such as §13.5's TlsEdgeOpen.
	Metadata []byte
	// §9's SignedSocketTicket, which the acceptor admits the open on.
	Ticket []byte
	// The stream's first bytes, such as a ClientHello: at most the acceptor's initial window, its Hello's
	// initial_window or 16 KiB toward an edge. The first 2,048 B ride StreamOpen and the rest StreamData
	// right behind it.
	EarlyData []byte
	// The destination is a platform client in urnetwork-edge, which shows no binding: the open runs no
	// Hello, and the stream takes its frames only from a Service-mode source (§6.4, §14.4).
	Edge bool
	// The open means a pre-admission target, which a peer holding D-PROTO-25's restricted session may take:
	// toward such a peer an open without it is refused PERMISSION_DENIED here (rpc_restricted.go).
	Restricted bool
	// The stream ends when connect reports that the peer lost its session with this client, as a peer that restarted
	// did (rpc_peer_session.go): for a stream its caller opens again at no loss, and would wait on for good.
	EndsWithSession bool
}

// Opens a stream to clientId and waits for its answer, until ctx ends and at most DefaultCallTimeout. An
// accept answers the stream; a reject answers *StreamRejectError with the acceptor's code and wait; the
// open's own failures answer *SubprotocolError: INVALID_ARGUMENT past §6.5's budget or the acceptor's
// window, RESOURCE_EXHAUSTED when this side's credit cannot commit a window, Hello's refusal, UNAVAILABLE
// when connect will not take it, and DEADLINE_EXCEEDED or CANCELLED with no answer, after which the stream
// is reset CANCELLED so a late accept finds nothing. A sidecar's INVALID that comes after the Hello the open
// went under ended is met once with a fresh Hello and the open again, within the same deadline.
func (self *Subprotocol) OpenStream(ctx context.Context, clientId Id, request *StreamOpenRequest) (*SubprotocolStream, error) {
	if request == nil {
		request = &StreamOpenRequest{}
	}
	if self.settings.StreamTargetMaxByteCount < len(request.Target) || self.settings.StreamMetadataMaxByteCount < len(request.Metadata) ||
		self.settings.StreamTicketMaxByteCount < len(request.Ticket) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: "a stream open past its budget"}
	}
	peerId := connect.Id(clientId)
	edge := request.Edge || self.role == SubprotocolRoleEdge
	start := self.clock.Now()
	timeout := self.settings.DefaultCallTimeout
	if ctxDeadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, ctxDeadline.Sub(start))
	}
	if timeout <= 0 {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
	}

	// a peer is an edge or a sidecar for the dispatcher's life, never both: the other kind is refused
	// before any Hello goes, which an edge would only drop
	if known, peerEdge := self.streamPeerKind(peerId); known && peerEdge != edge {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: errStreamPeerKind.Error()}
	}
	deadline := start.Add(timeout)
	// One open: toward a sidecar §6.4's Hello first, then StreamOpen and its answer. Answers too the serial of the Hello
	// it went under, the one that proved this side's own session (D-PROTO-28), zero toward an edge and for one whose proof
	// had ended by the time the open looked. verified: a Hello had verified, so what failed was the open.
	verified := false
	openOnce := func() (*SubprotocolStream, uint64, error) {
		var helloSerial uint64
		verified = false
		if !edge {
			if err := self.ensurePeerVerifiedWithin(ctx, peerId, deadline); err != nil {
				return nil, helloSerial, openFailure(err)
			}
			verified = true
			helloSerial = self.standingHelloSerial(peerId)
			if refusal := self.restrictedOpenRefusal(peerId, request.Restricted); refusal != nil {
				return nil, helloSerial, refusal
			}
			if identity, _, ok := self.peerVerifiedIdentity(peerId); ok && self.peerSuspended(identity) {
				return nil, helloSerial, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED, Message: "the peer is suspended"}
			}
		}
		openCtx, cancelOpen := self.clockContextAt(ctx, deadline)
		stopOnClose := context.AfterFunc(self.ctx, cancelOpen)
		watch := self.watchContract(peerId)
		defer watch.end()
		stream, err := self.startStreamOpen(openCtx, peerId, edge, request, deadline, watch)
		stopOnClose()
		cancelOpen()
		if err != nil {
			if ctx.Err() != nil {
				return nil, helloSerial, openFailure(ctx.Err())
			}
			if self.ctx.Err() != nil {
				return nil, helloSerial, errSubprotocolClosed
			}
			if !self.clock.Now().Before(deadline) {
				return nil, helloSerial, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
			}
			return nil, helloSerial, err
		}
		if !edge {
			// the first stream with a peer each HeadCheckInterval starts a HeadCheck beside it
			self.headCheckOnExchange(peerId, protocol.MessageType_STREAM_OPEN)
		}

		for {
			var phase streamPhase
			var endErr error
			var changed chan struct{}
			func() {
				stream.stateLock.Lock()
				defer stream.stateLock.Unlock()
				phase = stream.state.phase
				endErr = stream.state.err
				changed = stream.changed
			}()
			switch phase {
			case streamPhaseOpen:
				return stream, helloSerial, nil
			case streamPhaseDone:
				stream.removeIfDone()
				return nil, helloSerial, streamEndError(endErr, false)
			}
			select {
			case <-changed:
				continue
			case <-ctx.Done():
				stream.resetLocal(protocol.StreamResetCode_RST_CANCELLED)
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, helloSerial, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
				}
				return nil, helloSerial, &SubprotocolError{Code: protocol.ErrorCode_ERR_CANCELLED}
			case <-ClockAfterAt(self.clock, deadline):
				stream.resetLocal(protocol.StreamResetCode_RST_CANCELLED)
				return nil, helloSerial, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
			case <-self.ctx.Done():
				return nil, helloSerial, errSubprotocolClosed
			}
		}
	}
	// When the Hello this open went under ended while it was in flight, as it does when connect reports that the peer
	// lost its session with this client (rpc_peer_session.go), or when that session moved to another epoch, whose
	// frames end its proof at both ends (D-PROTO-28, rpc_peer.go), the peer's gate held no Hello with this side either,
	// and its INVALID is the gate's: one fresh Hello and the open again (QD-1185). An INVALID under a Hello that still
	// stands is the listener's own answer and is returned as it is, so no listener's admission runs twice. A Hello the
	// peer ran meanwhile proves the peer's own session and leaves this one's standing.
	//
	// The peer can have the new epoch first: it refuses the open, and the refusal still reaches this side at the epoch that the Hello
	// proved. The first open after a Hello meets that easily, since it starts a new send sequence, and so a new epoch, on the lane that
	// the Hello let it take (peerLaneOpts). The peer can also end the proof alone, with nothing of this side's session changed: connect tells
	// it that this side lost the session that the peer started, a send or a Hello of its own fails, or HelloCacheTimeout passes there first.
	// This side's Hello would stand for HelloCacheTimeout, and every open under it would be refused. In each case the gate says that the
	// proof ended (streamProofEndedRetryAfterMs), and the Hello ends here.
	//
	// An open that means a pre-admission target is the exception: the peer's gate also closes once its state no longer
	// admits this side, as a store's does on a device it lets go, and nothing tells this side so, whose own state still
	// admits the peer. Its Hello ends and one fresh Hello takes the restricted session such a target serves; a listener
	// that did answer refuses the ticket it has seen.
	stream, helloSerial, err := openOnce()
	var rejectErr *StreamRejectError
	var subprotocolErr *SubprotocolError
	switch {
	case edge:
	case errors.As(err, &rejectErr) && !rejectErr.Local && rejectErr.Code == protocol.StreamRejectCode_SR_INVALID,
		// the proof of this side's own session ended between its Hello and the open, as a frame at a new epoch ends
		// it (stream_session.go), at once after the Hello too: the same once more under a fresh Hello
		verified && errors.As(err, &subprotocolErr) && subprotocolErr.Code == protocol.ErrorCode_ERR_UNAUTHENTICATED:
		isProofEnded := rejectErr != nil && rejectErr.RetryAfter == streamProofEndedRetryAfterMs*time.Millisecond
		if (request.Restricted && rejectErr != nil || isProofEnded) && 0 < helloSerial {
			self.forgetPeerHello(peerId, helloSerial)
		}
		if helloSerial == 0 || self.standingHelloSerial(peerId) != helloSerial {
			stream, _, err = openOnce()
		}
	}
	return stream, err
}

// Reserve an ID and submit this peer's open before letting another opener advance its watermark.
func (self *Subprotocol) startStreamOpen(ctx context.Context, peerId connect.Id, edge bool, request *StreamOpenRequest, deadline time.Time, watch *contractWatch) (*SubprotocolStream, error) {
	firstByteCount := min(len(request.EarlyData), MaxStreamEarlyDataByteCount)

	streams := &self.streams
	streams.stateLock.Lock()
	peer, err := self.streamPeerWithLock(peerId, edge)
	streams.stateLock.Unlock()
	if err != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: err.Error()}
	}
	// Assign and enqueue opens to a peer in the same order: its receiver advances
	// a single watermark. Other peers and the receive callback can still run.
	select {
	case peer.opening <- struct{}{}:
		defer func() { <-peer.opening }()
	case <-ctx.Done():
		return nil, openFailure(ctx.Err())
	case <-self.ctx.Done():
		return nil, errSubprotocolClosed
	}
	streamId, err := streams.nextId(ctx, peer)
	if err != nil {
		if errors.Is(err, errStreamIdsExhausted) {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED, Message: err.Error()}
		}
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "could not reserve stream IDs"}
	}
	remaining := deadline.Sub(self.clock.Now())
	if remaining <= 0 {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
	}
	var identity *SubprotocolPeerIdentity
	var clientPublicKey [32]byte
	var session subprotocolSession
	var peerInitialWindow uint32
	if !edge {
		// Waiting for a peer's earlier open or for a durable ID range can outlive its verified Hello.
		var verified bool
		identity, clientPublicKey, session, verified = self.peerVerifiedOwnSession(peerId)
		if !verified {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAUTHENTICATED}
		}
		peerInitialWindow = identity.InitialWindow
	}
	state, window, err := newStreamOpener(streamId, peer.credit, peerInitialWindow, firstByteCount)
	switch {
	case errors.Is(err, errStreamCreditExhausted):
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED}
	case err != nil:
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: err.Error()}
	}
	// the rest of the early data within the acceptor's initial window, before any answer
	rest, n, err := state.write(request.EarlyData[firstByteCount:])
	if err != nil || n < len(request.EarlyData)-firstByteCount {
		state.end(&streamResetError{code: protocol.StreamResetCode_RST_CANCELLED, local: true})
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: "early data past the acceptor's initial window"}
	}
	stream := newSubprotocolStream(self, peer, streamId, state)
	// the lane every frame of the stream rides, chosen once at its open so none reorders across lanes
	stream.opts = self.peerLaneOpts(peerId)
	stream.identity = identity
	stream.clientPublicKey = clientPublicKey
	stream.session = session
	stream.endsWithSession = request.EndsWithSession
	stream.target = request.Target
	stream.delivery = newStorageHttpDelivery(stream, request.EarlyData)
	stream.metadata = request.Metadata
	stream.ticket = request.Ticket
	open := &protocol.StreamOpen{
		Target:    request.Target,
		Metadata:  request.Metadata,
		Ticket:    request.Ticket,
		Window:    window,
		EarlyData: request.EarlyData[:firstByteCount],
	}
	body, err := proto.Marshal(open)
	if err != nil || self.settings.StreamOpenMaxByteCount < len(body) {
		stream.endLocal(protocol.StreamResetCode_RST_CANCELLED)
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: "a stream open past its budget"}
	}
	if !self.addStream(stream) {
		stream.endLocal(protocol.StreamResetCode_RST_CANCELLED)
		return nil, errSubprotocolClosed
	}
	self.streams.stats.openedCount.Add(1)

	barrierKey := peerId.String()
	testHookBarrier("stream.open.before", barrierKey)
	// connect holds the send until it has a session with the peer, so it ends with ctx: a dialer that gives a listener
	// that is gone 5 s would otherwise wait out remaining, and have no time left for its next ticket (D-SOCK-6)
	opts := append(slices.Clone(stream.opts), connect.Ctx(ctx))
	sendErr := self.sendEnvelopeAcked(peerId, stream.envelope(protocol.MessageType_STREAM_OPEN, body), watch.ack(stream.ackFunction(time.Time{})), remaining, opts...)
	testHookBarrier("stream.open.after", barrierKey)
	if sendErr != nil {
		stream.endLocal(protocol.StreamResetCode_RST_TRANSFER_FAILED)
		self.removeStream(stream)
		return nil, sendFailure(sendErr, 0)
	}
	watch.sent()
	if err := stream.sendFrames(rest); err != nil {
		return nil, err
	}
	return stream, nil
}

// Hello's failure as an open reports it: its code, or the context's.
func openFailure(err error) error {
	var subprotocolError *SubprotocolError
	switch {
	case errors.As(err, &subprotocolError):
		return &SubprotocolError{Code: subprotocolError.Code, Reason: subprotocolError.Reason, MinVersion: subprotocolError.MinVersion, MaxVersion: subprotocolError.MaxVersion}
	case errors.Is(err, context.Canceled):
		return &SubprotocolError{Code: protocol.ErrorCode_ERR_CANCELLED}
	case errors.Is(err, context.DeadlineExceeded):
		return &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
	case errors.Is(err, errSubprotocolClosed):
		return err
	}
	return &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAUTHENTICATED}
}
