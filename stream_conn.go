//go:build !sidecar_http

// SubprotocolStream: one §6.7 stream as a net.Conn with CloseWrite (D-PROTO-4), what OpenStream answers
// and what Listen's accept function is handed. Its rules are streamState's (stream_state.go); this is the
// I/O over them.
//
//   - Read returns the peer's bytes in order, and io.EOF, plain, once the peer's StreamClose and every byte
//     before it are read. An acceptor's Read waits for its accept, so no byte, early data included, reaches
//     the application before the accept function says yes (FI-11).
//   - Write sends within the peer's window as StreamData of at most 4,000 B, waiting for StreamWindow when
//     the window is spent; an opener writes before the accept within the acceptor's initial window, and an
//     acceptor's bytes and its StreamClose wait until its StreamAccept has gone, since an opener resets a
//     stream whose data comes first.
//   - CloseWrite sends StreamClose, a half-close, and reads on.
//   - Close sends StreamClose and stops reading: the peer reads io.EOF, what it still sends is dropped with
//     its credit returned, so it is never held waiting, and this end's Read and Write then return
//     net.ErrClosed. A second Close fails as a net.Conn's does.
//   - Reset sends StreamReset with its code, and both ends' Reads and Writes then return a
//     *StreamResetError, as they do when the peer resets: §20.6's quota reset is RST_QUOTA through it.
//     A peer that restarted and holds the stream no more takes nothing back that it had sent whole: Reads
//     then go on to io.EOF, and Writes alone return its reset.
//   - Deadlines are net.Conn's: absolute, on the dispatcher's clock, os.ErrDeadlineExceeded once passed,
//     and the stream survives them, so clearing one lets I/O go on. A Write that has handed its frames
//     to connect sends them whatever its deadline, since a byte sent cannot be taken back.
//   - A deadline's wait is set on that clock when the deadline is, as net.Pipe's is, for the deadline's
//     time itself where the clock can (clock_at.go), and wakes every call waiting when it fires. A call
//     reads its deadline against the clock as it begins and at each wake, in the locked scope that
//     subscribes it to the stream's changes, so a deadline passed before the call, or one whose wait
//     fired before the call began waiting, ends it at once, and a wait firing between the call's check
//     and its wait still wakes it.
//
// Safe for concurrent use, as net.Conn is. Writes are serialized, so two never interleave their bytes.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A stream ended by a reset, from either end: what Read and Write return once it has.
type StreamResetError struct {
	Code protocol.StreamResetCode
	// This end sent the reset.
	Local bool
}

// The code, and which end reset.
func (self *StreamResetError) Error() string {
	if self.Local {
		return fmt.Sprintf("stream reset here: %s", self.Code)
	}
	return fmt.Sprintf("stream reset by the peer: %s", self.Code)
}

// An open the acceptor refused (§6.7's StreamReject, §9.6's codes one to one): what OpenStream returns,
// and what an accept function returns to refuse.
type StreamRejectError struct {
	// RETRY, BUSY, DENIED, INVALID or QUOTA. A zero code is sent as INVALID, which is how a receiver reads it.
	Code protocol.StreamRejectCode
	// When the opener may try again: QUOTA's wait, or any other code's hint.
	RetryAfter time.Duration
	// This end refused.
	Local bool
}

// The code and the wait.
func (self *StreamRejectError) Error() string {
	return fmt.Sprintf("stream rejected: %s, retry after %s", self.Code, self.RetryAfter)
}

// A stream's ends, as net.Conn's addresses: a client id, network "ur". Ids are opaque (I-13).
type StreamAddr struct {
	ClientId Id
}

var _ net.Addr = (*StreamAddr)(nil)

// "ur".
func (self *StreamAddr) Network() string {
	return "ur"
}

// The client id.
func (self *StreamAddr) String() string {
	return self.ClientId.String()
}

// One stream. See the file header.
type SubprotocolStream struct {
	subprotocol *Subprotocol
	peer        *streamPeer
	peerId      connect.Id
	streamId    uint64
	// a stream with an edge: no Hello either way, its frames from a Service-mode source alone
	edge bool
	// the C15 key every frame on a sidecar stream must carry, the key its open verified under
	clientPublicKey [ed25519.PublicKeySize]byte
	// the peer's verified Hello as the stream opened; nil for an edge
	identity *SubprotocolPeerIdentity
	// the session every frame of a sidecar stream must ride (stream_session.go; QD-1864): this side's slot of the one
	// its open went on, set before the stream is in its table, and the epoch a Hello proved it at, which moves, under
	// stateLock, only to one a later Hello proved. Unset for an edge.
	session subprotocolSession
	// StreamOpenRequest.EndsWithSession, an opener's
	endsWithSession bool
	// the frames that came at an epoch no Hello has proved yet, under stateLock
	hold streamSessionHold
	// what StreamOpen carried: an acceptor's from the opener, an opener's its own
	target   string
	metadata []byte
	ticket   []byte
	// the send option every frame rides: an acceptor's the open's lane, an opener's none
	opts []any
	// what this stream's barriers carry: its peer's id and its own, a pair of opaque ids (I-13)
	barrierKey string
	// serializes writes, so StreamData goes in offset order and StreamClose after the last of it
	writeLock sync.Mutex

	stateLock sync.Mutex
	state     *streamState
	// Incoming carrier evidence for a store HTTP stream, under stateLock.
	delivery *streamDelivery
	// closed and replaced at each change, a deadline's wait firing among them, so a waiting Read, Write or
	// open looks again
	changed       chan struct{}
	readDeadline  streamDeadline
	writeDeadline streamDeadline
	// Close has run: Read and Write answer net.ErrClosed
	closed bool
	// the newest window to send, and whether the sender holds an item for it
	pendingWindow *protocol.StreamWindow
	windowQueued  bool
	// ends an acceptor's accept function early, when the stream ends before it answers
	acceptCancel func()
	// an acceptor's yes is decided and its StreamAccept has not gone yet: this side's data and its close wait for it,
	// since the opener resets a stream whose data comes before the accept
	acceptSending bool
}

var _ net.Conn = (*SubprotocolStream)(nil)

// One direction's deadline, with the wait set for it on the dispatcher's clock. The wait only wakes the
// stream's calls; each then reads the deadline against the clock itself.
type streamDeadline struct {
	// zero for none
	at time.Time
	// the deadline's sets so far, which its wait carries, so a wait a later set replaced wakes nothing
	setCount uint64
	// stops the wait while it is still to fire; nil when none is set
	stop func() bool
}

// A stream over state with the peer behind peer, not yet in its table.
func newSubprotocolStream(subprotocol *Subprotocol, peer *streamPeer, streamId uint64, state *streamState) *SubprotocolStream {
	return &SubprotocolStream{
		subprotocol: subprotocol,
		peer:        peer,
		peerId:      peer.peerId,
		streamId:    streamId,
		edge:        peer.edge,
		barrierKey:  fmt.Sprintf("%s:%d", peer.peerId, streamId),
		state:       state,
		changed:     make(chan struct{}),
	}
}

// The peer's client id.
func (self *SubprotocolStream) PeerId() Id {
	return Id(self.peerId)
}

// The stream's id, unique with its peer across sender restarts (§6.7).
func (self *SubprotocolStream) StreamId() uint64 {
	return self.streamId
}

// Whether the stream runs with an edge, which shows no identity (§6.4).
func (self *SubprotocolStream) Edge() bool {
	return self.edge
}

// A copy of the peer's verified Hello as the stream opened, and false for an edge, which sends none.
func (self *SubprotocolStream) Peer() (*SubprotocolPeerIdentity, bool) {
	if self.identity == nil {
		return nil, false
	}
	return self.identity.clone(), true
}

// StreamOpen.target.
func (self *SubprotocolStream) Target() string {
	return self.target
}

// A copy of StreamOpen.metadata: an edge's open metadata, such as TlsEdgeOpen (§13.5).
func (self *SubprotocolStream) Metadata() []byte {
	return bytes.Clone(self.metadata)
}

// A copy of StreamOpen.ticket: §9's SignedSocketTicket, for the acceptor's admission.
func (self *SubprotocolStream) Ticket() []byte {
	return bytes.Clone(self.ticket)
}

// Wakes every wait on the stream. Under stateLock.
func (self *SubprotocolStream) notifyWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// Whether deadline has passed on the dispatcher's clock, a zero deadline never.
func (self *SubprotocolStream) expiredWithLock(deadline time.Time) bool {
	return !deadline.IsZero() && !self.subprotocol.clock.Now().Before(deadline)
}

// Whether no call of the stream waits any more: it has ended, or Close has run. Under stateLock.
func (self *SubprotocolStream) endedWithLock() bool {
	return self.closed || self.state.phase == streamPhaseDone
}

// Waits for changed, which a deadline's wait closes as it fires, or for the end of the dispatcher's context, which ends
// the stream as its Close does (closeStreams). The context can end well before the Close, as a generation's does, and
// changed with the stream as it was would have the call look again without a pause until the Close came: in a browser's
// page, whose one thread goes to another goroutine only when this one waits, it never would.
func (self *SubprotocolStream) wait(changed chan struct{}) {
	select {
	case <-changed:
	case <-self.subprotocol.ctx.Done():
		self.endLocal(protocol.StreamResetCode_RST_CANCELLED)
	}
}

// What a call on a stream that has ended returns: the reset or reject that ended it, or, when it finished
// cleanly, net.ErrClosed for a write and io.EOF for a read.
func streamEndError(err error, read bool) error {
	var resetErr *streamResetError
	var rejectErr *streamRejectError
	switch {
	case errors.As(err, &resetErr):
		return &StreamResetError{Code: resetErr.code, Local: resetErr.local}
	case errors.As(err, &rejectErr):
		return &StreamRejectError{Code: rejectErr.code, RetryAfter: time.Duration(rejectErr.retryAfterMs) * time.Millisecond, Local: rejectErr.local}
	case read:
		return io.EOF
	}
	return net.ErrClosed
}

// See net.Conn and the file header.
func (self *SubprotocolStream) Read(b []byte) (int, error) {
	for {
		var frames streamFrames
		var n int
		var err error
		var changed chan struct{}
		done := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			state := self.state
			switch {
			case state.phase == streamPhaseDone && state.err != nil:
				err = streamEndError(state.err, true)
				return true
			case self.closed:
				err = net.ErrClosed
				return true
			case self.expiredWithLock(self.readDeadline.at):
				err = os.ErrDeadlineExceeded
				return true
			case len(b) == 0:
				return true
			case state.phase == streamPhaseOpening:
				// an opener before its answer, an acceptor before its accept: nothing to read yet
			default:
				frames, n, err = state.read(b)
				// whatever the read took: the state has moved its window, and gives each once
				self.queueWindowWithLock(frames.window)
				if d := self.delivery; n > 0 && d != nil && d.response != nil {
					d.response.observe(b[:n])
				}
				if err != nil && err != io.EOF {
					err = streamEndError(err, true)
				}
				if 0 < n || err != nil {
					if state.phase == streamPhaseDone {
						self.notifyWithLock()
					}
					return true
				}
			}
			// in the scope that read the deadline against the clock, so its wait firing from here on wakes
			// the wait below
			changed = self.changed
			return false
		}()
		if done {
			self.removeIfDone()
			return n, err
		}
		testHookBarrier("stream.read_wait.before", self.barrierKey)
		self.wait(changed)
		testHookBarrier("stream.read_wait.after", self.barrierKey)
	}
}

// See net.Conn and the file header.
func (self *SubprotocolStream) Write(b []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	written := 0
	for {
		var frames streamFrames
		var n int
		var err error
		var changed chan struct{}
		wait := false
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			state := self.state
			switch {
			case state.sendErr != nil:
				// the peer holds the stream no more, and what it had sent may still be here to read
				err = streamEndError(state.sendErr, false)
				return
			case state.phase == streamPhaseDone:
				err = streamEndError(state.err, false)
				return
			case self.closed || state.sendClosed:
				err = net.ErrClosed
				return
			case self.expiredWithLock(self.writeDeadline.at):
				err = os.ErrDeadlineExceeded
				return
			case written == len(b):
				return
			case self.acceptSending || state.role == streamRoleAcceptor && state.phase == streamPhaseOpening:
				wait = true
			default:
				frames, n, err = state.write(b[written:])
				if err != nil {
					err = streamEndError(err, false)
					return
				}
				wait = n == 0
			}
			if wait {
				// as Read subscribes, in the scope that read the deadline
				changed = self.changed
			}
		}()
		switch {
		case err != nil:
			return written, err
		case wait:
			// writeLock is held here, as it is through the wait itself: other writes wait behind this one
			testHookBarrier("stream.write_wait.before", self.barrierKey)
			self.wait(changed)
			testHookBarrier("stream.write_wait.after", self.barrierKey)
			continue
		case n == 0:
			return written, nil
		}
		if err := self.sendFrames(frames); err != nil {
			return written, err
		}
		written += n
	}
}

// Waits while an acceptor's StreamAccept is decided and not yet sent, so this end's StreamClose goes after it. The send
// ends within PeerSilenceTimeout, sent or its stream reset. Under writeLock.
func (self *SubprotocolStream) awaitAcceptSent() {
	for {
		sending, changed := func() (bool, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.acceptSending && self.state.phase != streamPhaseDone, self.changed
		}()
		if !sending {
			return
		}
		self.wait(changed)
	}
}

// An acceptor's StreamAccept has gone, or ended its stream: what waited behind it goes on.
func (self *SubprotocolStream) acceptSent() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acceptSending = false
	self.notifyWithLock()
}

// Half-closes this end: StreamClose with the final size, every byte written. Reads go on.
func (self *SubprotocolStream) CloseWrite() error {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.awaitAcceptSent()
	var frames streamFrames
	var err error
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			err = net.ErrClosed
			return
		}
		if self.state.role == streamRoleAcceptor && self.state.phase == streamPhaseOpening {
			err = errStreamNotAccepted
			return
		}
		frames, err = self.state.closeWrite()
		if err != nil {
			err = streamEndError(err, false)
		}
		self.notifyWithLock()
	}()
	if err != nil {
		return err
	}
	if err := self.sendFrames(frames); err != nil {
		return err
	}
	self.removeIfDone()
	return nil
}

// Sends StreamClose, if this end has not, and stops reading: what the peer still sends is dropped with
// its credit returned, so it can finish, and the peer reads io.EOF. A waiting Read or Write returns
// net.ErrClosed. A second Close answers net.ErrClosed.
func (self *SubprotocolStream) Close() error {
	alreadyClosed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return true
		}
		self.closed = true
		self.notifyWithLock()
		return false
	}()
	if alreadyClosed {
		return net.ErrClosed
	}
	self.stopDeadlines()
	// after a Write that waits has seen closed and let go
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.awaitAcceptSent()
	var frames streamFrames
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state := self.state
		if state.phase == streamPhaseDone {
			return
		}
		if state.role == streamRoleAcceptor && state.phase == streamPhaseOpening {
			// an accept function that keeps nothing it refuses closes an open it has not answered: refuse it
			frames, _ = state.reject(protocol.StreamRejectCode_SR_RETRY, 0)
			self.notifyWithLock()
			return
		}
		if !state.sendClosed {
			frames, _ = state.closeWrite()
		}
		discarded := state.stopReading()
		frames.window = discarded.window
		self.notifyWithLock()
	}()
	err := self.sendFrames(frames)
	self.removeIfDone()
	if err != nil {
		var resetErr *StreamResetError
		if errors.As(err, &resetErr) {
			// the close went with the stream: nothing more to report than that it is closed
			return nil
		}
		return err
	}
	return nil
}

// Resets the stream with code, a zero code being PROTOCOL as a receiver reads it: both directions end at
// once, and bytes in flight are lost. Once ended, a reset sends nothing more.
func (self *SubprotocolStream) Reset(code protocol.StreamResetCode) error {
	self.resetLocal(code)
	return nil
}

// Ends the stream with code from this end and has the stream sender carry StreamReset. False when it had
// ended already.
func (self *SubprotocolStream) resetLocal(code protocol.StreamResetCode) bool {
	var frames streamFrames
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.state.phase == streamPhaseDone {
			return
		}
		frames = self.state.reset(code)
		// counted before anyone waiting sees the reset
		stats := &self.subprotocol.streams.stats
		stats.localResetCount.Add(1)
		switch code {
		case protocol.StreamResetCode_RST_IDENTITY:
			stats.identityResetCount.Add(1)
		case protocol.StreamResetCode_RST_PEER_TIMEOUT:
			stats.peerTimeoutResetCount.Add(1)
		}
		self.notifyWithLock()
	}()
	if frames.reset == nil {
		return false
	}
	self.cancelAccept()
	self.stopDeadlines()
	self.queueFrame(protocol.MessageType_STREAM_RESET, frames.reset)
	self.subprotocol.removeStream(self)
	return true
}

// Ends the stream with code from this end, sending nothing: the dispatcher is closing.
func (self *SubprotocolStream) endLocal(code protocol.StreamResetCode) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.state.reset(code)
		self.notifyWithLock()
	}()
	self.cancelAccept()
	self.stopDeadlines()
}

// Ends an accept function's wait, if one runs.
func (self *SubprotocolStream) cancelAccept() {
	var cancel func()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		cancel = self.acceptCancel
		self.acceptCancel = nil
	}()
	if cancel != nil {
		cancel()
	}
}

// Takes the stream out of its peer's table once it has ended.
func (self *SubprotocolStream) removeIfDone() {
	done := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.state.phase == streamPhaseDone
	}()
	if done {
		self.cancelAccept()
		self.stopDeadlines()
		self.subprotocol.removeStream(self)
	}
}

// This end: the dispatcher's client.
func (self *SubprotocolStream) LocalAddr() net.Addr {
	return &StreamAddr{ClientId: Id(self.subprotocol.selfClientId())}
}

// The peer's client.
func (self *SubprotocolStream) RemoteAddr() net.Addr {
	return &StreamAddr{ClientId: Id(self.peerId)}
}

// Both deadlines. See net.Conn.
func (self *SubprotocolStream) SetDeadline(t time.Time) error {
	self.setDeadline(&self.readDeadline, t)
	self.setDeadline(&self.writeDeadline, t)
	return nil
}

// See net.Conn. A passed deadline fails Read with os.ErrDeadlineExceeded, and the stream survives it.
func (self *SubprotocolStream) SetReadDeadline(t time.Time) error {
	self.setDeadline(&self.readDeadline, t)
	return nil
}

// See net.Conn, as SetReadDeadline for Write.
func (self *SubprotocolStream) SetWriteDeadline(t time.Time) error {
	self.setDeadline(&self.writeDeadline, t)
	return nil
}

// Sets deadline to t, with its wait on the dispatcher's clock, and has every waiting call look again, so a
// passed deadline ends one at once and a cleared one lets it wait on. A stream that has ended or closed gets
// no wait, since no call of it waits.
//
// The wait is set for t itself (ClockAfterFuncAt), with no lock held, since a clock may call back on the
// setting goroutine. A clock that sets waits for a time, sidecartest's FakeClock among them, sets it under
// its own lock, so no move of the clock sets it late. Another clock takes the timeout to t from a reading
// of it, and a move by another goroutine between the reading and the setting sets the wait late, past t,
// so once it is set the deadline is read against the clock again: a clock that reached t meanwhile wakes
// the calls now, as the wait would have. Only a move there that stops short of t still leaves the wait late
// by that move, on such a clock alone.
func (self *SubprotocolStream) setDeadline(deadline *streamDeadline, t time.Time) {
	clock := self.subprotocol.clock
	var setCount uint64
	var previousStop func() bool
	needsWait := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		deadline.at = t
		deadline.setCount += 1
		setCount = deadline.setCount
		previousStop = deadline.stop
		deadline.stop = nil
		needsWait = !t.IsZero() && !self.endedWithLock() && !self.expiredWithLock(t)
		self.notifyWithLock()
	}()
	if previousStop != nil {
		previousStop()
	}
	if !needsWait {
		// no deadline, one already passed, which each call's own check sees, or a stream no call waits on
		return
	}
	stop := ClockAfterFuncAt(clock, t, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if deadline.setCount == setCount {
			self.notifyWithLock()
		}
	})
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if deadline.setCount != setCount || self.endedWithLock() {
			// a later set, or the stream's end, came while the wait was set
			return false
		}
		deadline.stop = stop
		if self.expiredWithLock(t) {
			// the clock reached t while the wait was set: a wait timed from a reading is then late, and a
			// wait for t has fired already, which this repeats
			self.notifyWithLock()
		}
		return true
	}()
	if !kept {
		stop()
	}
}

// Stops both deadlines' waits once the stream has ended or closed: no call of it waits any more, so none is
// kept to fire.
func (self *SubprotocolStream) stopDeadlines() {
	var readStop func() bool
	var writeStop func() bool
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		readStop, self.readDeadline.stop = self.readDeadline.stop, nil
		writeStop, self.writeDeadline.stop = self.writeDeadline.stop, nil
	}()
	if readStop != nil {
		readStop()
	}
	if writeStop != nil {
		writeStop()
	}
}

// One stream frame of messageType carrying body, as this stream sends it: NO_REPLY, never a response
// (reading 4).
func (self *SubprotocolStream) envelope(messageType protocol.MessageType, body []byte) *protocol.Envelope {
	return &protocol.Envelope{
		Version:  WireVersionMajor,
		Type:     uint32(messageType),
		Flags:    EnvelopeFlagNoReply,
		StreamId: self.streamId,
		Body:     body,
	}
}

// The ack callback a frame of this stream carries: an ack error resets the stream with TRANSFER_FAILED
// (§6.7's errors row), and a sent time records its StreamData's stall (D-PROTO-4). Connect calls it on its
// own goroutine, so it never waits.
func (self *SubprotocolStream) ackFunction(sentTime time.Time) connect.AckFunction {
	return func(err error) {
		if err != nil {
			self.resetLocal(protocol.StreamResetCode_RST_TRANSFER_FAILED)
			return
		}
		if !sentTime.IsZero() {
			self.subprotocol.streams.stats.stall.add(self.subprotocol.clock.Now().Sub(sentTime))
		}
	}
}

// Sends what a caller's event asked for, in streamFrames' order, from the caller's goroutine: each waits
// at most PeerSilenceTimeout for connect, past which, or on a send connect refuses, the stream resets with
// TRANSFER_FAILED. A window goes to the stream sender instead, which coalesces it.
func (self *SubprotocolStream) sendFrames(frames streamFrames) error {
	send := func(messageType protocol.MessageType, message proto.Message, stall bool) error {
		body, err := proto.Marshal(message)
		if err != nil {
			return err
		}
		sentTime := time.Time{}
		if stall {
			sentTime = self.subprotocol.clock.Now()
		}
		envelope := self.envelope(messageType, body)
		if err := self.subprotocol.sendEnvelopeAcked(self.peerId, envelope, self.ackFunction(sentTime), self.subprotocol.settings.PeerSilenceTimeout, self.opts...); err != nil {
			self.resetLocal(protocol.StreamResetCode_RST_TRANSFER_FAILED)
			return &StreamResetError{Code: protocol.StreamResetCode_RST_TRANSFER_FAILED, Local: true}
		}
		return nil
	}
	if frames.accept != nil {
		if err := send(protocol.MessageType_STREAM_ACCEPT, frames.accept, false); err != nil {
			return err
		}
	}
	if frames.reject != nil {
		// a refusal that does not go leaves the opener to its own wait
		send(protocol.MessageType_STREAM_REJECT, frames.reject, false)
	}
	for _, data := range frames.data {
		if err := send(protocol.MessageType_STREAM_DATA, data, true); err != nil {
			return err
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queueWindowWithLock(frames.window)
	}()
	if frames.close != nil {
		if err := send(protocol.MessageType_STREAM_CLOSE, frames.close, false); err != nil {
			return err
		}
	}
	if frames.reset != nil {
		self.queueFrame(protocol.MessageType_STREAM_RESET, frames.reset)
	}
	return nil
}

// Hands the stream sender this stream's newest window, coalescing it with any not yet sent. Under
// stateLock.
func (self *SubprotocolStream) queueWindowWithLock(window *protocol.StreamWindow) {
	if window == nil {
		return
	}
	self.pendingWindow = window
	if self.windowQueued {
		return
	}
	self.windowQueued = true
	self.subprotocol.queueStreamOutbound(&streamOutbound{destinationId: self.peerId, opts: self.opts, stream: self})
}

// The window the stream sender sends now, which it takes, or nil.
func (self *SubprotocolStream) takeWindow() *protocol.StreamWindow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	window := self.pendingWindow
	self.pendingWindow = nil
	self.windowQueued = false
	return window
}

// Puts back a window connect would not take, unless a newer one has come since, and has the sender try
// again.
func (self *SubprotocolStream) restoreWindow(window *protocol.StreamWindow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pendingWindow == nil {
		self.pendingWindow = window
	}
	self.windowQueued = true
	// the sender put the item back itself
}

// Queues one frame of this stream for the stream sender.
func (self *SubprotocolStream) queueFrame(messageType protocol.MessageType, message proto.Message) {
	body, err := proto.Marshal(message)
	if err != nil {
		// a reset's two integers always encode
		panic(err)
	}
	self.subprotocol.queueStreamOutbound(&streamOutbound{
		destinationId: self.peerId,
		opts:          self.opts,
		stream:        self,
		envelope:      self.envelope(messageType, body),
	})
}

// One frame from the peer, routed inline: streamState's rule for it, a wake for what waits, and whatever
// that rule asks sent, through the stream sender.
func (self *SubprotocolStream) receive(message proto.Message, carrier connect.ReceiveCarrier) {
	var frames streamFrames
	var err error
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		frames, err = self.receiveWithLock(message, carrier)
	}()
	self.afterReceive(frames, err)
}

// receive's rule for one frame under stateLock: the state moves, a window it asks for goes to the stream sender and
// what waits wakes. A nil message is a frame that did not decode, which resets with PROTOCOL. Answers what the rule
// asks sent beside, a reset, which afterReceive sends.
func (self *SubprotocolStream) receiveWithLock(message proto.Message, carrier connect.ReceiveCarrier) (streamFrames, error) {
	var frames streamFrames
	var err error
	state := self.state
	switch frame := message.(type) {
	case nil:
		if state.phase != streamPhaseDone {
			frames, err = state.protocolReset("a frame that does not decode")
		}
	case *protocol.StreamAccept:
		frames, err = state.receiveAccept(frame)
	case *protocol.StreamReject:
		frames, err = state.receiveReject(frame)
	case *protocol.StreamData:
		before := state.receivedOffset
		frames, err = state.receiveData(frame)
		if self.delivery != nil && err == nil && !state.readStopped && before < state.receivedOffset {
			self.delivery.accept(before, state.receivedOffset, carrier)
		}
	case *protocol.StreamWindow:
		frames, err = state.receiveWindow(frame)
	case *protocol.StreamClose:
		frames, err = state.receiveClose(frame)
	case *protocol.StreamReset:
		frames, err = state.receiveReset(frame)
	}
	if frames.reset != nil {
		// a frame that broke §6.7's rules: this side resets
		self.subprotocol.streams.stats.localResetCount.Add(1)
	}
	self.queueWindowWithLock(frames.window)
	self.notifyWithLock()
	return frames, err
}

// What receive does once the stream's lock is let go: the reset its rule asked for goes to the stream sender, and a
// stream that ended leaves its table.
func (self *SubprotocolStream) afterReceive(frames streamFrames, err error) {
	if frames.reset != nil {
		self.queueFrame(protocol.MessageType_STREAM_RESET, frames.reset)
	}
	if err != nil && self.subprotocol.log.V(2).Enabled() {
		self.subprotocol.log.Infof("[stream]%s/%d: %s\n", self.peerId, self.streamId, err)
	}
	self.removeIfDone()
}
