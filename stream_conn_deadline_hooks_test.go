//go:build sidecar_testhooks && !sidecar_http && !js

// SubprotocolStream's deadlines on the barriers around a call's wait (§22.8): stream.read_wait and
// stream.write_wait hold a Read or a Write once it has read its deadline against the clock and subscribed to
// the stream's changes, and before it waits, so the deadline's wait fires, or the clock passes the deadline,
// in the order the test chooses rather than the scheduler's. stream_conn_deadline_test.go moves the clock
// while the deadline's own wait is set, which needs no tag. The last test here holds an acceptor's StreamAccept instead,
// and sees its first write wait for it.

package sidecar

import (
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// Holds every goroutine that reaches name with key until the test lets it go: each arrival comes on the
// answered channel as the function that releases it. Whatever is still held is let go as the test ends.
func testHoldBarrierArrivals(t *testing.T, name string, key string) chan func() {
	t.Helper()
	arrivals := make(chan func(), 16)
	ended := make(chan struct{})
	SetTestHooks(&TestHooks{
		Barrier: func(barrierName string, barrierKey string) {
			if barrierName != name || barrierKey != key {
				return
			}
			released := make(chan struct{})
			release := sync.OnceFunc(func() {
				close(released)
			})
			select {
			case arrivals <- release:
			case <-ended:
				return
			}
			select {
			case <-released:
			case <-ended:
			}
		},
	})
	t.Cleanup(func() {
		close(ended)
		SetTestHooks(nil)
	})
	return arrivals
}

// A read's deadline wait fires once the read has read its deadline, still to come, and before it waits:
// held at stream.read_wait.before, the read is already subscribed to the change the wait makes as it fires,
// so once let go it ends at once with os.ErrDeadlineExceeded rather than waiting on.
func TestStreamReadDeadlineFiringBeforeTheReadWaitsEndsIt(t *testing.T) {
	a, _, _, accepted := testStreamDeadlineSides(t)
	if err := accepted.SetReadDeadline(a.clock.Now().Add(testStreamDeadlineOffset)); err != nil {
		t.Fatal(err)
	}
	arrivals := testHoldBarrierArrivals(t, "stream.read_wait.before", accepted.barrierKey)
	readErr := make(chan error, 1)
	go func() {
		_, err := accepted.Read(make([]byte, 8))
		readErr <- err
	}()
	release := testAwait(t, arrivals, "the read at its wait")
	a.clock.Advance(testStreamDeadlineOffset)
	release()
	if err := testAwait(t, readErr, "the read past its deadline"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the read past its deadline: %v", err)
	}
}

// TestStreamReadDeadlineFiringBeforeTheReadWaitsEndsIt for Write: the write has sent the window's worth and is
// held at stream.write_wait.before as it is about to wait for a window, and ends with what it sent and
// os.ErrDeadlineExceeded.
func TestStreamWriteDeadlineFiringBeforeTheWriteWaitsEndsIt(t *testing.T) {
	_, b, opened, _ := testStreamDeadlineSides(t)
	if err := opened.SetWriteDeadline(b.clock.Now().Add(testStreamDeadlineOffset)); err != nil {
		t.Fatal(err)
	}
	arrivals := testHoldBarrierArrivals(t, "stream.write_wait.before", opened.barrierKey)
	data := make([]byte, 4*1024*1024)
	written := make(chan testStreamWriteResult, 1)
	go func() {
		// past any window the reader grants, and nothing reads it
		n, err := opened.Write(data)
		written <- testStreamWriteResult{n: n, err: err}
	}()
	release := testAwait(t, arrivals, "the write at its wait")
	b.clock.Advance(testStreamDeadlineOffset)
	release()
	result := testAwait(t, written, "the write past its deadline")
	if result.n <= 0 || len(data) <= result.n || !errors.Is(result.err, os.ErrDeadlineExceeded) {
		t.Fatalf("the write past its deadline: %d of %d B, %v", result.n, len(data), result.err)
	}
}

// A read waits with no deadline when one is set, and the clock reaches it while the deadline's wait is being
// set, which sets that wait late, past the deadline. The set reads the deadline against the clock once its
// wait is set and wakes the read, which ends with os.ErrDeadlineExceeded rather than waiting for the late
// wait. The read is held twice at stream.read_wait.before: waiting with no deadline, and again once the set
// has woken it to look at its new deadline, which has not yet passed.
func TestStreamReadDeadlinePassedWhileItsWaitIsSetWakesAWaitingRead(t *testing.T) {
	a, _, _, accepted := testStreamDeadlineSides(t)
	arrivals := testHoldBarrierArrivals(t, "stream.read_wait.before", accepted.barrierKey)
	readErr := make(chan error, 1)
	go func() {
		_, err := accepted.Read(make([]byte, 8))
		readErr <- err
	}()
	releaseFirst := testAwait(t, arrivals, "the read waiting with no deadline")

	held, releaseSet := testHoldClockWait(t, a.clock, testStreamDeadlineOffset)
	setErr := make(chan error, 1)
	go func() {
		setErr <- accepted.SetReadDeadline(a.clock.Now().Add(testStreamDeadlineOffset))
	}()
	// the set has woken the read's first wait and timed its own, which it has not set
	testAwait(t, held, "the deadline's wait timed")
	releaseFirst()
	releaseSecond := testAwait(t, arrivals, "the read waiting on its new deadline")
	a.clock.Advance(testStreamDeadlineOffset)
	releaseSet()
	if err := testAwait(t, setErr, "the set"); err != nil {
		t.Fatal(err)
	}
	releaseSecond()
	if err := testAwait(t, readErr, "the read past its deadline"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the read past its deadline: %v", err)
	}
}

// An acceptor's server may write as soon as its accept function has answered, while the StreamAccept is still on its
// way out: its bytes and its StreamClose wait for the accept to have gone. Sent ahead of it they reset the opener's
// stream with PROTOCOL, which a store's holder, the first to write on a hints stream, met now and then.
func TestStreamAcceptorsFirstBytesFollowItsAccept(t *testing.T) {
	_, a, b := newTestStreamSides(t, nil)
	sending := make(chan struct{}, 1)
	released := make(chan struct{})
	release := sync.OnceFunc(func() {
		close(released)
	})
	t.Cleanup(release)
	a.onSend = func(envelope *protocol.Envelope, destinationId connect.Id) {
		if protocol.MessageType(envelope.Type) == protocol.MessageType_STREAM_ACCEPT {
			sending <- struct{}{}
			<-released
		}
	}
	// what the write comes to first: its wait, or its end
	reached := make(chan string, 16)
	SetTestHooks(&TestHooks{
		Barrier: func(barrierName string, barrierKey string) {
			if barrierName == "stream.write_wait.before" {
				select {
				case reached <- "its wait":
				default:
				}
			}
		},
	})
	t.Cleanup(func() {
		SetTestHooks(nil)
	})
	incomings := testStreamAccepting(t, a, testStreamTarget)
	opens := make(chan *SubprotocolStream, 1)
	go func() {
		stream, err := b.subprotocol.OpenStream(t.Context(), Id(a.clientId), &StreamOpenRequest{Target: testStreamTarget})
		if err != nil {
			t.Error(err)
		}
		opens <- stream
	}()
	accepted := testAwait(t, incomings, "the open").Stream
	testAwait(t, sending, "the accept on its way")

	const first = "the acceptor's first bytes"
	closed := make(chan error, 1)
	go func() {
		_, err := accepted.Write([]byte(first))
		reached <- "its end"
		if err == nil {
			err = accepted.CloseWrite()
		}
		closed <- err
	}()
	if got := testAwait(t, reached, "the acceptor's write"); got != "its wait" {
		t.Errorf("the write came to %s with the accept not yet sent", got)
	}
	release()
	if err := testAwait(t, closed, "the write and the half-close"); err != nil {
		t.Fatal(err)
	}
	opened := testAwait(t, opens, "the opener's stream")
	if opened == nil {
		t.FailNow()
	}
	if got := string(testStreamReadFull(t, opened, len(first))); got != first {
		t.Errorf("read %q", got)
	}
	if n, err := opened.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Errorf("past the acceptor's close: %d B, %v", n, err)
	}
	sent := testSentTypes(a)
	acceptIndex := slices.Index(sent, protocol.MessageType_STREAM_ACCEPT)
	dataIndex := slices.Index(sent, protocol.MessageType_STREAM_DATA)
	closeIndex := slices.Index(sent, protocol.MessageType_STREAM_CLOSE)
	if acceptIndex < 0 || dataIndex < acceptIndex || closeIndex < dataIndex {
		t.Errorf("the acceptor sent %v", sent)
	}
}

// A read that finds nothing can still move the window on: credit a sibling held as the stream's last bytes were read has
// come back since. The peer is sent that window all the same. Kept back, it would come from no later read either, as the
// state gives each window once, and the peer's writer would wait for as long as the stream stood. The read is held at
// stream.read_wait.before, past its look at the stream and before a byte of the write that spends the window.
func TestStreamReadThatFindsNothingSendsTheWindowItMoved(t *testing.T) {
	settings := testStreamSettings()
	_, a, b := newTestStreamSides(t, func(adjusted *SidecarProtocolSettings) {
		adjusted.StreamInitialWindowByteCount = settings.StreamInitialWindowByteCount
		adjusted.StreamMinWindowByteCount = settings.StreamMinWindowByteCount
		adjusted.StreamMaxWindowByteCount = settings.StreamMaxWindowByteCount
		adjusted.StreamPeerCreditByteCount = settings.StreamPeerCreditByteCount
		adjusted.StreamProcessCreditByteCount = settings.StreamProcessCreditByteCount
	})
	opened, accepted := testStreamOpen(t, b, a, testStreamAccepting(t, a, testStreamTarget), nil)
	t.Cleanup(func() {
		opened.Close()
		accepted.Close()
	})
	credit := accepted.state.credit
	// the window the reader's side stands on, and the room it leaves the peer
	standing := func() (window int64, room int64) {
		accepted.stateLock.Lock()
		defer accepted.stateLock.Unlock()
		return accepted.state.window, int64(accepted.state.maxOffset - accepted.state.consumedOffset)
	}
	pass := func(n int64) {
		t.Helper()
		if _, err := opened.Write(testStreamBytes(int(n))); err != nil {
			t.Fatal(err)
		}
		testStreamReadFull(t, accepted, int(n))
	}
	maxWindow := settings.StreamMaxWindowByteCount
	window, room := standing()
	for rounds := 0; window != maxWindow; rounds += 1 {
		if rounds == 1000 {
			t.Fatalf("the window grew to %d", window)
		}
		pass(8000)
		window, room = standing()
	}
	// at half its window the reader asks for none; below it a sibling holds the credit of another, and the room left is
	// still too much for the smallest
	if maxWindow/2 < room {
		pass(room - maxWindow/2)
	}
	siblingByteCount := int64(0)
	for credit.commit(1) {
		siblingByteCount += 1
	}
	left := settings.StreamMinWindowByteCount * 3 / 4
	pass(maxWindow/2 - left)
	if window, room := standing(); window != maxWindow || room != left {
		t.Fatalf("beside the sibling the window is %d with room for %d, want %d and %d", window, room, maxWindow, left)
	}
	credit.release(siblingByteCount)

	arrivals := testHoldBarrierArrivals(t, "stream.read_wait.before", accepted.barrierKey)
	go accepted.Read(make([]byte, 1))
	testAwait(t, arrivals, "the read at its wait")
	written := make(chan testStreamWriteResult, 1)
	go func() {
		n, err := opened.Write(testStreamBytes(int(maxWindow / 2)))
		written <- testStreamWriteResult{n: n, err: err}
	}()
	if result := testAwait(t, written, "the write past the old window"); result.err != nil || result.n != int(maxWindow/2) {
		t.Fatalf("the write past the old window: %d B, %v", result.n, result.err)
	}
}
