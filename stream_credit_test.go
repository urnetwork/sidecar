// §6.7's credit: BUSY when a peer's credit is short with a healthy sibling stream still running, the
// opener's local refusal, a window given again whatever a sibling holds, an edge's budget growing with its
// streams, the process's cap, the window's maximum as a share of the peer's credit, and the smaller windows
// above half of GOMEMLIMIT.

package sidecar

import (
	"errors"
	"math"
	"runtime/debug"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStreamBusyWhenCreditIsShortWithAHealthySibling(t *testing.T) {
	settings := testStreamSettings()
	// room for one stream's minimum window and a second's initial window, not its minimum
	settings.StreamPeerCreditByteCount = settings.StreamMinWindowByteCount + settings.StreamInitialWindowByteCount
	acceptorCredit := newTestStreamCredit(settings, false)
	open := func(streamId uint64) (*streamState, *streamState) {
		opener, window, err := newStreamOpener(streamId, newTestStreamCredit(settings, false), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		acceptor, frames := newStreamAcceptor(streamId, acceptorCredit, &protocol.StreamOpen{Window: window})
		if frames.reject != nil {
			t.Fatalf("stream %d refused at the open", streamId)
		}
		return opener, acceptor
	}
	healthyOpener, healthy := open(2)
	frames, err := healthy.accept()
	if err != nil {
		t.Fatal(err)
	}
	testStreamDeliver(t, healthyOpener, frames)

	busyOpener, busy := open(4)
	frames, err = busy.accept()
	rejectErr := &streamRejectError{}
	if frames.reject == nil || readStreamRejectCode(frames.reject.GetCode()) != protocol.StreamRejectCode_SR_BUSY || !errors.As(err, &rejectErr) {
		t.Fatalf("second accept %+v: %v", frames, err)
	}
	testStreamDeliver(t, busyOpener, frames)
	if busy.credit.committed() != settings.StreamMinWindowByteCount {
		t.Fatalf("the refused stream kept credit: %d held", busy.credit.committed())
	}
	// the sibling still moves its bytes and windows
	for range 20 {
		testStreamSend(t, healthyOpener, healthy, testStreamBytes(8000))
		if got := testStreamDrain(t, healthy, healthyOpener); len(got) != 8000 {
			t.Fatalf("the sibling read %d", len(got))
		}
	}
	// and once it ends, a new stream gets its window
	testStreamDeliver(t, healthyOpener, healthy.reset(protocol.StreamResetCode_RST_CANCELLED))
	_, again := open(6)
	if frames, err := again.accept(); err != nil || frames.accept == nil {
		t.Fatalf("after the sibling ended: %+v, %v", frames, err)
	}
}

// A sibling that takes every byte of credit a stream's reader gave back leaves the stream the window it started on: its
// peer, which spent the last one, always gets another, and once the sibling lets go the window grows again. A window
// withheld here would come from nothing later, and the peer's writer would wait for as long as the stream stood.
func TestStreamWindowIsGivenAgainWhateverASiblingHolds(t *testing.T) {
	settings := testStreamSettings()
	pair := newTestOpenStreamPair(t, settings)
	credit := pair.acceptor.credit
	minWindow := int(settings.StreamMinWindowByteCount)
	// the peer spends its window, and the reader takes less than half of it, which asks for no new one
	testStreamSend(t, pair.opener, pair.acceptor, testStreamBytes(minWindow))
	if frames, n, err := pair.acceptor.read(make([]byte, minWindow/4)); err != nil || n != minWindow/4 || frames.window != nil {
		t.Fatalf("read %d, window %v: %v", n, frames.window, err)
	}
	const step = 1024
	siblingByteCount := int64(0)
	for credit.commit(step) {
		siblingByteCount += step
	}
	if got := testStreamDrain(t, pair.acceptor, pair.opener); len(got) != minWindow-minWindow/4 {
		t.Fatalf("read %d of the rest", len(got))
	}
	for round := range 20 {
		frames, n, err := pair.opener.write(testStreamBytes(minWindow / 2))
		if err != nil || n != minWindow/2 {
			t.Fatalf("round %d: the peer may send %d of its next %d B beside a sibling that holds the credit: %v", round, n, minWindow/2, err)
		}
		testStreamDeliver(t, pair.acceptor, frames)
		if got := testStreamDrain(t, pair.acceptor, pair.opener); len(got) != n {
			t.Fatalf("round %d: read %d of %d", round, len(got), n)
		}
	}
	if held := credit.committed() - siblingByteCount; held < settings.StreamMinWindowByteCount {
		t.Errorf("the stream holds %d B, less than the window it started on", held)
	}

	credit.release(siblingByteCount)
	for range 40 {
		testStreamSend(t, pair.opener, pair.acceptor, testStreamBytes(8000))
		testStreamDrain(t, pair.acceptor, pair.opener)
	}
	if pair.acceptor.window != settings.StreamMaxWindowByteCount {
		t.Errorf("with the credit back the window is %d, not %d", pair.acceptor.window, settings.StreamMaxWindowByteCount)
	}
	testStreamDeliver(t, pair.opener, pair.acceptor.reset(protocol.StreamResetCode_RST_CANCELLED))
	if credit.committed() != 0 {
		t.Errorf("%d B committed once the stream ended", credit.committed())
	}
}

// The same where the stream's window had grown first: its reader takes all of it at once beside a sibling that holds
// every other byte, so neither twice that window nor that window again has its credit. The peer still gets the window
// the stream started on.
func TestStreamGrownWindowFallsBackToTheOneItStartedOn(t *testing.T) {
	settings := testStreamSettings()
	pair := newTestOpenStreamPair(t, settings)
	credit := pair.acceptor.credit
	for range 40 {
		testStreamSend(t, pair.opener, pair.acceptor, testStreamBytes(8000))
		testStreamDrain(t, pair.acceptor, pair.opener)
	}
	if pair.acceptor.window != settings.StreamMaxWindowByteCount {
		t.Fatalf("the window grew to %d", pair.acceptor.window)
	}
	// the peer spends that window, and the reader takes it down to its half, which asks for no new one
	spent, half := int(pair.acceptor.maxOffset-pair.acceptor.consumedOffset), int(settings.StreamMaxWindowByteCount/2)
	testStreamSend(t, pair.opener, pair.acceptor, testStreamBytes(spent))
	if frames, n, err := pair.acceptor.read(make([]byte, spent-half)); err != nil || n != spent-half || frames.window != nil {
		t.Fatalf("read %d, window %v: %v", n, frames.window, err)
	}
	for credit.commit(1) {
	}
	frames, n, err := pair.acceptor.read(make([]byte, half))
	if err != nil || n != half {
		t.Fatalf("read %d of the rest: %v", n, err)
	}
	if frames.window == nil || frames.window.GetMaxOffset() != frames.window.GetConsumedOffset()+uint64(settings.StreamMinWindowByteCount) {
		t.Fatalf("a peer that spent its window beside a sibling that holds the credit is given %+v", frames.window)
	}
}

func TestStreamOpenerFailsLocallyWithoutCredit(t *testing.T) {
	settings := testStreamSettings()
	settings.StreamPeerCreditByteCount = settings.StreamMinWindowByteCount
	credit := newTestStreamCredit(settings, false)
	if _, _, err := newStreamOpener(2, credit, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newStreamOpener(4, credit, 0, 0); !errors.Is(err, errStreamCreditExhausted) {
		t.Fatalf("err %v", err)
	}
	if credit.committed() != settings.StreamMinWindowByteCount || credit.streamCount != 1 {
		t.Fatalf("committed %d over %d streams", credit.committed(), credit.streamCount)
	}
	if code, ok := envelopeErrorCode(errStreamCreditExhausted); ok {
		t.Fatalf("the refusal maps to %s here, which the wire layer answers locally", code)
	}
}

// An edge's peer budget grows with its streams, so one slow visitor holding its window cannot stall the
// rest; only the process's credit bounds it.
func TestStreamEdgeBudgetGrowsWithItsStreams(t *testing.T) {
	settings := testStreamSettings()
	settings.StreamPeerCreditByteCount = 2 * settings.StreamMinWindowByteCount
	streamCount := 3 * int(settings.StreamPeerCreditByteCount/settings.StreamMinWindowByteCount)

	edge := newTestStreamCredit(settings, true)
	member := newTestStreamCredit(settings, false)
	edgeOpened, memberOpened := 0, 0
	for streamId := range streamCount {
		edgeStream, _ := newStreamAcceptor(uint64(2*streamId+1), edge, &protocol.StreamOpen{Window: 1 << 16})
		if _, err := edgeStream.accept(); err == nil {
			edgeOpened += 1
		}
		memberStream, _ := newStreamAcceptor(uint64(2*streamId+1), member, &protocol.StreamOpen{Window: 1 << 16})
		if _, err := memberStream.accept(); err == nil {
			memberOpened += 1
		}
	}
	if edgeOpened != streamCount {
		t.Errorf("the edge opened %d of %d", edgeOpened, streamCount)
	}
	if memberOpened != int(settings.StreamPeerCreditByteCount/settings.StreamMinWindowByteCount) {
		t.Errorf("a member opened %d", memberOpened)
	}

	// the process's credit still bounds an edge
	settings = testStreamSettings()
	settings.StreamProcessCreditByteCount = 4 * settings.StreamMinWindowByteCount
	budget := NewSubprotocolBudget(settings, 64*1024*1024)
	bounded := newStreamCredit(settings, budget, true, func() bool { return false })
	opened := 0
	for streamId := range 10 {
		stream, _ := newStreamAcceptor(uint64(2*streamId+1), bounded, &protocol.StreamOpen{Window: 1 << 16})
		if _, err := stream.accept(); err == nil {
			opened += 1
		}
	}
	if opened != 4 || budget.currentUsage().creditByteCount != settings.StreamProcessCreditByteCount {
		t.Errorf("opened %d within the process's credit, %d held", opened, budget.currentUsage().creditByteCount)
	}
}

func TestStreamMaxWindowIsAShareOfThePeersCredit(t *testing.T) {
	settings := testStreamSettings()
	settings.StreamPeerCreditByteCount = 512 * 1024
	if got := newTestStreamCredit(settings, false).maxWindowByteCount(); got != 64*1024 {
		t.Errorf("an eighth of 512 KiB: %d", got)
	}
	settings.StreamPeerCreditByteCount = 8 * 1024 * 1024
	if got := newTestStreamCredit(settings, false).maxWindowByteCount(); got != settings.StreamMaxWindowByteCount {
		t.Errorf("past the maximum: %d", got)
	}
	settings.StreamPeerCreditByteCount = 64 * 1024
	if got := newTestStreamCredit(settings, false).maxWindowByteCount(); got != settings.StreamMinWindowByteCount {
		t.Errorf("below the minimum: %d", got)
	}
}

func TestStreamWindowsAreSmallerUnderMemoryPressure(t *testing.T) {
	settings := testStreamSettings()
	pressed := newStreamCredit(settings, NewSubprotocolBudget(settings, 64*1024*1024), false, func() bool { return true })
	_, window, err := newStreamOpener(2, pressed, 0, 0)
	if err != nil || window != uint32(settings.StreamPressureMinWindowByteCount) {
		t.Fatalf("window %d: %v", window, err)
	}
	acceptor, _ := newStreamAcceptor(3, pressed, &protocol.StreamOpen{Window: 1 << 16})
	if frames, err := acceptor.accept(); err != nil || frames.accept.GetWindow() != uint32(settings.StreamPressureMinWindowByteCount) {
		t.Fatalf("accept %+v: %v", frames, err)
	}
}

func TestStreamMemoryPressureReadsGomemlimit(t *testing.T) {
	previous := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(previous)
	if streamMemoryPressure() {
		t.Error("pressure with no limit")
	}
	// a limit any test process passes half of
	debug.SetMemoryLimit(1024 * 1024)
	pressed := streamMemoryPressure()
	debug.SetMemoryLimit(math.MaxInt64)
	if !pressed {
		t.Error("no pressure above half of the limit")
	}
}

func TestStreamCreditNeverGoesNegative(t *testing.T) {
	settings := testStreamSettings()
	credit := newTestStreamCredit(settings, false)
	if !credit.commit(1000) {
		t.Fatal("commit")
	}
	credit.release(5000)
	if credit.committed() != 0 || credit.budget.currentUsage().creditByteCount != 0 {
		t.Fatalf("committed %d, budget %d", credit.committed(), credit.budget.currentUsage().creditByteCount)
	}
	credit.closeStream()
	if credit.streamCount != 0 {
		t.Fatal("stream count below zero")
	}
}
