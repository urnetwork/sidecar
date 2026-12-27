//go:build !sidecar_http && !js

// GkmHints taking the batches a resident's publisher sends (§6.8), the composed path of
// gkm_hint_intake_bodyless_test.go's rows: hints written as gkm writes them, on T2's FakeRedis, are read and coalesced
// by pushservice's own publisher, whose frames the test decodes as the client's dispatcher does and hands the
// client's push feed, which the intake subscribes to as it does a Subprotocol (push_state_export_test.go's bridge).
// The publisher sends a hint a later one of its batch repeats as its seq alone (QD-1397), which the feed counts,
// asking for no versions, and tells the intake nothing of, so a group's commit repeat and a per-client work hint's
// repeat each wake their handler once, at the later copy, with no resync: before, the publisher sent such a hint
// without its bytes, keeping its topic, version and kind, and a per-client one cost the holder a full gkm resync,
// since nothing told it from a hint past TopicHintBodyCount (question gkm-hint-intake-bodyless-superseded-mark). A
// work hint past the bound still goes without its bytes and still costs that resync, the one way left to recover
// it. Fake clocks throughout; a real-time timer here only fails a test that would otherwise hang.

package sidecar_test

import (
	"context"
	"encoding/hex"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/pushservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long a test waits for the publisher or the intake before it fails. Real time, only ever a failure's bound.
var testGkmBodylessTimeout = sidecar.ScaledForTest(30 * time.Second)

// A resident's publisher for one client on T2's FakeRedis and a fake clock, started and past its first reset, its
// send decoding each frame as the client's dispatcher reads it and taking its pool buffer, as a resident does once
// its client has the frame.
type testGkmBodylessPublisher struct {
	t         *testing.T
	clock     *sidecartest.FakeClock
	settings  *pushservice.SidecarPublisherSettings
	writer    *pushservice.HintWriter
	clientId  connect.Id
	publisher *pushservice.SidecarPublisher
	resets    chan *protocol.PushReset
	hints     chan *protocol.PushHint
}

// settings nil takes the defaults. Returns once the publisher waits out the window before the read that follows its
// reset, so every hint written then goes in that read's batch.
func newTestGkmBodylessPublisher(t *testing.T, settings *pushservice.SidecarPublisherSettings) *testGkmBodylessPublisher {
	t.Helper()
	if settings == nil {
		settings = pushservice.DefaultSidecarPublisherSettings()
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fakeRedis := sidecartest.NewFakeRedis(t.Context(), clock, sidecartest.NewFaultQueue(), nil, nil)
	t.Cleanup(fakeRedis.Close)
	sidecartest.RegisterPushScripts(fakeRedis)
	writer, err := pushservice.NewHintWriter(fakeRedis, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := pushservice.NewSidecarPublisher(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	// registered after Redis's, so it runs first
	t.Cleanup(publisher.Close)
	self := &testGkmBodylessPublisher{
		t:         t,
		clock:     clock,
		settings:  settings,
		writer:    writer,
		clientId:  connect.NewId(),
		publisher: publisher,
		resets:    make(chan *protocol.PushReset, 16),
		hints:     make(chan *protocol.PushHint, 1024),
	}
	publisher.Start(t.Context(), &pushservice.PublisherEnv{
		ClientId:  self.clientId,
		NetworkId: connect.NewId(),
		Send:      self.send,
		Redis:     fakeRedis,
	})
	// the reset of an empty ver, then the window
	for complete := false; !complete; {
		select {
		case reset := <-self.resets:
			complete = reset.Complete
		case <-time.After(testGkmBodylessTimeout):
			t.Fatal("the publisher sent no reset")
		}
	}
	at := clock.Now().Add(settings.HintCoalesceTimeout)
	guard := time.After(testGkmBodylessTimeout)
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return self
		}
		select {
		case <-added:
		case <-guard:
			t.Fatalf("no window at %s: %v", at, pending)
		}
	}
}

// The resident's send. Runs on the publisher's goroutine, so a frame no client reads fails the test without stopping
// it there.
func (self *testGkmBodylessPublisher) send(frame *connectprotocol.Frame, ack connect.AckFunction) bool {
	func() {
		wrapper := &connectprotocol.SubprotocolMessage{}
		envelope := &protocol.Envelope{}
		if frame.MessageType != connectprotocol.MessageType_Subprotocol || proto.Unmarshal(frame.MessageBytes, wrapper) != nil ||
			wrapper.SubprotocolId != sidecar.SubprotocolId || proto.Unmarshal(wrapper.MessageBytes, envelope) != nil {
			self.t.Errorf("the resident got a frame no client reads")
			return
		}
		switch protocol.MessageType(envelope.Type) {
		case protocol.MessageType_PUSH_RESET:
			reset := &protocol.PushReset{}
			if err := proto.Unmarshal(envelope.Body, reset); err != nil {
				self.t.Errorf("a reset that does not decode: %v", err)
				return
			}
			self.resets <- reset
		case protocol.MessageType_PUSH_HINT:
			hint := &protocol.PushHint{}
			if err := proto.Unmarshal(envelope.Body, hint); err != nil {
				self.t.Errorf("a hint that does not decode: %v", err)
				return
			}
			self.hints <- hint
		default:
			self.t.Errorf("an envelope of type %#x", envelope.Type)
		}
	}()
	if pooled, _ := connect.MessagePoolCheck(frame.MessageBytes); pooled {
		connect.MessagePoolReturn(frame.MessageBytes)
	}
	return true
}

// Writes hints as their owners do, then ends the window, so the publisher's read takes them as one batch, and
// answers what it sent of them, in seq order.
func (self *testGkmBodylessPublisher) batch(hints ...*sidecar.ClientHint) []*protocol.PushHint {
	self.t.Helper()
	for _, hint := range hints {
		if _, err := self.writer.HintClient(self.t.Context(), self.clientId, hint); err != nil {
			self.t.Fatal(err)
		}
	}
	self.clock.Advance(self.settings.HintCoalesceTimeout)
	sent := []*protocol.PushHint{}
	for range hints {
		select {
		case hint := <-self.hints:
			sent = append(sent, hint)
		case <-time.After(testGkmBodylessTimeout):
			self.t.Fatalf("the publisher sent %d of the batch's %d hints", len(sent), len(hints))
		}
	}
	for index, hint := range sent {
		if hint.Seq != uint64(index+1) {
			self.t.Errorf("hint %d has seq %d", index, hint.Seq)
		}
	}
	return sent
}

// A work hint on the per-client gkm topic as gkm writes one (gkmservice/hints.go): its kind, group and recipient in
// the bytes, versioned by gkm's clock in µs, which the hint script raises past the stored value.
func (self *testGkmBodylessPublisher) workHint(kind protocol.GkmHintKind, groupId sidecar.Id, recipient string) *sidecar.ClientHint {
	self.t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.GkmHint{Kind: kind, GroupId: groupId.Bytes(), Recipient: []byte(recipient)})
	if err != nil {
		self.t.Fatal(err)
	}
	return &sidecar.ClientHint{Topic: sidecar.PushTopicGkm, Version: uint64(self.clock.Now().UnixMicro()), Kind: uint32(protocol.MessageType_GKM_HINT), Body: body}
}

// A late ask's recipient, s:<sidecar_id> in hex, as its wrap path writes it.
func testGkmBodylessRecipient() string {
	return "s:" + hex.EncodeToString(sidecar.NewId().Bytes())
}

// A commit hint on gkm:<group_id> as gkm writes one in v0: the group and the kind in the bytes, the same for every
// commit of the group, and the generation as the version.
func testGkmBodylessCommit(t *testing.T, groupId sidecar.Id, generation uint64) *sidecar.ClientHint {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.GkmHint{GroupId: groupId.Bytes(), Kind: protocol.GkmHintKind_GKM_HINT_COMMIT})
	if err != nil {
		t.Fatal(err)
	}
	return &sidecar.ClientHint{Topic: sidecar.PushTopicGkmGroup(groupId), Version: generation, Kind: uint32(protocol.MessageType_GKM_HINT), Body: body}
}

// What the publisher counted, once it has stopped.
func (self *testGkmBodylessPublisher) closedStats() pushservice.SidecarPublisherStats {
	self.publisher.Close()
	return self.publisher.Stats()
}

// Fails unless hint went without its bytes and kept the rest, as one past TopicHintBodyCount does: a per-client one's
// notice then names nothing but its topic.
func expectGkmBodylessHint(t *testing.T, hint *protocol.PushHint, topic string) {
	t.Helper()
	if hint.Topic != topic || hint.Version == 0 || hint.Kind != uint32(protocol.MessageType_GKM_HINT) || len(hint.Hint) != 0 {
		t.Fatalf("the hint %v, want one of %s without its bytes", hint, topic)
	}
}

// Fails unless hint went as its seq alone, as a superseded one does (QD-1397).
func expectGkmSeqAloneHint(t *testing.T, hint *protocol.PushHint) {
	t.Helper()
	if want := (&protocol.PushHint{Seq: hint.Seq}); !proto.Equal(hint, want) {
		t.Fatalf("the hint %v, want %v", hint, want)
	}
}

// A GkmHints intake on a clock that never moves, so no hourly resync runs, subscribed to a client's push feed, whose
// handlers record the wakes they take and whose resyncs it counts.
type testGkmBodylessIntake struct {
	hints *sidecar.GkmHints
	feed  *sidecar.PushTestFeed

	stateLock   sync.Mutex
	wakes       []*sidecar.GkmHintWake
	resyncCount int
}

func newTestGkmBodylessIntake(t *testing.T) *testGkmBodylessIntake {
	t.Helper()
	feed := sidecar.NewPushTestFeed(t)
	hints, err := sidecar.NewGkmHints(t.Context(), &sidecar.GkmHintsArgs{Subscribe: feed.Subscribe, Clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hints.Close)
	self := &testGkmBodylessIntake{hints: hints, feed: feed}
	for _, kind := range []protocol.GkmHintKind{protocol.GkmHintKind_GKM_HINT_COMMIT, protocol.GkmHintKind_GKM_HINT_WRAP_PENDING} {
		hints.SetHandler(kind, self.record)
	}
	hints.AddResync(func(ctx context.Context) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.resyncCount += 1
	})
	return self
}

// The handler of every kind: it keeps the wake.
func (self *testGkmBodylessIntake) record(ctx context.Context, wake *sidecar.GkmHintWake) {
	wakeCopy := *wake
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wakes = append(self.wakes, &wakeCopy)
}

// Hands a batch's hints to the client's push feed, which tells the intake of each hint that raises its topic, while
// the intake is held inside a pending wake, so it takes the batch in one pass as it would one the push
// delivers at once; fails if a hint sent the client to versions, as one whose seq did not follow would; then lets
// the intake go, waits for that pass and answers what it woke and how often it resynced.
func (self *testGkmBodylessIntake) take(t *testing.T, sent []*protocol.PushHint) (wakes []*sidecar.GkmHintWake, resyncCount int) {
	t.Helper()
	entered := make(chan int, 1)
	release := make(chan struct{})
	self.hints.SetHandler(protocol.GkmHintKind_GKM_HINT_PENDING, func(ctx context.Context, wake *sidecar.GkmHintWake) {
		// the pass running this is not counted yet: once it ends, the next takes the batch
		passCount, _ := self.hints.Passes()
		entered <- passCount
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	body, err := proto.Marshal(&protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_PENDING})
	if err != nil {
		t.Fatal(err)
	}
	self.hints.Receive(sidecar.PushNotice{Topic: sidecar.PushTopicGkm, Version: 1, Kind: uint32(protocol.MessageType_GKM_HINT), Hint: body})
	var heldPassCount int
	select {
	case heldPassCount = <-entered:
	case <-time.After(testGkmBodylessTimeout):
		t.Fatal("the intake never took the holding wake")
	}
	// the batch's own pending hints are kept as every other wake
	self.hints.SetHandler(protocol.GkmHintKind_GKM_HINT_PENDING, self.record)
	for _, hint := range sent {
		self.feed.ApplyHint(hint)
	}
	if askCount := self.feed.RefetchAskCount(); askCount != 0 {
		t.Errorf("the batch sent the client to versions %d times", askCount)
	}
	close(release)
	guard := time.After(testGkmBodylessTimeout)
	for {
		passCount, changed := self.hints.Passes()
		if heldPassCount+1 < passCount {
			break
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatal("the intake's pass never finished")
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.wakes), self.resyncCount
}

// Fails unless wake is kind's for groupId, a commit's at generation and a work hint's for recipient.
func expectGkmBodylessWake(t *testing.T, wake *sidecar.GkmHintWake, kind protocol.GkmHintKind, groupId sidecar.Id, generation uint64, recipient string) {
	t.Helper()
	if wake.Kind != kind || wake.GroupId == nil || *wake.GroupId != groupId || wake.Generation != generation || wake.Recipient != recipient {
		t.Errorf("the wake %+v, want %s for %s at %d for %q", wake, kind, groupId, generation, recipient)
	}
}

// A group's two commits in one window with another group's between them, each on its gkm:<group_id>: the publisher
// supersedes the first, whose bytes the third repeats, sending it as its seq alone, and the intake takes the batch
// with no resync, waking each group's commit handler once, the first group's at its later generation. Before
// gkm-hint-intake-bodyless, the superseded notice, then sent without its bytes, failed the group topic's form and
// resynced every repo the device holds.
func TestGkmHintsTakeAPublishersGroupRepeatWithNoResync(t *testing.T) {
	publisher := newTestGkmBodylessPublisher(t, nil)
	groupId, otherGroupId := sidecar.NewId(), sidecar.NewId()
	sent := publisher.batch(
		testGkmBodylessCommit(t, groupId, 5),
		testGkmBodylessCommit(t, otherGroupId, 3),
		testGkmBodylessCommit(t, groupId, 6),
	)
	expectGkmSeqAloneHint(t, sent[0])
	if len(sent[1].Hint) == 0 || len(sent[2].Hint) == 0 {
		t.Fatalf("hints %v and %v went without their bytes", sent[1], sent[2])
	}

	wakes, resyncCount := newTestGkmBodylessIntake(t).take(t, sent)
	if resyncCount != 0 {
		t.Errorf("the batch took %d resyncs, want none", resyncCount)
	}
	if len(wakes) != 2 {
		t.Fatalf("%d wakes, want 2", len(wakes))
	}
	expectGkmBodylessWake(t, wakes[0], protocol.GkmHintKind_GKM_HINT_COMMIT, otherGroupId, 3, "")
	expectGkmBodylessWake(t, wakes[1], protocol.GkmHintKind_GKM_HINT_COMMIT, groupId, 6, "")
	if stats := publisher.closedStats(); stats.HintCount != 3 || stats.CoalescedCount != 1 || stats.BodyBoundCount != 0 {
		t.Errorf("stats %+v", stats)
	}
}

// Three distinct work hints for one client in one window under a TopicHintBodyCount of two: the publisher sends the
// oldest, a late ask's, without its bytes, and the intake resyncs, the one way left to recover that ask's delivery,
// while the two hints with their bytes wake their handlers.
func TestGkmHintsResyncForAPublishersWorkHintPastTheBound(t *testing.T) {
	settings := pushservice.DefaultSidecarPublisherSettings()
	settings.TopicHintBodyCount = 2
	publisher := newTestGkmBodylessPublisher(t, settings)
	groupIds := []sidecar.Id{sidecar.NewId(), sidecar.NewId(), sidecar.NewId()}
	recipient := testGkmBodylessRecipient()
	sent := publisher.batch(
		publisher.workHint(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupIds[0], recipient),
		publisher.workHint(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupIds[1], recipient),
		publisher.workHint(protocol.GkmHintKind_GKM_HINT_PENDING, groupIds[2], ""),
	)
	expectGkmBodylessHint(t, sent[0], sidecar.PushTopicGkm)
	if len(sent[1].Hint) == 0 || len(sent[2].Hint) == 0 {
		t.Fatalf("hints %v and %v went without their bytes", sent[1], sent[2])
	}

	wakes, resyncCount := newTestGkmBodylessIntake(t).take(t, sent)
	if resyncCount != 1 {
		t.Errorf("the batch took %d resyncs, want 1", resyncCount)
	}
	if len(wakes) != 2 {
		t.Fatalf("%d wakes, want 2", len(wakes))
	}
	expectGkmBodylessWake(t, wakes[0], protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupIds[1], 0, recipient)
	expectGkmBodylessWake(t, wakes[1], protocol.GkmHintKind_GKM_HINT_PENDING, groupIds[2], 0, "")
	if stats := publisher.closedStats(); stats.HintCount != 3 || stats.CoalescedCount != 1 || stats.BodyBoundCount != 1 {
		t.Errorf("stats %+v", stats)
	}
}

// A late ask's wrap-pending hint repeated in one window, another ask's between them: the publisher sends the first
// copy as its seq alone (QD-1397), the third carrying the bytes, and the intake takes the batch with no resync, the
// later copy waking the ask's delivery. While the publisher sent the first copy without its bytes, keeping its
// topic, version and kind, the notice was the one a hint past the bound sends, and the holder resynced its whole gkm
// state for a repeat (question gkm-hint-intake-bodyless-superseded-mark).
func TestGkmHintsTakeAPublishersWorkHintRepeatWithNoResync(t *testing.T) {
	publisher := newTestGkmBodylessPublisher(t, nil)
	groupId, otherGroupId := sidecar.NewId(), sidecar.NewId()
	recipient := testGkmBodylessRecipient()
	sent := publisher.batch(
		publisher.workHint(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupId, recipient),
		publisher.workHint(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, otherGroupId, recipient),
		publisher.workHint(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupId, recipient),
	)
	expectGkmSeqAloneHint(t, sent[0])
	if len(sent[1].Hint) == 0 || len(sent[2].Hint) == 0 {
		t.Fatalf("hints %v and %v went without their bytes", sent[1], sent[2])
	}

	wakes, resyncCount := newTestGkmBodylessIntake(t).take(t, sent)
	if resyncCount != 0 {
		t.Errorf("the batch took %d resyncs, want none", resyncCount)
	}
	if len(wakes) != 2 {
		t.Fatalf("%d wakes, want 2", len(wakes))
	}
	expectGkmBodylessWake(t, wakes[0], protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, otherGroupId, 0, recipient)
	expectGkmBodylessWake(t, wakes[1], protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupId, 0, recipient)
	if stats := publisher.closedStats(); stats.HintCount != 3 || stats.CoalescedCount != 1 || stats.BodyBoundCount != 0 {
		t.Errorf("stats %+v", stats)
	}
}
