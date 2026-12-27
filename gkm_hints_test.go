// The GkmHint intake (KEYS-M2-18): a hint is a wake, coalesced, and a lost one is recovered at the resync, on a
// clock the test moves and handlers it holds, so nothing here sleeps.

package sidecar

import (
	"context"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A GkmHint notice on a topic.
func gkmTestNotice(t *testing.T, topic string, version uint64, hint *protocol.GkmHint) PushNotice {
	t.Helper()
	body, err := proto.Marshal(hint)
	if err != nil {
		t.Fatal(err)
	}
	return PushNotice{Topic: topic, Version: version, Kind: uint32(protocol.MessageType_GKM_HINT), Hint: body}
}

// Waits until the intake has finished more than after passes.
func awaitGkmHintPasses(t *testing.T, hints *GkmHints, after int) {
	t.Helper()
	for {
		count, changed := hints.Passes()
		if after < count {
			return
		}
		<-changed
	}
}

// A handler that records its wakes and, while held, blocks the intake inside the first one.
type gkmTestHandler struct {
	stateLock sync.Mutex
	wakes     []*GkmHintWake
	entered   chan struct{}
	release   chan struct{}
	holdFirst bool
}

func newGkmTestHandler(holdFirst bool) *gkmTestHandler {
	return &gkmTestHandler{entered: make(chan struct{}, 16), release: make(chan struct{}), holdFirst: holdFirst}
}

func (self *gkmTestHandler) handle(ctx context.Context, wake *GkmHintWake) {
	wakeCopy := *wake
	first := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		first = len(self.wakes) == 0
		self.wakes = append(self.wakes, &wakeCopy)
	}()
	self.entered <- struct{}{}
	if first && self.holdFirst {
		<-self.release
	}
}

func (self *gkmTestHandler) taken() []*GkmHintWake {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*GkmHintWake(nil), self.wakes...)
}

// While a handler is held, each group gets one wake, at its newest generation even when an older one arrives last.
func TestGkmHintsCoalesceABurstIntoOneWake(t *testing.T) {
	clock := newGkmTestClock()
	hints, err := NewGkmHints(context.Background(), &GkmHintsArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	handler := newGkmTestHandler(true)
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_COMMIT, handler.handle)
	groupId, otherGroupId := NewId(), NewId()
	commit := func(groupId Id, generation uint64) PushNotice {
		return gkmTestNotice(t, PushTopicGkmGroup(groupId), generation, &protocol.GkmHint{
			GroupId: groupId.Bytes(), Kind: protocol.GkmHintKind_GKM_HINT_COMMIT,
		})
	}
	hints.Receive(commit(groupId, 1))
	<-handler.entered
	generation := uint64(1<<32 + 7)
	hints.Receive(commit(groupId, generation-1))
	hints.Receive(commit(otherGroupId, 2))
	hints.Receive(commit(groupId, generation))
	hints.Receive(commit(otherGroupId, 5))
	hints.Receive(commit(groupId, generation-2))
	hints.Receive(commit(otherGroupId, 3))
	close(handler.release)
	<-handler.entered
	<-handler.entered
	wakes := handler.taken()
	if len(wakes) != 3 {
		t.Fatalf("%d wakes, want 3", len(wakes))
	}
	if *wakes[1].GroupId != groupId || wakes[1].Generation != generation {
		t.Errorf("the coalesced wake %+v", wakes[1])
	}
	if *wakes[2].GroupId != otherGroupId || wakes[2].Generation != 5 {
		t.Errorf("the other group's coalesced wake %+v", wakes[2])
	}
}

// A hint lost on its way is recovered at the next resync, every ResyncInterval; a resync notice, a hint that does not
// decode and a kind its topic does not carry each come to the resync too.
func TestGkmHintsLostHintRecoveredAtResync(t *testing.T) {
	clock := newGkmTestClock()
	settings := DefaultGkmSettings()
	hints, err := NewGkmHints(context.Background(), &GkmHintsArgs{Clock: clock, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	resyncs := make(chan struct{}, 16)
	hints.AddResync(func(ctx context.Context) { resyncs <- struct{}{} })
	handler := newGkmTestHandler(false)
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_PENDING, handler.handle)

	// the pending hint never arrives: an hour on, the resync refetches what it would have said
	awaitGkmHintPasses(t, hints, 0)
	<-clock.armed
	clock.Advance(settings.ResyncInterval)
	<-resyncs
	if len(handler.taken()) != 0 {
		t.Error("a handler ran for a hint that never came")
	}
	// a reset's resync notice
	hints.Receive(PushNotice{Topic: PushTopicGkm, Resync: true})
	<-resyncs
	// a hint whose bytes do not decode is a lost hint
	hints.Receive(PushNotice{Topic: PushTopicGkm, Kind: uint32(protocol.MessageType_GKM_HINT), Hint: []byte{0xff, 0xff}})
	<-resyncs
	// a commit on the per-client topic is no hint that topic carries
	hints.Receive(gkmTestNotice(t, PushTopicGkm, 1, &protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_COMMIT}))
	<-resyncs
	// and a pending hint that does come wakes its handler
	groupId := NewId()
	hints.Receive(gkmTestNotice(t, PushTopicGkm, 2, &protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_PENDING, GroupId: groupId.Bytes()}))
	<-handler.entered
	if wakes := handler.taken(); len(wakes) != 1 || *wakes[0].GroupId != groupId {
		t.Errorf("the pending wake %+v", wakes)
	}
}

// Past HintPendingCount waiting wakes a new one is dropped and a resync asked for instead, so memory stays bounded
// and nothing is lost.
func TestGkmHintsPastTheBoundDropAndResync(t *testing.T) {
	clock := newGkmTestClock()
	settings := DefaultGkmSettings()
	settings.HintPendingCount = 2
	hints, err := NewGkmHints(context.Background(), &GkmHintsArgs{Clock: clock, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	resyncs := make(chan struct{}, 16)
	hints.AddResync(func(ctx context.Context) { resyncs <- struct{}{} })
	handler := newGkmTestHandler(true)
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, handler.handle)
	ask := func(groupId Id) PushNotice {
		return gkmTestNotice(t, PushTopicGkm, 1, &protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, GroupId: groupId.Bytes()})
	}
	hints.Receive(ask(NewId()))
	<-handler.entered
	for i := 0; i < 3; i += 1 {
		hints.Receive(ask(NewId()))
	}
	if dropped := hints.DroppedCount(); dropped != 1 {
		t.Errorf("%d dropped, want 1", dropped)
	}
	close(handler.release)
	<-handler.entered
	<-handler.entered
	<-resyncs
}

// The intake subscribes to the gkm topic and the gkm: family through the feed it is given, and the feed's notices
// reach it.
func TestGkmHintsSubscribeToBothTopics(t *testing.T) {
	topicCallbacks := map[string]PushNoticeFunction{}
	subscribe := func(topic string, callback PushNoticeFunction) (func(), error) {
		topicCallbacks[topic] = callback
		return func() { delete(topicCallbacks, topic) }, nil
	}
	hints, err := NewGkmHints(context.Background(), &GkmHintsArgs{Subscribe: subscribe, Clock: newGkmTestClock()})
	if err != nil {
		t.Fatal(err)
	}
	handler := newGkmTestHandler(false)
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_PENDING, handler.handle)
	if topicCallbacks[PushTopicGkm] == nil || topicCallbacks[PushTopicGkmGroupPrefix] == nil {
		t.Fatalf("subscribed to %v", topicCallbacks)
	}
	topicCallbacks[PushTopicGkm](gkmTestNotice(t, PushTopicGkm, 3, &protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_PENDING}))
	<-handler.entered
	hints.Close()
	if len(topicCallbacks) != 0 {
		t.Error("Close left a subscription")
	}
}
