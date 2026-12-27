//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// The paired wake on remote mail's route (mail_remote_wake.go's polls and woken rows; storage-mail-paired-wake), on
// mail_remote_test.go's pair: R's route marks each call of E's that it serves, so R's wake for new mail holds off while
// E's view is open, goes once E's calls stop, and is dropped when E's call after the mail read it; a call R refuses
// marks nothing. E's WakeRemote asks R's changes once, reading a move as the view's poll does, and answers
// MAIL_ON_RECEIVER once E is unpaired and EVS_HOLDER_OFFLINE while R is away. The wake's own rules are
// mail_remote_wake_test.go's.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// What R's wake sent: each send's sidecars and topic.
type mailRemoteWakeRouteSends struct {
	stateLock  sync.Mutex
	sidecarIds [][]Id
	topics     []string
}

// Captures the recipients and topic of a single batch.
func (self *mailRemoteWakeRouteSends) send(ctx context.Context, sidecarIds []Id, topic string, version uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sidecarIds = append(self.sidecarIds, slices.Clone(sidecarIds))
	self.topics = append(self.topics, topic)
	return nil
}

// Reads the immutable batches captured so far.
func (self *mailRemoteWakeRouteSends) list() ([][]Id, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sidecarIds), slices.Clone(self.topics)
}

// The pair, R's client holding a wake on clock whose one paired device is E, recording its sends.
func newMailRemoteWakeRoutePair(t *testing.T) (*mailRemoteTestPair, *MailRemoteWake, *testConfigClock, *mailRemoteWakeRouteSends) {
	t.Helper()
	pair := newMailRemoteTestPair(t)
	clock := newTestConfigClock()
	sends := &mailRemoteWakeRouteSends{}
	wake, err := NewMailRemoteWake(t.Context(), &MailRemoteWakeArgs{
		Peers:        func() []Id { return []Id{pair.paired.device} },
		Send:         sends.send,
		OwnSidecarId: pair.receiver.device,
		Clock:        clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	func() {
		client := pair.receiver.client
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.pairedWake = wake
	}()
	return pair, wake, clock, sends
}

// Waits until the wake's stats satisfy done, failing after 30 s, which no outcome depends on.
func mailRemoteWakeRouteAwait(t *testing.T, wake *MailRemoteWake, what string, done func(stats MailRemoteWakeStats) bool) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		stats, changed := wake.Stats()
		if done(stats) {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("no %s: %+v", what, stats)
		}
	}
}

// R's ingest files new mail in its mailbox, as the component's Message callback tells the wake, and waits for the
// pass it starts.
func mailRemoteWakeRouteFiled(t *testing.T, pair *mailRemoteTestPair, wake *MailRemoteWake) {
	t.Helper()
	stats, _ := wake.Stats()
	pair.receiver.client.notePairedMail()
	mailRemoteWakeRouteAwait(t, wake, "the filing's pass", func(next MailRemoteWakeStats) bool {
		return stats.PassCount < next.PassCount && stats.FiledCount < next.FiledCount
	})
}

// Wait for After to register the timer before advancing the clock, including when a send just finished.
func mailRemoteWakeRouteAdvance(t *testing.T, clock *testConfigClock, by time.Duration) {
	t.Helper()
	select {
	case wait := <-clock.armed:
		if wait != by {
			t.Fatalf("wait %s, want %s", wait, by)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no wait armed")
	}
	clock.Advance(by)
}

// Moves the clock and waits for the pass its timer starts.
func mailRemoteWakeRoutePassAfter(t *testing.T, wake *MailRemoteWake, clock *testConfigClock, by time.Duration) {
	t.Helper()
	stats, _ := wake.Stats()
	mailRemoteWakeRouteAdvance(t, clock, by)
	mailRemoteWakeRouteAwait(t, wake, "the timer's pass", func(next MailRemoteWakeStats) bool {
		return stats.PassCount < next.PassCount
	})
}

// Only a successful call can silence a wake for this device.
func TestMailRemoteWakeRouteMarksTheCallsItServes(t *testing.T) {
	ctx := context.Background()
	pair, wake, clock, sends := newMailRemoteWakeRoutePair(t)
	settings := DefaultMailRemoteWakeSettings()
	device := pair.paired.client
	request, err := mailRemoteJson(struct{}{})
	if err != nil {
		t.Fatal(err)
	}

	// a call R refuses marks nothing: E is woken at R's next mail at once, on R's mailbox topic
	pair.link.set(true, false)
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallUnread, request); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("an unpaired call: %v", err)
	}
	pair.link.set(true, true)
	mailRemoteWakeRouteFiled(t, pair, wake)
	sidecarIds, topics := sends.list()
	if len(sidecarIds) != 1 || !slices.Equal(sidecarIds[0], []Id{pair.paired.device}) || topics[0] != PushTopicEvs(pair.mailboxId) {
		t.Fatalf("after a refused call: %v %v", sidecarIds, topics)
	}

	// E's view is open: its call through R's route, past the interval, holds R's next wake until its calls stop
	clock.Advance(settings.Interval)
	if _, err := device.Unread(ctx); err != nil {
		t.Fatal(err)
	}
	mailRemoteWakeRouteFiled(t, pair, wake)
	if sidecarIds, _ := sends.list(); len(sidecarIds) != 1 {
		t.Fatalf("with E's view open: %v", sidecarIds)
	}
	if stats, _ := wake.Stats(); stats.PendingCount != 1 {
		t.Fatalf("with E's view open: %+v", stats)
	}
	mailRemoteWakeRoutePassAfter(t, wake, clock, settings.PollQuietInterval)
	if sidecarIds, _ := sends.list(); len(sidecarIds) != 2 || !slices.Equal(sidecarIds[1], []Id{pair.paired.device}) {
		t.Fatalf("once E's calls stopped: %v", sidecarIds)
	}

	// E's call after the mail read it: the wake is dropped
	clock.Advance(settings.Interval)
	if _, err := device.Unread(ctx); err != nil {
		t.Fatal(err)
	}
	mailRemoteWakeRouteFiled(t, pair, wake)
	if _, err := device.Unread(ctx); err != nil {
		t.Fatal(err)
	}
	mailRemoteWakeRoutePassAfter(t, wake, clock, settings.PollQuietInterval)
	stats, _ := wake.Stats()
	if sidecarIds, _ := sends.list(); len(sidecarIds) != 2 || stats.SeenCount != 1 || stats.PendingCount != 0 {
		t.Fatalf("after E read the mail: %v %+v", sidecarIds, stats)
	}
}

// Check the single change request, local short circuit and receiver refusals.
func TestMailRemoteWakeRemoteAsksTheReceiverOnce(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	changesCount := func() int {
		pair.link.stateLock.Lock()
		defer pair.link.stateLock.Unlock()
		count := 0
		for _, call := range pair.link.calls {
			if call == MailRemoteCallChanges {
				count += 1
			}
		}
		return count
	}

	// the first ask has nothing to compare
	read, err := device.WakeRemote(ctx)
	if err != nil || !read.Remote || read.Moved || changesCount() != 1 {
		t.Fatalf("the first ask: %+v %v, %d changes calls", read, err, changesCount())
	}
	// R's new mail moves its revision, which the next ask reads once
	pair.receiver.ingest.depositMessage(testMailIngestMessage("Second", "Your code is 105377."))
	pair.receiver.ingestAll(pair.mailboxId)
	if read, err := device.WakeRemote(ctx); err != nil || !read.Remote || !read.Moved {
		t.Fatalf("after R's new mail: %+v %v", read, err)
	}
	if read, err := device.WakeRemote(ctx); err != nil || read.Moved || changesCount() != 3 {
		t.Fatalf("with nothing new: %+v %v, %d changes calls", read, err, changesCount())
	}
	// R's own mail is local: nothing to ask
	if read, err := pair.receiver.client.WakeRemote(ctx); err != nil || read.Remote || read.Moved {
		t.Fatalf("the receiver's own: %+v %v", read, err)
	}
	// a push whose time is up before the app asks
	late, end := context.WithCancel(ctx)
	end()
	if read, err := device.WakeRemote(late); read != nil || !errors.Is(err, context.Canceled) || changesCount() != 3 {
		t.Fatalf("once the push's time was up: %+v %v, %d changes calls", read, err, changesCount())
	}
	// R away: offline, naming R
	pair.link.set(false, true)
	_, err = device.WakeRemote(ctx)
	if held, ok := EvsHolderOfflineOf(err); !ok || held.HolderId != pair.receiver.device {
		t.Fatalf("with R away: %v", err)
	}
	// E unpaired: the mail is on R
	pair.link.set(true, false)
	var onReceiver *MailOnReceiverError
	if _, err := device.WakeRemote(ctx); !errors.As(err, &onReceiver) {
		t.Fatalf("once unpaired: %v", err)
	}
}

// A refused request from an admitted peer does not show that its mail view read anything.
func TestMailRemoteWakeRefusedBodyDoesNotSuppressMail(t *testing.T) {
	pair, wake, _, sends := newMailRemoteWakeRoutePair(t)
	if _, err := mailRemoteTestPost(t.Context(), pair.handler, pair.peer, MailRemoteCallUnread, []byte("{")); err == nil {
		t.Fatal("an invalid request succeeded")
	}
	mailRemoteWakeRouteFiled(t, pair, wake)
	if ids, _ := sends.list(); len(ids) != 1 || !slices.Equal(ids[0], []Id{pair.paired.device}) {
		t.Fatalf("after an invalid request: %v", ids)
	}
}

// The storage batch checks the current pairing and view again, including after a failed call.
func TestMailRemoteWakeRechecksTheBatchAndRetry(t *testing.T) {
	clock := newTestConfigClock()
	settings := DefaultSidecarStorageSettings()
	unpaired, reading, sleeping := NewId(), NewId(), NewId()
	var peerLock sync.Mutex
	peers := []Id{unpaired, reading, sleeping}
	calls := make(chan []*SidecarHintItem, 2)
	store, err := NewStorageWake(t.Context(), &StorageWakeArgs{
		Clock:    clock,
		Settings: settings,
		Send: func(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
			select {
			case calls <- items:
				return nil, errors.New("retry")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	push := NewStorageWakePush(NewStorageHintRouter(clock, StorageHintRouterSettingsOf(settings)), store, settings)
	var wake *MailRemoteWake
	wake, err = NewMailRemoteWake(t.Context(), &MailRemoteWakeArgs{
		Clock: clock,
		Peers: func() []Id {
			peerLock.Lock()
			defer peerLock.Unlock()
			return slices.Clone(peers)
		},
		Send: func(ctx context.Context, ids []Id, topic string, version uint64) error {
			return push.hintPaired(ctx, ids, topic, version, wake.stillNeeded)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	wake.MailFiled(NewId())
	mailRemoteWakeRouteAwait(t, wake, "the batch", func(stats MailRemoteWakeStats) bool { return stats.WakeCount == 3 })
	peerLock.Lock()
	peers = []Id{reading, sleeping}
	peerLock.Unlock()
	wake.NotePoll(reading)
	mailRemoteWakeRouteAdvance(t, clock, settings.Hints.WakeBatchInterval)
	select {
	case items := <-calls:
		if len(items) != 1 || items[0].SidecarId != sleeping {
			t.Fatalf("first batch: %+v", items)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no first batch")
	}
	wake.NotePoll(sleeping)
	mailRemoteWakeRouteAdvance(t, clock, settings.Hints.WakeRetryInterval)
	timeout := time.After(30 * time.Second)
	for {
		stats, changed := store.Stats()
		if stats.SkippedCount == 3 && stats.FailedCount == 1 && stats.PendingCount == 0 {
			return
		}
		select {
		case items := <-calls:
			t.Fatalf("sent after the poll: %+v", items)
		case <-changed:
		case <-timeout:
			t.Fatalf("retry did not finish: %+v", stats)
		}
	}
}

// A successful poll covers only what was filed before the read began.
func TestMailRemoteWakePollInFlightDoesNotCoverNewMail(t *testing.T) {
	pair, wake, clock, sends := newMailRemoteWakeRoutePair(t)
	device := pair.paired.device
	wake.NotePoll(device)
	finish := wake.beginPoll(device)
	mailRemoteWakeRouteFiled(t, pair, wake)
	finish()
	mailRemoteWakeRoutePassAfter(t, wake, clock, DefaultMailRemoteWakeSettings().PollQuietInterval)
	if ids, _ := sends.list(); len(ids) != 1 || !slices.Equal(ids[0], []Id{device}) {
		t.Fatalf("new mail during a read: %v", ids)
	}
}

// A successful call after an offline read can restore the online state before an app
// examines it. The daemon's unread reply records the origin of this particular count.
func TestMailRemoteWakeUnreadFreshnessSurvivesReconnect(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	ctx := t.Context()
	first, err := device.Unread(ctx)
	if err != nil || first.Inboxes != 1 {
		t.Fatalf("live count: %+v, %v", first, err)
	}
	pair.link.set(false, true)
	cached, err := device.Unread(ctx)
	if err != nil || cached.Inboxes != 1 {
		t.Fatalf("cached count: %+v, %v", cached, err)
	}
	pair.link.set(true, true)
	if _, err := device.WakeRemote(ctx); err != nil {
		t.Fatal(err)
	}
	place, err := device.Place(ctx)
	if err != nil || !place.Online {
		t.Fatalf("after reconnect: %+v, %v", place, err)
	}
	for _, count := range []struct {
		unread *MailInboxUnread
		fresh  bool
	}{
		{unread: cached, fresh: false},
		{unread: first, fresh: true},
	} {
		encoded, err := json.Marshal(count.unread)
		var reply struct {
			Fresh *bool `json:"fresh"`
		}
		if err != nil || json.Unmarshal(encoded, &reply) != nil || reply.Fresh == nil || *reply.Fresh != count.fresh {
			t.Errorf("want fresh %t in the daemon reply: %s, %v", count.fresh, encoded, err)
		}
	}
	// This is a local read decision. The receiver's wire reply is unchanged.
	reply, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallUnread, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Close()
	var fields map[string]json.RawMessage
	if json.Unmarshal(reply.Json, &fields) != nil || fields["fresh"] != nil {
		t.Fatalf("unexpected paired reply: %s", reply.Json)
	}
}
