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

func (self *mailRemoteWakeRouteSends) send(ctx context.Context, sidecarIds []Id, topic string, version uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sidecarIds = append(self.sidecarIds, slices.Clone(sidecarIds))
	self.topics = append(self.topics, topic)
	return nil
}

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

// Moves the clock by by and waits for the pass its timer starts.
func mailRemoteWakeRoutePassAfter(t *testing.T, wake *MailRemoteWake, clock *testConfigClock, by time.Duration) {
	t.Helper()
	stats, _ := wake.Stats()
	clock.Advance(by)
	mailRemoteWakeRouteAwait(t, wake, "the timer's pass", func(next MailRemoteWakeStats) bool {
		return stats.PassCount < next.PassCount
	})
}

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
