//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

// A holder's wakes through POST /sidecar/hint (D-PROTO-24, FS-129's phone clause): a subscriber whose stream to the
// holder is closed, its app asleep, is asked for by sidecar id with the content-free evs hint, the newest version per
// (repo, target), while a subscriber with an open stream and every other topic are not; a 429 waits its
// retry_after_ms and any other failed call the retry interval, the items put back; an item api refuses and a call it
// will never take are dropped; a call carries at most 64 items; a client is asked for after the router has forgotten
// it; the holder's own sidecar is never asked for; and the wakes and the clients kept are bounded. On a fake clock,
// never a sleep.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One scripted answer of api's.
type storageWakeTestAnswer func(items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error)

// api's side: records each call and answers it with the next scripted answer, 200 for every item after them.
type storageWakeTestApi struct {
	stateLock sync.Mutex
	calls     [][]*sidecar.SidecarHintItem
	answers   []storageWakeTestAnswer
}

func (self *storageWakeTestApi) send(ctx context.Context, items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, items)
	if 0 < len(self.answers) {
		answer := self.answers[0]
		self.answers = self.answers[1:]
		return answer(items)
	}
	return storageWakeTestStatuses(items, nil), nil
}

func (self *storageWakeTestApi) call(t *testing.T, index int) []*sidecar.SidecarHintItem {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.calls) <= index {
		t.Fatalf("%d calls", len(self.calls))
	}
	return self.calls[index]
}

func (self *storageWakeTestApi) callCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.calls)
}

// 200 for each item, but status for the sidecars refused names.
func storageWakeTestStatuses(items []*sidecar.SidecarHintItem, refused map[sidecar.Id]int) []*sidecar.SidecarHintItemResult {
	results := make([]*sidecar.SidecarHintItemResult, len(items))
	for i, item := range items {
		status := http.StatusOK
		if refusedStatus, ok := refused[item.SidecarId]; ok {
			status = refusedStatus
		}
		results[i] = &sidecar.SidecarHintItemResult{Status: status}
	}
	return results
}

// An answer refusing the whole call.
func storageWakeTestRefusal(status int, retryAfterMs uint32) storageWakeTestAnswer {
	return func(items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
		return nil, &sidecar.SidecarApiError{Route: "POST /sidecar/hint", Status: status, RetryAfterMs: retryAfterMs}
	}
}

// Waits until the wake's stats satisfy done, failing after 30 s, which no outcome depends on.
func storageWakeTestAwait(t *testing.T, wake *sidecar.StorageWake, what string, done func(stats sidecar.StorageWakeStats) bool) {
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

// Waits until the wake's one timer is pending, and answers how far ahead it is.
func storageWakeTestTimer(t *testing.T, clock *sidecartest.FakeClock) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatalf("no timer: %v", err)
	}
	return clock.PendingTimers()[0].Sub(clock.Now())
}

// What one test runs on: a holder's router, its wake sending to api, and the Push its engines take.
type storageWakeTestWorld struct {
	clock  *sidecartest.FakeClock
	router *sidecar.StorageHintRouter
	wake   *sidecar.StorageWake
	push   *sidecar.StorageWakePush
}

func storageWakeTestNew(t *testing.T, api *storageWakeTestApi, update func(hints *sidecar.SidecarStorageHintsSettings)) *storageWakeTestWorld {
	t.Helper()
	settings := sidecar.DefaultSidecarStorageSettings()
	if update != nil {
		update(settings.Hints)
	}
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := sidecar.NewStorageHintRouter(clock, sidecar.StorageHintRouterSettingsOf(settings))
	wake, err := sidecar.NewStorageWake(t.Context(), &sidecar.StorageWakeArgs{Send: api.send, Settings: settings, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	return &storageWakeTestWorld{
		clock:  clock,
		router: router,
		wake:   wake,
		push:   sidecar.NewStorageWakePush(router, wake, settings),
	}
}

// The batch goes: its interval passes, and the wake's count calls answered.
func (self *storageWakeTestWorld) sendBatch(t *testing.T, callCount uint64) {
	t.Helper()
	if wait := storageWakeTestTimer(t, self.clock); wait != time.Second {
		t.Fatalf("the batch waits %s", wait)
	}
	self.clock.Advance(time.Second)
	storageWakeTestAwait(t, self.wake, "the call", func(stats sidecar.StorageWakeStats) bool { return stats.CallCount == callCount })
}

// A peer whose stream opened and closed: its app asleep.
func (self *storageWakeTestWorld) asleep(t *testing.T, open func(peer *sidecar.StoragePeer) (*sidecar.StorageHintStream, error), networkId sidecar.Id) *sidecar.StoragePeer {
	t.Helper()
	peer := storageTestAdmittedPeer(networkId)
	stream, err := open(peer)
	if err != nil {
		t.Fatal(err)
	}
	stream.Close()
	return peer
}

func storageWakeTestClients(peers ...*sidecar.StoragePeer) []connect.Id {
	clientIds := make([]connect.Id, len(peers))
	for i, peer := range peers {
		clientIds[i] = connect.Id(peer.ClientId)
	}
	return clientIds
}

func TestStorageWakeNeedsItsSend(t *testing.T) {
	if _, err := sidecar.NewStorageWake(t.Context(), nil); err == nil {
		t.Error("a wake with no args")
	}
	if _, err := sidecar.NewStorageWake(t.Context(), &sidecar.StorageWakeArgs{}); err == nil {
		t.Error("a wake with no Send")
	}
}

// FS-129's phone clause, the holder's half: a phone whose app sleeps, its stream closed and its lease live (evs hints
// it), is asked for through api by its sidecar id with the newest version of the repo, no hint bytes; a desktop with
// its stream open hears the hint on the stream alone; team and gkm never go to api.
func TestStorageWakeSleepingPhoneIsAskedForByItsSidecar(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	networkId := sidecar.NewId()
	phone := world.asleep(t, world.push.OpenStream, networkId)
	desktop := storageTestAdmittedPeer(networkId)
	if _, err := world.push.OpenStream(desktop); err != nil {
		t.Fatal(err)
	}

	repo := sidecar.NewId()
	topic := sidecar.PushTopicEvs(repo)
	clientIds := storageWakeTestClients(phone, desktop)
	for _, version := range []uint64{3, 5, 4} {
		if err := world.push.Hint(context.Background(), clientIds, storageTestHint(topic, version, "delta")); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.push.Hint(context.Background(), clientIds, storageTestHint(sidecar.PushTopicGkm, 9, "")); err != nil {
		t.Fatal(err)
	}
	if err := world.push.HintSidecars(context.Background(), []connect.Id{connect.Id(phone.SidecarId)}, storageTestHint(sidecar.PushTopicTeam, 2, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	items := api.call(t, 0)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	want := sidecar.SidecarHintItem{SidecarId: phone.SidecarId, Topic: topic, Version: "5", Kind: "EVS_HEAD_CHANGED"}
	if *items[0] != want {
		t.Fatalf("item %+v, want %+v", items[0], want)
	}
	if !sidecar.ValidSidecarHintItem(items[0]) {
		t.Fatal("an item the route does not take")
	}
	if stats := world.router.Stats(); stats.HintCount != 9 {
		t.Errorf("the router took %d hints of 9", stats.HintCount)
	}

	// the woken phone reopens its stream: no more wakes while it is open
	if _, err := world.push.OpenStream(phone); err != nil {
		t.Fatal(err)
	}
	if err := world.push.Hint(context.Background(), clientIds, storageTestHint(topic, 6, "")); err != nil {
		t.Fatal(err)
	}
	if stats, _ := world.wake.Stats(); stats.PendingCount != 0 || stats.ItemCount != 1 {
		t.Fatalf("an open stream was woken: %+v", stats)
	}
}

// A phone the system suspends closes nothing: the hint its standing stream took goes to api once the stream is lost, and
// an older one, one of a stream that closed, and one a new stream carries go nowhere.
func TestStorageWakeAsksForWhatALostStreamTook(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	networkId := sidecar.NewId()
	leased := func(context.Context, sidecar.Id, sidecar.Id) bool { return true }
	open := func(peer *sidecar.StoragePeer) *sidecar.StorageHintStream {
		t.Helper()
		stream, err := world.push.OpenStream(peer)
		if err != nil {
			t.Fatal(err)
		}
		return stream
	}
	hint := func(peer *sidecar.StoragePeer, topic string, version uint64) {
		t.Helper()
		if err := world.push.HintEvs(t.Context(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(topic, version, ""),
			map[sidecar.Id]sidecar.Id{peer.ClientId: peer.SidecarId}, leased); err != nil {
			t.Fatal(err)
		}
	}
	phone, closed, back := storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId)
	phoneStream, closedStream, backStream := open(phone), open(closed), open(back)
	old, topic := sidecar.PushTopicEvs(sidecar.NewId()), sidecar.PushTopicEvs(sidecar.NewId())
	hint(phone, old, 3)
	world.clock.Advance(2 * time.Minute)
	for _, peer := range []*sidecar.StoragePeer{phone, closed, back} {
		hint(peer, topic, 4)
		hint(peer, topic, 5)
	}
	if stats, _ := world.wake.Stats(); stats.PendingCount != 0 {
		t.Fatalf("an open stream was woken: %+v", stats)
	}
	world.clock.Advance(45 * time.Second)
	open(back)
	backStream.Lose()
	closedStream.Close()
	phoneStream.Lose()
	world.sendBatch(t, 1)
	want := sidecar.SidecarHintItem{SidecarId: phone.SidecarId, Topic: topic, Version: "5", Kind: "EVS_HEAD_CHANGED"}
	if items := api.call(t, 0); len(items) != 1 || *items[0] != want {
		t.Fatalf("api was asked for %+v, want %+v", items, want)
	}
}

// The store's service tells a stream its device closed from one that failed under it, whose last hint goes to api.
func TestStorageServiceWakesForAStreamThatFailed(t *testing.T) {
	for _, closed := range []bool{true, false} {
		api := &storageWakeTestApi{}
		world := storageWakeTestNew(t, api, nil)
		served := newStorageServiceTestWorld()
		service := served.open(t, &storageServiceTestEngines{})
		push := sidecar.NewStorageWakePush(service.Push(), world.wake, nil)
		peer := served.ownPeer()
		client, server := net.Pipe()
		defer client.Close()
		done := make(chan error, 1)
		go func() { done <- service.ServeStream(t.Context(), server, peer) }()
		header := sidecar.StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HINTS)
		if _, err := client.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		reader := sidecar.NewStorageHintReader(client, 64*1024)
		next := func() *sidecar.StorageHintFrame {
			t.Helper()
			frame, err := reader.Next()
			if err != nil {
				t.Fatal(err)
			}
			return frame
		}
		for !next().Reset.GetComplete() {
		}
		topic := sidecar.PushTopicEvs(sidecar.NewId())
		if err := push.HintEvs(t.Context(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(topic, 7, ""),
			map[sidecar.Id]sidecar.Id{peer.ClientId: peer.SidecarId}, func(context.Context, sidecar.Id, sidecar.Id) bool { return true }); err != nil {
			t.Fatal(err)
		}
		served.clock.Advance(sidecar.DefaultSidecarStorageSettings().Hints.CoalesceInterval)
		if frame := next(); frame.Hint.GetTopic() != topic {
			t.Fatalf("the stream carries %+v", frame)
		}
		if closed {
			client.Close()
		} else {
			// as the socket's end does once the peer was silent too long
			server.Close()
		}
		if err := <-done; err == nil {
			t.Fatal("the stream ended without an error")
		}
		if stats, _ := world.wake.Stats(); (stats.PendingCount == 0) != closed {
			t.Errorf("a stream its device closed (%t) left %d wakes waiting", closed, stats.PendingCount)
		}
	}
}

// A 429 puts the call's items back and waits its retry_after_ms, the next call carrying the newest version; an item
// api refuses alone is dropped.
func TestStorageWakeWaitsRetryAfterOnRateLimit(t *testing.T) {
	refusedSidecarId := sidecar.NewId()
	api := &storageWakeTestApi{
		answers: []storageWakeTestAnswer{
			storageWakeTestRefusal(http.StatusTooManyRequests, 7000),
			func(items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
				return storageWakeTestStatuses(items, map[sidecar.Id]int{refusedSidecarId: http.StatusForbidden}), nil
			},
		},
	}
	world := storageWakeTestNew(t, api, nil)
	phoneSidecarId := sidecar.NewId()
	topic := sidecar.PushTopicEvs(sidecar.NewId())
	world.wake.Wake(phoneSidecarId, topic, 10)
	world.wake.Wake(refusedSidecarId, topic, 10)
	storageWakeTestTimer(t, world.clock)
	world.clock.Advance(time.Second)
	storageWakeTestAwait(t, world.wake, "the 429", func(stats sidecar.StorageWakeStats) bool { return stats.RateLimitedCount == 1 })
	// a newer push while it waits
	world.wake.Wake(phoneSidecarId, topic, 11)
	if wait := storageWakeTestTimer(t, world.clock); wait != 7*time.Second {
		t.Fatalf("waits %s after the 429", wait)
	}
	if api.callCount() != 1 {
		t.Fatal("called again before retry_after_ms")
	}
	world.clock.Advance(7 * time.Second)
	storageWakeTestAwait(t, world.wake, "the second call", func(stats sidecar.StorageWakeStats) bool { return stats.CallCount == 1 })
	items := api.call(t, 1)
	if len(items) != 2 || items[0].SidecarId != phoneSidecarId || items[0].Version != "11" || items[1].SidecarId != refusedSidecarId {
		t.Fatalf("second call %+v", items)
	}
	stats, _ := world.wake.Stats()
	if stats.ItemCount != 1 || stats.RefusedItemCount != 1 || stats.PendingCount != 0 || stats.DroppedCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// Reconnects and expired leases are dropped from a batch and from a retried call. A reconnect's reset covers the
// pending hint even if the stream closes again before the send.
func TestStorageWakeRevalidatesBatchedAndRetriedEvsHints(t *testing.T) {
	for _, test := range []struct {
		name       string
		retry      bool
		all        bool
		resetFails bool
	}{
		{name: "batch"},
		{name: "retry", retry: true},
		{name: "all expired", all: true},
		{name: "incomplete reset", resetFails: true},
	} {
		func(t *testing.T) {
			api := &storageWakeTestApi{}
			if test.retry {
				api.answers = []storageWakeTestAnswer{storageWakeTestRefusal(http.StatusTooManyRequests, 7000)}
			}
			world := storageWakeTestNew(t, api, nil)
			networkId := sidecar.NewId()
			reconnected := world.asleep(t, world.push.OpenStream, networkId)
			expiring := world.asleep(t, world.push.OpenStream, networkId)
			stillAsleep := world.asleep(t, world.push.OpenStream, networkId)
			expiresAt := world.clock.Now().Add(time.Second)
			if test.retry {
				expiresAt = expiresAt.Add(time.Second)
			}
			leases := map[sidecar.Id]sidecar.Id{
				reconnected.ClientId: reconnected.SidecarId,
				expiring.ClientId:    expiring.SidecarId,
				stillAsleep.ClientId: stillAsleep.SidecarId,
			}
			hint := storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), 4, "delta")
			hasLiveLease := func(_ context.Context, clientId sidecar.Id, sidecarId sidecar.Id) bool {
				if leases[clientId] != sidecarId {
					return false
				}
				if clientId == expiring.ClientId || test.all {
					return world.clock.Now().Before(expiresAt)
				}
				return true
			}
			clients := storageWakeTestClients(reconnected, expiring, stillAsleep)
			if err := world.push.HintEvs(t.Context(), clients, hint, leases, hasLiveLease); err != nil {
				t.Fatal(err)
			}
			wait := storageWakeTestTimer(t, world.clock)
			callIndex := 0
			if test.retry {
				world.clock.Advance(wait)
				storageWakeTestAwait(t, world.wake, "the first refusal", func(stats sidecar.StorageWakeStats) bool {
					return stats.RateLimitedCount == 1
				})
				if items := api.call(t, 0); len(items) != 3 {
					t.Fatalf("first call carries %d items, want 3", len(items))
				}
				wait = storageWakeTestTimer(t, world.clock)
				callIndex = 1
			}

			stream, err := world.router.OpenStream(reconnected)
			if err != nil {
				t.Fatal(err)
			}
			if !test.resetFails {
				frame, err := stream.Next(t.Context())
				if err != nil || frame == nil || !frame.Reset.GetComplete() {
					stream.Close()
					t.Fatalf("reconnect reset: %+v, %v", frame, err)
				}
			}
			stream.Close()
			world.clock.Advance(wait)
			if test.all {
				storageWakeTestAwait(t, world.wake, "discarded batch", func(stats sidecar.StorageWakeStats) bool {
					return stats.SkippedCount == 3
				})
				if count := api.callCount(); count != 0 {
					t.Fatalf("%d API calls for an ineligible batch", count)
				}
				return
			}
			eligible := []sidecar.Id{stillAsleep.SidecarId}
			if test.resetFails {
				eligible = append([]sidecar.Id{reconnected.SidecarId}, eligible...)
			}
			storageWakeTestAwait(t, world.wake, "eligible wakes", func(stats sidecar.StorageWakeStats) bool {
				return stats.CallCount == 1 && stats.SkippedCount == uint64(3-len(eligible)) &&
					stats.ItemCount == uint64(len(eligible))
			})
			for i, item := range api.call(t, callIndex) {
				if item.SidecarId != eligible[i] {
					t.Fatalf("item %d is for %v, want %v", i, item.SidecarId, eligible[i])
				}
			}
		}(t)
	}
}

// Forgetting an idle router row is not evidence of a reconnect since the wake was queued.
func TestStorageWakeRetainsALiveLeaseAfterRouterEviction(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, func(hints *sidecar.SidecarStorageHintsSettings) {
		hints.ClientIdleLifetime = 100 * time.Millisecond
	})
	peer := storageTestAdmittedPeer(sidecar.NewId())
	stream, err := world.push.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := stream.Next(t.Context())
	stream.Close()
	if err != nil || frame == nil || !frame.Reset.GetComplete() {
		t.Fatalf("initial reset: %+v, %v", frame, err)
	}
	hint := storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), 4, "delta")
	hasLiveLease := func(_ context.Context, clientId sidecar.Id, sidecarId sidecar.Id) bool {
		return clientId == peer.ClientId && sidecarId == peer.SidecarId
	}
	origins := map[sidecar.Id]sidecar.Id{peer.ClientId: peer.SidecarId}
	if err := world.push.HintEvs(t.Context(), storageWakeTestClients(peer), hint, origins, hasLiveLease); err != nil {
		t.Fatal(err)
	}
	wait := storageWakeTestTimer(t, world.clock)
	world.clock.Advance(wait / 2)
	if err := world.router.Hint(t.Context(), nil, storageTestHint(sidecar.PushTopicGkm, 1, "")); err != nil {
		t.Fatal(err)
	}
	if stats := world.router.Stats(); stats.ForgottenCount != 1 {
		t.Fatalf("router did not evict the subscriber: %+v", stats)
	}
	world.clock.Advance(wait / 2)
	storageWakeTestAwait(t, world.wake, "the live lease's wake", func(stats sidecar.StorageWakeStats) bool {
		return stats.ItemCount == 1
	})
}

// Both caches can forget an idle subscriber before a new commit. The authoritative lease still names its sidecar.
func TestStorageWakeUsesTheLeaseOriginAfterBothCachesForgetTheClient(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, func(hints *sidecar.SidecarStorageHintsSettings) {
		hints.WakeTargetMaxCount = 1
	})
	networkId := sidecar.NewId()
	peer := world.asleep(t, world.push.OpenStream, networkId)
	world.asleep(t, world.push.OpenStream, networkId)
	world.routerForgets(t, 2)
	origins := map[sidecar.Id]sidecar.Id{peer.ClientId: peer.SidecarId}
	hasLiveLease := func(_ context.Context, clientId sidecar.Id, sidecarId sidecar.Id) bool {
		return origins[clientId] == sidecarId
	}
	hint := storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), 4, "delta")
	if err := world.push.HintEvs(t.Context(), storageWakeTestClients(peer), hint, origins, hasLiveLease); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	items := api.call(t, 0)
	if len(items) != 1 || items[0].SidecarId != peer.SidecarId {
		t.Fatalf("the forgotten subscriber's wake: %+v", items)
	}
}

// A 429 that names no wait waits the rate limit interval; a call that fails any other way waits the retry interval,
// or the wait api named, and goes again with its items; a call api will never take is dropped.
func TestStorageWakeFailedCallsWaitAndGoAgain(t *testing.T) {
	api := &storageWakeTestApi{
		answers: []storageWakeTestAnswer{
			storageWakeTestRefusal(http.StatusTooManyRequests, 0),
			func(items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
				return nil, errors.New("synthetic transport failure")
			},
			storageWakeTestRefusal(http.StatusServiceUnavailable, 90000),
			func(items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
				// an answer of another length is a failed call too
				return []*sidecar.SidecarHintItemResult{}, nil
			},
			storageWakeTestRefusal(http.StatusForbidden, 0),
		},
	}
	world := storageWakeTestNew(t, api, nil)
	sidecarId := sidecar.NewId()
	topic := sidecar.PushTopicEvs(sidecar.NewId())
	world.wake.Wake(sidecarId, topic, 1)
	storageWakeTestTimer(t, world.clock)
	world.clock.Advance(time.Second)
	for i, want := range []time.Duration{time.Second, 30 * time.Second, 90 * time.Second, 30 * time.Second} {
		storageWakeTestAwait(t, world.wake, "failed call "+strconv.Itoa(i), func(stats sidecar.StorageWakeStats) bool {
			return int(stats.RateLimitedCount+stats.FailedCount) == i+1
		})
		if wait := storageWakeTestTimer(t, world.clock); wait != want {
			t.Fatalf("waits %s after failed call %d, want %s", wait, i, want)
		}
		if stats, _ := world.wake.Stats(); stats.PendingCount != 1 || stats.DroppedCount != 0 {
			t.Fatalf("after failed call %d: %+v", i, stats)
		}
		world.clock.Advance(want)
	}
	storageWakeTestAwait(t, world.wake, "the dropped call", func(stats sidecar.StorageWakeStats) bool { return stats.DroppedCount == 1 })
	stats, _ := world.wake.Stats()
	if stats.RateLimitedCount != 1 || stats.FailedCount != 4 || stats.PendingCount != 0 || stats.CallCount != 0 || api.callCount() != 5 {
		t.Fatalf("stats %+v after %d calls", stats, api.callCount())
	}
	// the wake goes on: the next one is its own batch
	world.wake.Wake(sidecarId, topic, 2)
	world.sendBatch(t, 1)
	if items := api.call(t, 5); len(items) != 1 || items[0].Version != "2" {
		t.Fatalf("the call after the drop: %+v", items)
	}
}

// A call carries at most 64 items; the rest of the batch go in the next, at once.
func TestStorageWakeBatchesAtMostSixtyFourItems(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	for i := range 100 {
		world.wake.Wake(sidecar.NewId(), sidecar.PushTopicEvs(sidecar.NewId()), uint64(i+1))
	}
	world.sendBatch(t, 2)
	if first, second := api.call(t, 0), api.call(t, 1); len(first) != 64 || len(second) != 36 || first[0].Version != "1" || second[0].Version != strconv.Itoa(65) {
		t.Fatalf("calls of %d and %d", len(first), len(second))
	}
	if stats, _ := world.wake.Stats(); stats.ItemCount != 100 || stats.PendingCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// WakeItemMaxCount sets a call's items, never past the route's 64.
func TestStorageWakeItemCountIsASetting(t *testing.T) {
	for _, test := range []struct {
		itemMaxCount int
		want         int
	}{{itemMaxCount: 10, want: 10}, {itemMaxCount: 1000, want: sidecar.SidecarHintMaxItemCount}} {
		api := &storageWakeTestApi{}
		world := storageWakeTestNew(t, api, func(hints *sidecar.SidecarStorageHintsSettings) { hints.WakeItemMaxCount = test.itemMaxCount })
		for range 70 {
			world.wake.Wake(sidecar.NewId(), sidecar.PushTopicEvs(sidecar.NewId()), 1)
		}
		world.sendBatch(t, uint64((70+test.want-1)/test.want))
		if first := api.call(t, 0); len(first) != test.want {
			t.Errorf("a call of %d items with WakeItemMaxCount %d", len(first), test.itemMaxCount)
		}
	}
}

// At most WakePendingMaxCount wakes wait: a new one past it is dropped and counted, while one that waits still takes
// its newer version.
func TestStorageWakeKeepsABoundedCount(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, func(hints *sidecar.SidecarStorageHintsSettings) { hints.WakePendingMaxCount = 2 })
	topic := sidecar.PushTopicEvs(sidecar.NewId())
	first, second, third := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	world.wake.Wake(first, topic, 1)
	world.wake.Wake(second, topic, 1)
	world.wake.Wake(third, topic, 1)
	world.wake.Wake(first, topic, 7)
	// one sidecar's other repo is another wake
	world.wake.Wake(first, sidecar.PushTopicEvs(sidecar.NewId()), 1)
	if stats, _ := world.wake.Stats(); stats.PendingCount != 2 || stats.DroppedCount != 2 {
		t.Fatalf("stats %+v", stats)
	}
	world.sendBatch(t, 1)
	items := api.call(t, 0)
	if len(items) != 2 || items[0].SidecarId != first || items[0].Version != "7" || items[1].SidecarId != second {
		t.Fatalf("items %+v", items)
	}
}

// What POST /sidecar/hint does not take never waits: another topic, the zero sidecar and version 0.
func TestStorageWakeIgnoresWhatTheRouteRefuses(t *testing.T) {
	world := storageWakeTestNew(t, &storageWakeTestApi{}, nil)
	repo := sidecar.NewId()
	world.wake.Wake(sidecar.NewId(), sidecar.PushTopicGkm, 1)
	world.wake.Wake(sidecar.NewId(), sidecar.PushTopicGkmGroup(repo), 1)
	world.wake.Wake(sidecar.NewId(), sidecar.PushTopicTeam, 1)
	world.wake.Wake(sidecar.NewId(), "evs:"+sidecar.EvsKeyId(repo), 1)
	world.wake.Wake(sidecar.NewId(), sidecar.PushTopicEvs(sidecar.Id{}), 1)
	world.wake.Wake(sidecar.Id{}, sidecar.PushTopicEvs(repo), 1)
	world.wake.Wake(sidecar.NewId(), sidecar.PushTopicEvs(repo), 0)
	if stats, _ := world.wake.Stats(); stats.PendingCount != 0 || stats.DroppedCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// The holder's own sidecar is never asked for: it serves its own store in process, and api learns nothing of a commit
// only the holder hears. Its id is read at each wake, so a holder identified after its store opened is excluded too.
func TestStorageWakeNeverAsksForTheHoldersOwnSidecar(t *testing.T) {
	api := &storageWakeTestApi{}
	own, other := sidecar.NewId(), sidecar.NewId()
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	// the holder has no identity at its first wake, and has one from the second
	var identified atomic.Bool
	ownSidecarId := func() sidecar.Id {
		if identified.Load() {
			return own
		}
		return sidecar.Id{}
	}
	wake, err := sidecar.NewStorageWake(t.Context(), &sidecar.StorageWakeArgs{Send: api.send, Clock: clock, OwnSidecarId: ownSidecarId})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	topic := sidecar.PushTopicEvs(sidecar.NewId())
	// the zero id it answers before then excludes no one, the zero sidecar being no target at all
	wake.Wake(sidecar.Id{}, topic, 1)
	identified.Store(true)
	wake.Wake(own, topic, 1)
	if stats, _ := wake.Stats(); stats.PendingCount != 0 || stats.DroppedCount != 0 {
		t.Fatalf("the holder's own sidecar waits: %+v", stats)
	}
	wake.Wake(other, topic, 1)
	wake.Wake(own, topic, 2)
	storageWakeTestTimer(t, clock)
	clock.Advance(time.Second)
	storageWakeTestAwait(t, wake, "the call", func(stats sidecar.StorageWakeStats) bool { return stats.CallCount == 1 })
	if items := api.call(t, 0); len(items) != 1 || items[0].SidecarId != other {
		t.Fatalf("items %+v", items)
	}
}

// A closed wake takes nothing and its Close returns.
func TestStorageWakeClosedTakesNothing(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	world.wake.Close()
	world.wake.Wake(sidecar.NewId(), sidecar.PushTopicEvs(sidecar.NewId()), 1)
	if stats, _ := world.wake.Stats(); stats.PendingCount != 0 || api.callCount() != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// The router forgets each client with no stream whose life is over, as it does when any stream opens or any hint
// passes: here by a hint to no one, on the router itself.
func (self *storageWakeTestWorld) routerForgets(t *testing.T, want uint64) {
	t.Helper()
	self.clock.Advance(2 * sidecar.DefaultSidecarStorageSettings().Hints.ClientIdleLifetime)
	if err := self.router.Hint(context.Background(), nil, storageTestHint(sidecar.PushTopicGkm, 1, "")); err != nil {
		t.Fatal(err)
	}
	if stats := self.router.Stats(); stats.ForgottenCount != want {
		t.Fatalf("the router forgot %d clients, want %d", stats.ForgottenCount, want)
	}
}

// A lease lives days and the router's table an hour: a phone asleep past the table's life is still asked for, by the
// sidecar its stream named, whether the store's service opened that stream through the wake's Push or the wake's Push
// read it from the router's table at a hint before the router forgot it. A client the router forgot before any hint
// passed, and one no stream has named, is not asked for, and is counted.
func TestStorageWakeAsksForAClientTheRouterForgot(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	networkId := sidecar.NewId()
	topic := sidecar.PushTopicEvs(sidecar.NewId())

	phone := world.asleep(t, world.push.OpenStream, networkId)
	world.routerForgets(t, 1)
	if err := world.push.Hint(context.Background(), storageWakeTestClients(phone), storageTestHint(topic, 1, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	if items := api.call(t, 0); len(items) != 1 || items[0].SidecarId != phone.SidecarId {
		t.Fatalf("the phone the service opened: %+v", items)
	}

	// a stream opened on the router itself, and a hint of any topic while the router still holds its client
	tablet := world.asleep(t, world.router.OpenStream, networkId)
	if err := world.push.Hint(context.Background(), storageWakeTestClients(phone), storageTestHint(sidecar.PushTopicGkm, 2, "")); err != nil {
		t.Fatal(err)
	}
	// and one opened on the router itself that no hint passed for before the router forgot it
	lost := world.asleep(t, world.router.OpenStream, networkId)
	world.routerForgets(t, 4)
	never := storageTestAdmittedPeer(networkId)
	if err := world.push.Hint(context.Background(), storageWakeTestClients(tablet, lost, never), storageTestHint(topic, 2, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 2)
	if items := api.call(t, 1); len(items) != 1 || items[0].SidecarId != tablet.SidecarId {
		t.Fatalf("the client the router's table named: %+v", items)
	}
	if _, unresolvedCount := world.push.Stats(); unresolvedCount != 2 {
		t.Errorf("%d clients no stream had named, want 2", unresolvedCount)
	}
}

// While the router's table holds a client it names its sidecar, whatever the wake's Push keeps: a stream opened on
// the router itself is asked for at the next evs hint.
func TestStorageWakeAsksForAClientTheRoutersTableNames(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, func(hints *sidecar.SidecarStorageHintsSettings) { hints.WakeTargetMaxCount = 1 })
	networkId := sidecar.NewId()
	first := world.asleep(t, world.router.OpenStream, networkId)
	second := world.asleep(t, world.router.OpenStream, networkId)
	if err := world.push.Hint(context.Background(), storageWakeTestClients(first, second), storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), 1, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	if items := api.call(t, 0); len(items) != 2 || items[0].SidecarId != first.SidecarId || items[1].SidecarId != second.SidecarId {
		t.Fatalf("items %+v", items)
	}
	if targetCount, unresolvedCount := world.push.Stats(); targetCount != 1 || unresolvedCount != 0 {
		t.Errorf("%d clients kept, %d unresolved", targetCount, unresolvedCount)
	}
}

// An evs hint by sidecar id wakes each sidecar no open stream serves, one no stream has named among them, and not
// one whose stream is open.
func TestStorageWakeHintSidecarsAsksForEachSidecarWithNoStream(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	networkId := sidecar.NewId()
	asleep := world.asleep(t, world.push.OpenStream, networkId)
	open := storageTestAdmittedPeer(networkId)
	if _, err := world.push.OpenStream(open); err != nil {
		t.Fatal(err)
	}
	unnamed := sidecar.NewId()
	topic := sidecar.PushTopicEvs(sidecar.NewId())
	sidecarIds := []connect.Id{connect.Id(asleep.SidecarId), connect.Id(open.SidecarId), connect.Id(unnamed), connect.Id(asleep.SidecarId)}
	if err := world.push.HintSidecars(context.Background(), sidecarIds, storageTestHint(topic, 4, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	items := api.call(t, 0)
	if len(items) != 2 || items[0].SidecarId != asleep.SidecarId || items[1].SidecarId != unnamed || items[0].Version != "4" {
		t.Fatalf("items %+v", items)
	}
}

// At most WakeTargetMaxCount clients' sidecars are kept, the one a stream named longest ago going first.
func TestStorageWakeKeepsABoundedCountOfClients(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, func(hints *sidecar.SidecarStorageHintsSettings) { hints.WakeTargetMaxCount = 2 })
	networkId := sidecar.NewId()
	first := world.asleep(t, world.push.OpenStream, networkId)
	second := world.asleep(t, world.push.OpenStream, networkId)
	// the first is named again, so the second is the oldest
	if stream, err := world.push.OpenStream(first); err != nil {
		t.Fatal(err)
	} else {
		stream.Close()
	}
	third := world.asleep(t, world.push.OpenStream, networkId)
	// the router's own table would name the second while it holds it: its life over, it does not
	world.routerForgets(t, 3)
	if err := world.push.Hint(context.Background(), storageWakeTestClients(first, second, third), storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), 1, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	items := api.call(t, 0)
	if len(items) != 2 || items[0].SidecarId != first.SidecarId || items[1].SidecarId != third.SidecarId {
		t.Fatalf("items %+v", items)
	}
	if targetCount, unresolvedCount := world.push.Stats(); targetCount != 2 || unresolvedCount != 1 {
		t.Errorf("%d clients kept, %d unresolved", targetCount, unresolvedCount)
	}
}

// A nil wake is the router alone, and a hint the router refuses is refused.
func TestStorageWakePushWithNoWakeIsTheRouter(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := sidecar.NewStorageHintRouter(clock, nil)
	push := sidecar.NewStorageWakePush(router, nil, nil)
	if push.Router() != router {
		t.Fatal("another router")
	}
	peer := storageTestAdmittedPeer(sidecar.NewId())
	stream, err := push.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	stream.Close()
	topic := sidecar.PushTopicEvs(sidecar.NewId())
	if err := push.Hint(context.Background(), storageWakeTestClients(peer), storageTestHint(topic, 1, "")); err != nil {
		t.Fatal(err)
	}
	if err := push.HintSidecars(context.Background(), []connect.Id{connect.Id(peer.SidecarId)}, storageTestHint(topic, 2, "")); err != nil {
		t.Fatal(err)
	}
	if err := push.Hint(context.Background(), storageWakeTestClients(peer), storageTestHint(topic, 0, "")); !errors.Is(err, sidecar.ErrStorageHintInvalid) {
		t.Errorf("a hint with no version: %v", err)
	}
	if err := push.HintSidecars(context.Background(), nil, nil); !errors.Is(err, sidecar.ErrStorageHintInvalid) {
		t.Errorf("no hint: %v", err)
	}
	unadmitted := storageTestAdmittedPeer(sidecar.NewId())
	unadmitted.Class = sidecar.StoragePeerUnadmitted
	if _, err := push.OpenStream(unadmitted); err == nil {
		t.Error("an unadmitted peer's stream opened")
	}
	if targetCount, _ := push.Stats(); targetCount != 1 {
		t.Errorf("%d clients kept", targetCount)
	}
}

// StorageWakeEngines gives a held store's engines the waking Push over the service's router, on the service's own
// host, and leaves any other host and a nil wake alone.
func TestStorageWakeEnginesGiveTheEnginesTheWakingPush(t *testing.T) {
	api := &storageWakeTestApi{}
	world := storageWakeTestNew(t, api, nil)
	var built *sidecar.ServiceHost
	engines := func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
		built = host
		return nil, nil, nil
	}
	host := &sidecar.ServiceHost{Push: world.router}
	if _, _, err := sidecar.StorageWakeEngines(engines, world.wake, nil)(host); err != nil {
		t.Fatal(err)
	}
	push, ok := host.Push.(*sidecar.StorageWakePush)
	if built != host || !ok || push.Router() != world.router {
		t.Fatalf("the engines' Push is %T", host.Push)
	}
	phone := world.asleep(t, push.OpenStream, sidecar.NewId())
	if err := host.Push.Hint(context.Background(), storageWakeTestClients(phone), storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), 3, "")); err != nil {
		t.Fatal(err)
	}
	world.sendBatch(t, 1)
	if items := api.call(t, 0); len(items) != 1 || items[0].SidecarId != phone.SidecarId {
		t.Fatalf("items %+v", items)
	}

	other := &sidecar.ServiceHost{}
	if _, _, err := sidecar.StorageWakeEngines(engines, world.wake, nil)(other); err != nil || other.Push != nil {
		t.Errorf("a host with no router: %v %T", err, other.Push)
	}
	unwoken := &sidecar.ServiceHost{Push: world.router}
	if _, _, err := sidecar.StorageWakeEngines(engines, nil, nil)(unwoken); err != nil || unwoken.Push != sidecar.Push(world.router) {
		t.Errorf("a nil wake: %v %T", err, unwoken.Push)
	}
	if sidecar.StorageWakeEngines(nil, world.wake, nil) != nil {
		t.Error("engines from none")
	}
}

// An app host keeps less of its 4 MiB of in-process state for wakes (D-CORE-24): 512 waiting and 512 clients' sidecars,
// the rest of the defaults as they are.
func TestStorageWakeAppHostKeepsLess(t *testing.T) {
	settings := sidecar.DefaultSidecarStorageSettings()
	sidecar.ApplyAppHostStorageSettings(settings)
	hints := settings.Hints
	if hints.WakePendingMaxCount != 512 || hints.WakeTargetMaxCount != 512 || hints.WakeItemMaxCount != sidecar.SidecarHintMaxItemCount ||
		hints.WakeBatchInterval != time.Second {
		t.Fatalf("an app host's wakes %+v", hints)
	}
}
