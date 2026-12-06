//go:build !sidecar_http && !sidecar_page && !ios_extension

// A device's hints stream to its holder end to end over a stream pair (§9.9's kind 2, §22.5's "hints after a
// reconnect"): the holder's router framed as storage_stream.go frames it, the device's StorageHintDialer reading into
// its push feed's holder lane, on one fake clock. A commit reaches the device's versions within the batch; a holder
// that goes away is redialed on HolderRetryInterval doubling, and the reconnect's reset carries what moved meanwhile,
// team included. The two-sidecar world with the real engine over evs/store waits on storage-socket's dialer and
// world (sidecartest/storage_socket_world.go).

package sidecar_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A holder serving its router's streams to one peer over net.Pipe, as ServeStream's kind 2 does.
type storageHintTestHolder struct {
	router *sidecar.StorageHintRouter
	peer   *sidecar.StoragePeer

	stateLock sync.Mutex
	away      bool
	cancels   []func()
	wait      sync.WaitGroup
}

var errStorageHintTestAway = errors.New("no listener")

func (self *storageHintTestHolder) dial(ctx context.Context) (net.Conn, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.away {
		return nil, errStorageHintTestAway
	}
	stream, err := self.router.OpenStream(self.peer)
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	serveCtx, cancel := context.WithCancel(context.Background())
	self.cancels = append(self.cancels, func() {
		cancel()
		server.Close()
	})
	self.wait.Add(1)
	go func() {
		defer self.wait.Done()
		defer server.Close()
		defer stream.Close()
		for {
			frame, err := stream.Next(serveCtx)
			if err != nil {
				return
			}
			var message proto.Message = frame.Hint
			if frame.Reset != nil {
				message = frame.Reset
			}
			body, err := proto.Marshal(message)
			if err != nil {
				return
			}
			out := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
			if _, err := server.Write(append(out, body...)); err != nil {
				return
			}
		}
	}()
	return client, nil
}

// Goes away, ending every stream it serves.
func (self *storageHintTestHolder) goAway() {
	self.stateLock.Lock()
	self.away = true
	cancels := self.cancels
	self.cancels = nil
	self.stateLock.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	self.wait.Wait()
}

func (self *storageHintTestHolder) comeBack() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = false
}

// Waits until the dialer's stats satisfy done, failing after 30 s, which no outcome depends on.
func storageHintTestAwait(t *testing.T, dialer *sidecar.StorageHintDialer, what string, done func(stats sidecar.StorageHintDialerStats) bool) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		stats, changed := dialer.Stats()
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

// Waits until count timers are pending.
func storageHintTestAwaitTimers(t *testing.T, clock *sidecartest.FakeClock, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := clock.AwaitTimers(ctx, count); err != nil {
		t.Fatalf("no %d timers: %v", count, err)
	}
}

func TestStorageHintNetDialerReconnectCarriesWhatMoved(t *testing.T) {
	start := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(start)
	settings := sidecar.DefaultSidecarStorageSettings()
	holder := &storageHintTestHolder{
		router: sidecar.NewStorageHintRouter(clock, sidecar.StorageHintRouterSettingsOf(settings)),
		peer:   storageTestAdmittedPeer(sidecar.NewId()),
	}
	t.Cleanup(holder.goAway)
	clientIds := []connect.Id{connect.Id(holder.peer.ClientId)}
	lane, version := sidecar.NewTestPushHolderLane(t)
	repoA := sidecar.PushTopicEvs(sidecar.NewId())
	repoB := sidecar.PushTopicEvs(sidecar.NewId())
	if err := holder.router.Hint(context.Background(), clientIds, storageTestHint(repoA, 1, "")); err != nil {
		t.Fatal(err)
	}
	holder.router.HintTeam(4, 1)

	dialer, err := sidecar.NewStorageHintDialer(t.Context(), &sidecar.StorageHintDialerArgs{
		Dial:     holder.dial,
		Lane:     lane,
		Settings: settings,
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.Close)
	storageHintTestAwait(t, dialer, "first reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if version(repoA) != 1 || version(sidecar.PushTopicTeam) != 4 {
		t.Fatalf("after the first reset: repo %d, team %d", version(repoA), version(sidecar.PushTopicTeam))
	}

	// a lease's commit reaches the device within the batch
	if err := holder.router.Hint(context.Background(), clientIds, storageTestHint(repoA, 2, "head")); err != nil {
		t.Fatal(err)
	}
	storageHintTestAwaitTimers(t, clock, 1)
	clock.Advance(100 * time.Millisecond)
	storageHintTestAwait(t, dialer, "the commit's hint", func(stats sidecar.StorageHintDialerStats) bool { return stats.HintCount == 1 })
	if version(repoA) != 2 {
		t.Fatalf("after the commit: repo %d", version(repoA))
	}
	if elapsed := clock.Now().Sub(start); 2*time.Second <= elapsed {
		t.Fatalf("the commit took %s", elapsed)
	}

	// the holder goes away: the stream is reopened at once, refused, and redialed after 30 s, then 60 s
	holder.goAway()
	storageHintTestAwait(t, dialer, "a refused redial", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 1 })
	if err := holder.router.Hint(context.Background(), clientIds, storageTestHint(repoB, 5, "")); err != nil {
		t.Fatal(err)
	}
	holder.router.HintTeam(9, 1)
	storageHintTestAwaitTimers(t, clock, 1)
	if pending := clock.PendingTimers(); pending[0].Sub(clock.Now()) != 30*time.Second {
		t.Fatalf("the first redial at %s", pending[0].Sub(clock.Now()))
	}
	clock.Advance(30 * time.Second)
	storageHintTestAwait(t, dialer, "a second refused redial", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 2 })
	storageHintTestAwaitTimers(t, clock, 1)
	if pending := clock.PendingTimers(); pending[0].Sub(clock.Now()) != 60*time.Second {
		t.Fatalf("the second redial at %s", pending[0].Sub(clock.Now()))
	}
	holder.comeBack()
	clock.Advance(60 * time.Second)
	storageHintTestAwait(t, dialer, "the reconnect's reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 2 })
	if version(repoB) != 5 || version(sidecar.PushTopicTeam) != 9 || version(repoA) != 2 {
		t.Fatalf("after the reconnect: repo A %d, repo B %d, team %d", version(repoA), version(repoB), version(sidecar.PushTopicTeam))
	}
	if stats, _ := dialer.Stats(); stats.OpenCount != 2 || stats.ReopenCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestStorageHintNetOneStreamPerHolder(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	holder := &storageHintTestHolder{
		router: sidecar.NewStorageHintRouter(clock, nil),
		peer:   storageTestAdmittedPeer(sidecar.NewId()),
	}
	t.Cleanup(holder.goAway)
	lane, _ := sidecar.NewTestPushHolderLane(t)
	holders := sidecar.NewStorageHintHolders()
	t.Cleanup(holders.Close)
	args := &sidecar.StorageHintDialerArgs{Dial: holder.dial, Lane: lane, Clock: clock}
	first, err := holders.Keep(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	second, err := holders.Keep(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("a second dialer for one holder")
	}
	storageHintTestAwait(t, first, "the reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if stats := holder.router.Stats(); stats.StreamCount != 1 {
		t.Fatalf("the holder serves %d streams", stats.StreamCount)
	}
	holders.Drop(lane.HolderId())
	if stats, _ := first.Stats(); stats.OpenCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
}
