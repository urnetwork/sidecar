//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A holder's hints on evs/store (§6.8's Local stores, §9.9's kind 2; D-PROTO-24), on every leg but js, as the push
// feed's own tests are (push_holder_test.go's test lane):
//
//   - the router: a lease's commit reaching its subscriber within the 100 ms batch on a fake clock, the batch
//     coalesced as §6.8's listener coalesces, a reconnect's reset carrying what moved, overflow closing the stream,
//     team never lowered, the log's entries given the kinds api's sequencer gives them, and every limit a setting of
//     SidecarStorageSettings.Hints;
//   - the device's dialer (storage_hints.go): a stream that carried a hint, or lived HolderRetryInterval, reopened at
//     once, one that carried its reset alone, or a lane's gap, once more at once and then on HolderRetryInterval
//     doubling to its cap, as a failed dial is; a frame past its bound losing the stream; an offline link waited out
//     on the link's own redials, never dialed past; and the link's one hints stream (KeepHints).
//
// Every wait is a channel or the fake clock, bounded in real time only as a failure's bound; nothing sleeps.

package sidecar_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A router on clock with the storage settings' hints limits.
func storageHintTestRouter(clock sidecar.Clock, update func(settings *sidecar.SidecarStorageSettings)) *sidecar.StorageHintRouter {
	settings := sidecar.DefaultSidecarStorageSettings()
	if update != nil {
		update(settings)
	}
	return sidecar.NewStorageHintRouter(clock, sidecar.StorageHintRouterSettingsOf(settings))
}

func storageHintTestOpen(t *testing.T, router *sidecar.StorageHintRouter, peer *sidecar.StoragePeer) *sidecar.StorageHintStream {
	t.Helper()
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stream.Close)
	return stream
}

// The reset's parts read whole: each topic's version.
func storageHintTestReset(t *testing.T, stream *sidecar.StorageHintStream) map[string]uint64 {
	t.Helper()
	versions := map[string]uint64{}
	for {
		frame := storageTestNextFrame(t, stream)
		if frame.Reset == nil {
			t.Fatalf("a hint %+v inside the reset", frame.Hint)
		}
		for _, topicVersion := range frame.Reset.GetVersions() {
			versions[topicVersion.GetTopic()] = topicVersion.GetVersion()
		}
		if frame.Reset.GetComplete() {
			return versions
		}
	}
}

func TestStorageHintCommitReachesSubscriberOnFakeClock(t *testing.T) {
	start := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(start)
	router := storageHintTestRouter(clock, nil)
	peer := storageTestAdmittedPeer(sidecar.NewId())
	stream := storageHintTestOpen(t, router, peer)
	if reset := storageHintTestReset(t, stream); len(reset) != 0 {
		t.Fatalf("the first reset %v", reset)
	}
	// the lease's commit: evs hints the client whose lease matches
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(repo, 1_800_000_000_000_000_001, "head")); err != nil {
		t.Fatal(err)
	}
	// inside the batch nothing goes yet
	storageTestNoFrame(t, stream)
	clock.Advance(50 * time.Millisecond)
	storageTestNoFrame(t, stream)
	clock.Advance(50 * time.Millisecond)
	hint := storageTestNextFrame(t, stream).Hint
	if hint == nil || hint.GetTopic() != repo || hint.GetVersion() != 1_800_000_000_000_000_001 || hint.GetSeq() != 1 || string(hint.GetHint()) != "head" {
		t.Fatalf("the commit's hint %+v", hint)
	}
	if elapsed := clock.Now().Sub(start); 2*time.Second <= elapsed {
		t.Fatalf("the hint took %s", elapsed)
	}
}

// A waiting Next wakes at the batch's end on the fake clock: no frame is read before it.
func TestStorageHintWaitingNextWakesAtTheBatchEnd(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := storageHintTestRouter(clock, nil)
	peer := storageTestAdmittedPeer(sidecar.NewId())
	stream := storageHintTestOpen(t, router, peer)
	storageHintTestReset(t, stream)
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(repo, 2, "")); err != nil {
		t.Fatal(err)
	}
	_, added := clock.WatchTimers()
	frames := make(chan *sidecar.StorageHintFrame, 1)
	go func() {
		frame, err := stream.Next(t.Context())
		if err != nil {
			frames <- nil
			return
		}
		frames <- frame
	}()
	// the reader's timer is armed: the batch's end
	select {
	case <-added:
	case <-time.After(30 * time.Second):
		t.Fatal("no batch timer")
	}
	select {
	case frame := <-frames:
		t.Fatalf("a frame %+v before the batch ended", frame)
	default:
	}
	clock.Advance(100 * time.Millisecond)
	select {
	case frame := <-frames:
		if frame == nil || frame.Hint.GetVersion() != 2 {
			t.Fatalf("frame %+v", frame)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no frame at the batch's end")
	}
}

func TestStorageHintBatchCoalesces(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := storageHintTestRouter(clock, func(settings *sidecar.SidecarStorageSettings) {
		settings.Hints.TopicHintBodyCount = 4
	})
	peer := storageTestAdmittedPeer(sidecar.NewId())
	clientIds := []connect.Id{connect.Id(peer.ClientId)}
	stream := storageHintTestOpen(t, router, peer)
	storageHintTestReset(t, stream)
	gkm := sidecar.PushTopicGkm
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	// a repeated hint, the same kind and bytes: superseded by its later copy
	for version := uint64(1); version <= 3; version += 1 {
		if err := router.Hint(context.Background(), clientIds, storageTestHint(repo, version, "same")); err != nil {
			t.Fatal(err)
		}
	}
	// six distinct hints of one topic: the newest four keep their bytes
	for i := range 6 {
		if err := router.Hint(context.Background(), clientIds, storageTestHint(gkm, uint64(i+1), fmt.Sprintf("b%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	clock.Advance(100 * time.Millisecond)
	first := storageTestNextFrame(t, stream).Hint
	if first.GetTopic() != repo || first.GetVersion() != 3 || string(first.GetHint()) != "same" || first.GetSeq() != 1 {
		t.Fatalf("the repeated hint's copy %+v", first)
	}
	for i := range 6 {
		hint := storageTestNextFrame(t, stream).Hint
		if hint.GetTopic() != gkm || hint.GetSeq() != uint64(i+2) {
			t.Fatalf("hint %d: %+v", i, hint)
		}
		want := fmt.Sprintf("b%d", i)
		if i < 2 {
			want = ""
		}
		if string(hint.GetHint()) != want {
			t.Fatalf("hint %d bytes %q, want %q", i, hint.GetHint(), want)
		}
	}
	storageTestNoFrame(t, stream)
}

func TestStorageHintOverflowClosesAndReconnectResetCarriesWhatMoved(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := storageHintTestRouter(clock, func(settings *sidecar.SidecarStorageSettings) {
		settings.Hints.StreamQueueMaxCount = 4
	})
	peer := storageTestAdmittedPeer(sidecar.NewId())
	clientIds := []connect.Id{connect.Id(peer.ClientId)}
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	storageHintTestReset(t, stream)
	router.HintTeam(7, 1)
	repos := []string{}
	for i := range 5 {
		repo := sidecar.PushTopicEvs(sidecar.NewId())
		repos = append(repos, repo)
		if err := router.Hint(context.Background(), clientIds, storageTestHint(repo, uint64(10+i), "")); err != nil {
			t.Fatal(err)
		}
	}
	if err := storageTestStreamEnd(t, stream); !errors.Is(err, sidecar.ErrStorageHintStreamReset) {
		t.Fatalf("an overflowing stream ended %v", err)
	}
	stream.Close()
	// what moved while no stream was open
	router.HintTeam(8, 1)
	if err := router.Hint(context.Background(), clientIds, storageTestHint(repos[0], 99, "")); err != nil {
		t.Fatal(err)
	}
	reconnected := storageHintTestOpen(t, router, peer)
	reset := storageHintTestReset(t, reconnected)
	want := map[string]uint64{sidecar.PushTopicTeam: 8, repos[0]: 99}
	for i, repo := range repos[1:] {
		want[repo] = uint64(11 + i)
	}
	if len(reset) != len(want) {
		t.Fatalf("the reconnect's reset %v, want %v", reset, want)
	}
	for topic, version := range want {
		if reset[topic] != version {
			t.Fatalf("the reconnect's reset %v, want %v", reset, want)
		}
	}
	if stats := router.Stats(); stats.ResetCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestStorageHintTeamNeverLowered(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := storageHintTestRouter(clock, nil)
	peer := storageTestAdmittedPeer(sidecar.NewId())
	stream := storageHintTestOpen(t, router, peer)
	storageHintTestReset(t, stream)
	router.HintTeam(5, 2)
	router.HintTeam(3, 2)
	router.HintTeam(5, 2)
	router.HintTeam(0, 2)
	if version := router.TeamVersion(); version != 5 {
		t.Fatalf("team %d", version)
	}
	clock.Advance(100 * time.Millisecond)
	hint := storageTestNextFrame(t, stream).Hint
	if hint.GetTopic() != sidecar.PushTopicTeam || hint.GetVersion() != 5 || hint.GetKind() != 2 || hint.GetSeq() != 1 {
		t.Fatalf("team hint %+v", hint)
	}
	storageTestNoFrame(t, stream)
	// a client's own team hint below the log's does not lower a reset's team
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(sidecar.PushTopicTeam, 2, "")); err != nil {
		t.Fatal(err)
	}
	other := storageHintTestOpen(t, router, peer)
	if reset := storageHintTestReset(t, other); reset[sidecar.PushTopicTeam] != 5 {
		t.Fatalf("a reset's team %v", reset)
	}
}

// The log's entries go out under team at their positions, with the kinds api's sequencer gives them (§7.17): a tick
// and a statement of who belongs MEMBERSHIP_CHANGED, every other entry, and bytes that do not decode,
// AUTHORITY_HEAD_CHANGED.
func TestStorageHintLogLandedGivesTheSequencersKinds(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	router := storageHintTestRouter(clock, nil)
	peer := storageTestAdmittedPeer(sidecar.NewId())
	stream := storageHintTestOpen(t, router, peer)
	storageHintTestReset(t, stream)
	statement := func(signedType bridge.SignedType) []byte {
		body, err := proto.Marshal(&bridge.Signed{Type: uint32(signedType)})
		if err != nil {
			t.Fatal(err)
		}
		return storageHintTestEntry(t, &bridge.AuthEntry{Kind: bridge.AuthEntryKindStatement, Body: body})
	}
	membership := uint32(protocol.MessageType_MEMBERSHIP_CHANGED)
	authority := uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED)
	entries := []struct {
		name  string
		entry []byte
		kind  uint32
	}{
		{name: "a tick", entry: storageHintTestEntry(t, &bridge.AuthEntry{Kind: bridge.AuthEntryKindTick}), kind: membership},
		{name: "a member's admission", entry: statement(bridge.SignedType_SIGNED_MEMBER_ADMIT), kind: membership},
		{name: "a member's revocation", entry: statement(bridge.SignedType_SIGNED_MEMBER_REVOKE), kind: membership},
		{name: "a sidecar's admission", entry: statement(bridge.SignedType_SIGNED_SIDECAR_ADMIT), kind: membership},
		{name: "a sidecar's revocation", entry: statement(bridge.SignedType_SIGNED_SIDECAR_REVOKE), kind: membership},
		{name: "a suspension", entry: statement(bridge.SignedType_SIGNED_SUSPEND), kind: authority},
		{name: "a statement that does not decode", entry: storageHintTestEntry(t, &bridge.AuthEntry{Kind: bridge.AuthEntryKindStatement, Body: []byte{0xff}}), kind: authority},
		{name: "bytes that do not decode", entry: []byte{0xff, 0xff}, kind: authority},
	}
	networkId := sidecar.NewId()
	// as the store's sequencer calls it, its Landed hook
	hooks := &sidecar.ConfigSequencerHooks{Landed: router.LogLanded}
	for i, entry := range entries {
		version := uint64(10 + i)
		hooks.Landed(t.Context(), networkId, &bridge.AuthPin{Version: version}, nil, entry.entry)
		clock.Advance(100 * time.Millisecond)
		hint := storageTestNextFrame(t, stream).Hint
		if hint.GetTopic() != sidecar.PushTopicTeam || hint.GetVersion() != version || hint.GetKind() != entry.kind || len(hint.GetHint()) != 0 {
			t.Errorf("%s: %+v, want team at %d of kind %#x", entry.name, hint, version, entry.kind)
		}
	}
	// a position landed again, or an older one, gives nothing
	hooks.Landed(t.Context(), networkId, &bridge.AuthPin{Version: 3}, nil, entries[0].entry)
	clock.Advance(100 * time.Millisecond)
	storageTestNoFrame(t, stream)
	if version := router.TeamVersion(); version != uint64(10+len(entries)-1) {
		t.Fatalf("team %d", version)
	}
}

func storageHintTestEntry(t *testing.T, entry *bridge.AuthEntry) []byte {
	t.Helper()
	entryBytes, err := proto.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return entryBytes
}

func TestStorageHintSettingsReachTheRouter(t *testing.T) {
	settings := sidecar.DefaultSidecarStorageSettings()
	router := sidecar.StorageHintRouterSettingsOf(settings)
	if router.CoalesceInterval != 100*time.Millisecond || router.TopicHintBodyCount != 64 || router.StreamQueueMaxCount != 1024 ||
		router.ClientIdleLifetime != time.Hour || router.StreamMaxCount != 1024 || router.ClientStreamMaxCount != 2 ||
		router.TableMaxByteCount != 8*1024*1024 {
		t.Fatalf("router settings %+v", router)
	}
	if settings.Hints.FrameMaxByteCount != 64*1024 {
		t.Fatalf("hints settings %+v", settings.Hints)
	}
	settings.Hints.CoalesceInterval = 7 * time.Millisecond
	settings.Hints.TopicHintBodyCount = 3
	settings.Hints.StreamQueueMaxCount = 5
	settings.Hints.ClientIdleLifetime = 2 * time.Minute
	settings.Hints.ClientStreamMaxCount = 4
	settings.Hints.TableMaxByteCount = 9000
	settings.ListenStreamCount = 9
	router = sidecar.StorageHintRouterSettingsOf(settings)
	if router.CoalesceInterval != 7*time.Millisecond || router.TopicHintBodyCount != 3 || router.StreamQueueMaxCount != 5 ||
		router.ClientIdleLifetime != 2*time.Minute || router.ClientStreamMaxCount != 4 || router.TableMaxByteCount != 9000 ||
		router.StreamMaxCount != 9 {
		t.Fatalf("router settings %+v", router)
	}
	// an app host's table is 512 KiB of its 4 MiB (D-CORE-24)
	appHost := sidecar.DefaultSidecarStorageSettings()
	sidecar.ApplyAppHostStorageSettings(appHost)
	if router := sidecar.StorageHintRouterSettingsOf(appHost); router.TableMaxByteCount != 512*1024 {
		t.Fatalf("an app host's table %d", router.TableMaxByteCount)
	}
	// no hints settings, and no settings, are the defaults
	settings.Hints = nil
	if router := sidecar.StorageHintRouterSettingsOf(settings); router.CoalesceInterval != 100*time.Millisecond || router.StreamMaxCount != 9 {
		t.Fatalf("router settings without hints %+v", router)
	}
	if router := sidecar.StorageHintRouterSettingsOf(nil); *router != *sidecar.DefaultStorageHintRouterSettings() {
		t.Fatalf("router settings of none %+v", router)
	}
	// every limit is positive or refused: settings_validate_test.go's TestEveryNumberMustBePositive walks them all
}

// One frame behind its u32be length, as serveHints writes it.
func storageHintTestWrite(writer io.Writer, message proto.Message) error {
	body, err := proto.Marshal(message)
	if err != nil {
		return err
	}
	_, err = writer.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	return err
}

// A holder serving its router's streams to one admitted peer over net.Pipe, as serveHints serves kind 2: what the
// dialer reads is what a holder's listener would carry.
type storageHintTestHolder struct {
	router *sidecar.StorageHintRouter
	peer   *sidecar.StoragePeer

	stateLock sync.Mutex
	// what every dial answers while set
	refusal error
	servers []net.Conn
	wait    sync.WaitGroup
}

// A holder on clock's router, its streams ended at t's cleanup.
func newStorageHintTestHolder(t *testing.T, clock sidecar.Clock) *storageHintTestHolder {
	holder := &storageHintTestHolder{
		router: sidecar.NewStorageHintRouter(clock, sidecar.StorageHintRouterSettingsOf(sidecar.DefaultSidecarStorageSettings())),
		peer:   storageTestAdmittedPeer(sidecar.NewId()),
	}
	t.Cleanup(holder.close)
	return holder
}

// One kind 2 stream, or the refusal set.
func (self *storageHintTestHolder) dial(ctx context.Context) (net.Conn, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refusal != nil {
		return nil, self.refusal
	}
	stream, err := self.router.OpenStream(self.peer)
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	self.servers = append(self.servers, server)
	self.wait.Add(1)
	go func() {
		defer self.wait.Done()
		defer server.Close()
		defer stream.Close()
		serveCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// the dialer writes nothing: a read returns only once it closed
		go func() {
			var discard [1]byte
			_, _ = server.Read(discard[:])
			cancel()
		}()
		for {
			frame, err := stream.Next(serveCtx)
			if err != nil {
				return
			}
			var message proto.Message = frame.Hint
			if frame.Reset != nil {
				message = frame.Reset
			}
			if storageHintTestWrite(server, message) != nil {
				return
			}
		}
	}()
	return client, nil
}

// A link's dial of the holder: kind 2 its stream, any other kind a stream the holder answers and closes, both the
// refusal while one is set.
func (self *storageHintTestHolder) linkDial(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	if kind == protocol.StoreOpenKind_STORE_OPEN_HINTS {
		return self.dial(ctx)
	}
	self.stateLock.Lock()
	refusal := self.refusal
	self.stateLock.Unlock()
	if refusal != nil {
		return nil, refusal
	}
	client, server := net.Pipe()
	server.Close()
	return client, nil
}

// Ends every stream the holder serves, as its listener's close does.
func (self *storageHintTestHolder) drop() {
	self.stateLock.Lock()
	servers := self.servers
	self.servers = nil
	self.stateLock.Unlock()
	for _, server := range servers {
		server.Close()
	}
}

// Sets what every dial answers, nil to serve again.
func (self *storageHintTestHolder) refuse(refusal error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusal = refusal
}

func (self *storageHintTestHolder) close() {
	self.drop()
	self.wait.Wait()
}

// The holder's hint of topic at version to its peer.
func (self *storageHintTestHolder) hint(t *testing.T, topic string, version uint64) {
	t.Helper()
	if err := self.router.Hint(context.Background(), []connect.Id{connect.Id(self.peer.ClientId)}, storageTestHint(topic, version, "")); err != nil {
		t.Fatal(err)
	}
}

// The holder's away: no listener, as the sockets service answers a dial.
var errStorageHintTestAway = fmt.Errorf("holder away: %w", sidecar.ErrSocketNoListener)

// Waits until the dialer's stats satisfy done, failing after the bound, which no outcome depends on.
func storageHintTestAwait(t *testing.T, dialer *sidecar.StorageHintDialer, what string, done func(stats sidecar.StorageHintDialerStats) bool) sidecar.StorageHintDialerStats {
	t.Helper()
	timeout := time.After(sidecartest.Scaled(30 * time.Second))
	for {
		stats, changed := dialer.Stats()
		if done(stats) {
			return stats
		}
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("no %s: %+v", what, stats)
		}
	}
}

// Waits until a timer is set for wait past the clock's now, failing after the bound.
func storageHintTestAwaitTimer(t *testing.T, clock *sidecartest.FakeClock, wait time.Duration) {
	t.Helper()
	at := clock.Now().Add(wait)
	timeout := time.After(sidecartest.Scaled(30 * time.Second))
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-timeout:
			t.Fatalf("no timer %s out: %v at %v", wait, pending, clock.Now())
		}
	}
}

// A dialer of args, closed at t's cleanup.
func storageHintTestDialer(t *testing.T, args *sidecar.StorageHintDialerArgs) *sidecar.StorageHintDialer {
	t.Helper()
	dialer, err := sidecar.NewStorageHintDialer(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.Close)
	return dialer
}

func TestStorageHintDialerCarriesTheHoldersHints(t *testing.T) {
	start := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(start)
	holder := newStorageHintTestHolder(t, clock)
	lane := sidecar.NewPushHolderTestLane(t)
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	holder.hint(t, repo, 1)
	holder.router.HintTeam(4, uint32(protocol.MessageType_MEMBERSHIP_CHANGED))
	notices := make(chan sidecar.PushNotice, 16)
	for _, topic := range []string{sidecar.PushTopicEvsPrefix, sidecar.PushTopicTeam} {
		remove, err := lane.Subscribe(topic, func(notice sidecar.PushNotice) { notices <- notice })
		if err != nil {
			t.Fatal(err)
		}
		defer remove()
	}
	openedCount := atomic.Int64{}
	dialer := storageHintTestDialer(t, &sidecar.StorageHintDialerArgs{
		Dial:   holder.dial,
		Lane:   lane.Lane,
		Opened: func() { openedCount.Add(1) },
		Clock:  clock,
	})
	if dialer.HolderId() != lane.Lane.HolderId() {
		t.Fatal("the dialer's holder is not its lane's")
	}
	storageHintTestAwait(t, dialer, "the first reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if lane.Version(repo) != 1 || lane.Version(sidecar.PushTopicTeam) != 4 || openedCount.Load() != 1 {
		t.Fatalf("after the first reset: repo %d, team %d, opened %d", lane.Version(repo), lane.Version(sidecar.PushTopicTeam), openedCount.Load())
	}
	for range 2 {
		if notice := testStorageHintNotice(t, notices); !notice.Resync {
			t.Fatalf("a reset's notice %+v", notice)
		}
	}

	// a lease's commit, as evs's notifier hands it to Push, reaches the subscriber at the batch's end
	if err := holder.router.Hint(context.Background(), []connect.Id{connect.Id(holder.peer.ClientId)}, &sidecar.ClientHint{
		Topic: repo, Version: 2, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED), Body: []byte("head"),
	}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(100 * time.Millisecond)
	notice := testStorageHintNotice(t, notices)
	if notice.Topic != repo || notice.Version != 2 || notice.Kind != uint32(protocol.MessageType_EVS_HEAD_CHANGED) || string(notice.Hint) != "head" || notice.Resync {
		t.Fatalf("the commit's notice %+v", notice)
	}
	if elapsed := clock.Now().Sub(start); 2*time.Second <= elapsed {
		t.Fatalf("the commit took %s", elapsed)
	}
	if stats, _ := dialer.Stats(); stats.OpenCount != 1 || stats.HintCount != 1 || stats.LostCount != 0 || lane.RefetchAskCount() != 0 {
		t.Fatalf("stats %+v, %d refetches", stats, lane.RefetchAskCount())
	}
}

// A notice, failing after the bound.
func testStorageHintNotice(t *testing.T, notices chan sidecar.PushNotice) sidecar.PushNotice {
	t.Helper()
	select {
	case notice := <-notices:
		return notice
	case <-time.After(sidecartest.Scaled(30 * time.Second)):
		t.Fatal("no notice")
		return sidecar.PushNotice{}
	}
}

// The file header's lost row: a stream that carried a hint, or lived HolderRetryInterval, is reopened at once; one
// that carried its reset alone once more at once, and then on HolderRetryInterval, doubling, until a stream is
// healthy again. Retry ends a wait at once.
func TestStorageHintDialerReopensALostStream(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	holder := newStorageHintTestHolder(t, clock)
	lane := sidecar.NewPushHolderTestLane(t)
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	dialer := storageHintTestDialer(t, &sidecar.StorageHintDialerArgs{Dial: holder.dial, Lane: lane.Lane, Clock: clock})
	opened := func(count uint64) {
		t.Helper()
		storageHintTestAwait(t, dialer, fmt.Sprintf("reset %d", count), func(stats sidecar.StorageHintDialerStats) bool {
			return stats.OpenCount == count && stats.ResetCount == count
		})
	}
	opened(1)

	// a stream that carried a hint: at once, no clock moving
	holder.hint(t, repo, 1)
	clock.Advance(100 * time.Millisecond)
	storageHintTestAwait(t, dialer, "the hint", func(stats sidecar.StorageHintDialerStats) bool { return stats.HintCount == 1 })
	holder.drop()
	opened(2)
	// its reset alone, the first time: at once
	holder.drop()
	opened(3)
	// its reset alone again: HolderRetryInterval, then double
	holder.drop()
	storageHintTestAwaitTimer(t, clock, 30*time.Second)
	if stats, _ := dialer.Stats(); stats.OpenCount != 3 {
		t.Fatalf("a dial before the wait ended: %+v", stats)
	}
	clock.Advance(30 * time.Second)
	opened(4)
	holder.drop()
	storageHintTestAwaitTimer(t, clock, 60*time.Second)
	// Retry ends the wait
	dialer.Retry()
	opened(5)
	// a stream that lived HolderRetryInterval is healthy: at once, the backoff started over. 45 s, so the wait Retry
	// ended, still set for 60 s out, is never one the next wait is
	clock.Advance(45 * time.Second)
	holder.drop()
	opened(6)
	holder.drop()
	opened(7)
	holder.drop()
	storageHintTestAwait(t, dialer, "the seventh stream lost", func(stats sidecar.StorageHintDialerStats) bool { return stats.LostCount == 7 })
	storageHintTestAwaitTimer(t, clock, 30*time.Second)
	clock.Advance(30 * time.Second)
	opened(8)
	if stats, _ := dialer.Stats(); stats.DialErrorCount != 0 || stats.ReopenCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
	if lane.Version(repo) != 1 || lane.RefetchAskCount() != 0 {
		t.Fatalf("repo %d, %d refetches", lane.Version(repo), lane.RefetchAskCount())
	}
}

// A failed dial, and a stream lost before its reset completed, wait HolderRetryInterval doubling to
// HolderRetryMaxInterval.
func TestStorageHintDialerBacksOffAFailedDial(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	holder := newStorageHintTestHolder(t, clock)
	holder.refuse(errors.New("refused"))
	settings := sidecar.DefaultSidecarStorageSettings()
	settings.HolderRetryMaxInterval = 2 * time.Minute
	lane := sidecar.NewPushHolderTestLane(t)
	dialer := storageHintTestDialer(t, &sidecar.StorageHintDialerArgs{Dial: holder.dial, Lane: lane.Lane, Settings: settings, Clock: clock})
	for i, wait := range []time.Duration{30 * time.Second, 60 * time.Second, 2 * time.Minute, 2 * time.Minute} {
		storageHintTestAwait(t, dialer, fmt.Sprintf("refusal %d", i+1), func(stats sidecar.StorageHintDialerStats) bool {
			return stats.DialErrorCount == uint64(i+1)
		})
		storageHintTestAwaitTimer(t, clock, wait)
		clock.Advance(wait)
	}
	storageHintTestAwait(t, dialer, "refusal 5", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 5 })
	holder.refuse(nil)
	dialer.Retry()
	storageHintTestAwait(t, dialer, "the reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if stats, _ := dialer.Stats(); stats.OpenCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
}

// A holder writing each stream's frames as a test gives them: each dial takes the next script, run on the stream's
// holder end, which closes as the script returns.
func storageHintTestScripted(scripts chan func(server net.Conn)) sidecar.StorageHintDial {
	return func(ctx context.Context) (net.Conn, error) {
		select {
		case script := <-scripts:
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				script(server)
			}()
			return client, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// A script that writes messages, then holds the stream until the dialer closes it.
func storageHintTestHolding(messages ...proto.Message) func(server net.Conn) {
	return func(server net.Conn) {
		for _, message := range messages {
			if storageHintTestWrite(server, message) != nil {
				return
			}
		}
		_, _ = io.Copy(io.Discard, server)
	}
}

// The lane's gap, and a frame past Hints.FrameMaxByteCount, lose the stream. A gap, which no honest holder's stream
// gives, is redialed once at once, and a second in a row waits HolderRetryInterval, so a holder whose every stream
// breaks costs a dial per wait; the frame's loss, before the reset completed, waits the backoff's next step. Opened
// runs at each complete reset, and no versions refetch is asked.
func TestStorageHintDialerReopensAtTheLanesAsk(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	scripts := make(chan func(server net.Conn), 1)
	lane := sidecar.NewPushHolderTestLane(t)
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	opens := make(chan struct{}, 8)
	dialer := storageHintTestDialer(t, &sidecar.StorageHintDialerArgs{
		Dial:   storageHintTestScripted(scripts),
		Lane:   lane.Lane,
		Opened: func() { opens <- struct{}{} },
		Clock:  clock,
	})
	reset := func(epoch uint64, version uint64) *protocol.PushReset {
		return &protocol.PushReset{Epoch: epoch, Complete: true, Versions: []*protocol.TopicVersion{{Topic: repo, Version: version}}}
	}
	hint := func(seq uint64, version uint64) *protocol.PushHint {
		return &protocol.PushHint{Seq: seq, Topic: repo, Version: version}
	}
	// seq 1, then 3: the lane asks to reopen, the gap's rise applied, and the next stream opens at once
	scripts <- storageHintTestHolding(reset(1, 1), hint(1, 2), hint(3, 3))
	scripts <- storageHintTestHolding(reset(2, 5), hint(1, 6), hint(3, 7))
	// the second gap in a row: HolderRetryInterval
	storageHintTestAwait(t, dialer, "the second gap", func(stats sidecar.StorageHintDialerStats) bool { return stats.LostCount == 2 })
	storageHintTestAwaitTimer(t, clock, 30*time.Second)
	if stats, _ := dialer.Stats(); stats.ReopenCount != 2 || stats.OpenCount != 2 || stats.ResetCount != 2 || stats.HintCount != 4 {
		t.Fatalf("stats %+v", stats)
	}
	if lane.Version(repo) != 7 || len(opens) != 2 {
		t.Fatalf("repo %d, opened %d", lane.Version(repo), len(opens))
	}

	// a frame past the bound, before any reset: lost, and the next dial waits the backoff's next step
	scripts <- func(server net.Conn) {
		_, _ = server.Write(binary.BigEndian.AppendUint32(nil, uint32(sidecar.DefaultSidecarStorageSettings().Hints.FrameMaxByteCount+1)))
		_, _ = io.Copy(io.Discard, server)
	}
	clock.Advance(30 * time.Second)
	storageHintTestAwait(t, dialer, "the oversized frame's loss", func(stats sidecar.StorageHintDialerStats) bool { return stats.LostCount == 3 })
	scripts <- storageHintTestHolding(reset(3, 8))
	storageHintTestAwaitTimer(t, clock, 60*time.Second)
	if stats, _ := dialer.Stats(); stats.OpenCount != 3 || stats.ResetCount != 2 {
		t.Fatalf("stats %+v", stats)
	}
	clock.Advance(60 * time.Second)
	storageHintTestAwait(t, dialer, "the fourth stream's reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 3 })
	if lane.Version(repo) != 8 || len(opens) != 3 || lane.RefetchAskCount() != 0 {
		t.Fatalf("repo %d, opened %d, %d refetches", lane.Version(repo), len(opens), lane.RefetchAskCount())
	}
}

// A link whose holder is away: the dialer waits on the link, which redials on its own HolderRetryInterval doubling,
// and dials no more until the link finds the holder back.
func TestStorageHintDialerWaitsOutAnOfflineLink(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	holder := newStorageHintTestHolder(t, clock)
	holder.refuse(errStorageHintTestAway)
	link, err := sidecar.NewStorageHolderLink(&sidecar.StorageHolderLinkArgs{Dial: holder.linkDial, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	lane := sidecar.NewPushHolderTestLane(t)
	repo := sidecar.PushTopicEvs(sidecar.NewId())
	holder.hint(t, repo, 3)
	changed := link.Changed()
	dialer, err := link.KeepHints(t.Context(), lane.Lane, nil)
	if err != nil {
		t.Fatal(err)
	}
	storageHintTestAwait(t, dialer, "the first dial", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 1 })
	select {
	case <-changed:
	case <-time.After(sidecartest.Scaled(30 * time.Second)):
		t.Fatal("the link never went offline")
	}
	if !link.Offline() {
		t.Fatal("the link is online with its holder away")
	}
	// the link's redials, not the dialer's: one timer, the link's
	storageHintTestAwaitTimer(t, clock, 30*time.Second)
	if pending := clock.PendingTimers(); len(pending) != 1 {
		t.Fatalf("timers %v", pending)
	}
	clock.Advance(30 * time.Second)
	storageHintTestAwaitTimer(t, clock, 60*time.Second)
	if stats, _ := dialer.Stats(); stats.DialErrorCount != 1 || stats.OpenCount != 0 {
		t.Fatalf("the dialer dialed an offline link: %+v", stats)
	}
	// the holder back: the link's next redial finds it, and the dialer opens
	holder.refuse(nil)
	clock.Advance(60 * time.Second)
	storageHintTestAwait(t, dialer, "the reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if link.Offline() || lane.Version(repo) != 3 {
		t.Fatalf("offline %t, repo %d", link.Offline(), lane.Version(repo))
	}
}

// KeepHints keeps the link's one hints stream (§9.9's count): its lane's dialer again on a second call, a new lane's in
// its place, Retry passed on, and the stream ended with the link.
func TestStorageHintLinkKeepsOneHintsStream(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	holder := newStorageHintTestHolder(t, clock)
	link, err := sidecar.NewStorageHolderLink(&sidecar.StorageHolderLinkArgs{Dial: holder.linkDial, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, err := link.KeepHints(t.Context(), nil, nil); err == nil {
		t.Fatal("hints with no lane")
	}
	lane := sidecar.NewPushHolderTestLane(t)
	first, err := link.KeepHints(t.Context(), lane.Lane, nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := link.KeepHints(t.Context(), lane.Lane, nil)
	if err != nil || again != first {
		t.Fatalf("a second dialer for one lane: %v", err)
	}
	storageHintTestAwait(t, first, "the reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if stats := holder.router.Stats(); stats.StreamCount != 1 {
		t.Fatalf("the holder serves %d streams", stats.StreamCount)
	}

	// a new generation's lane: the old dialer ends, the new one opens
	next := sidecar.NewPushHolderTestLane(t)
	second, err := link.KeepHints(t.Context(), next.Lane, nil)
	if err != nil || second == first {
		t.Fatalf("the new lane's dialer: %v", err)
	}
	storageHintTestAwait(t, second, "the new lane's reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	if stats := storageHintTestAwait(t, first, "the old stream's end", func(stats sidecar.StorageHintDialerStats) bool { return stats.LostCount == 1 }); stats.OpenCount != 1 {
		t.Fatalf("the old dialer opened again: %+v", stats)
	}

	// Retry reaches the dialer's wait: a refused dial redialed at once
	holder.refuse(errors.New("refused"))
	holder.drop()
	storageHintTestAwait(t, second, "a refusal", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 1 })
	if err := link.Retry(t.Context()); err != nil {
		t.Fatal(err)
	}
	storageHintTestAwait(t, second, "the retried refusal", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 2 })
	holder.refuse(nil)
	if err := link.Retry(t.Context()); err != nil {
		t.Fatal(err)
	}
	storageHintTestAwait(t, second, "the retried reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 2 })

	// the link's close ends it
	link.Close()
	holder.close()
	if stats := holder.router.Stats(); stats.StreamCount != 0 {
		t.Fatalf("the holder serves %d streams after the link closed", stats.StreamCount)
	}
	if _, err := link.KeepHints(t.Context(), next.Lane, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("hints on a closed link: %v", err)
	}
}

func TestStorageHintDialerRefusesWhatItCannotRun(t *testing.T) {
	lane := sidecar.NewPushHolderTestLane(t)
	link, err := sidecar.NewStorageHolderLink(&sidecar.StorageHolderLinkArgs{Dial: func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		return nil, errors.New("unused")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	dial := func(ctx context.Context) (net.Conn, error) { return nil, errors.New("unused") }
	settings := sidecar.DefaultSidecarStorageSettings()
	settings.Hints.FrameMaxByteCount = 0
	for name, args := range map[string]*sidecar.StorageHintDialerArgs{
		"no args":         nil,
		"no lane":         {Dial: dial},
		"no dial":         {Lane: lane.Lane},
		"a link and dial": {Link: link, Dial: dial, Lane: lane.Lane},
		"no frame":        {Dial: dial, Lane: lane.Lane, Settings: settings},
		"a retry of 0":    {Dial: dial, Lane: lane.Lane, Settings: &sidecar.SidecarStorageSettings{HolderRetryMaxInterval: time.Minute}},
		"a cap under it":  {Dial: dial, Lane: lane.Lane, Settings: &sidecar.SidecarStorageSettings{HolderRetryInterval: time.Minute, HolderRetryMaxInterval: time.Second}},
	} {
		if dialer, err := sidecar.NewStorageHintDialer(t.Context(), args); err == nil {
			dialer.Close()
			t.Errorf("%s: a dialer", name)
		}
	}
}
