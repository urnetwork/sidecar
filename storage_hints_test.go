//go:build !sidecar_http && !sidecar_page && !ios_extension

// A holder's hints on evs/store (§6.8's Local stores, §9.9's kind 2; D-PROTO-24): a lease's commit reaching its
// subscriber within the 100 ms batch on a fake clock, the batch coalesced as §6.8's listener coalesces, a reconnect's
// reset carrying what moved, overflow closing the stream, team never lowered, and the router's limits from
// SidecarStorageSettings.Hints.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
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

func TestStorageHintSettingsReachTheRouter(t *testing.T) {
	settings := sidecar.DefaultSidecarStorageSettings()
	router := sidecar.StorageHintRouterSettingsOf(settings)
	if router.CoalesceInterval != 100*time.Millisecond || router.TopicHintBodyCount != 64 || router.StreamQueueMaxCount != 1024 || router.ClientIdleLifetime != time.Hour || router.StreamMaxCount != 1024 {
		t.Fatalf("router settings %+v", router)
	}
	if settings.Hints.FrameMaxByteCount != 64*1024 {
		t.Fatalf("hints settings %+v", settings.Hints)
	}
	settings.Hints.CoalesceInterval = 7 * time.Millisecond
	settings.Hints.ClientIdleLifetime = 2 * time.Minute
	settings.ListenStreamCount = 9
	router = sidecar.StorageHintRouterSettingsOf(settings)
	if router.CoalesceInterval != 7*time.Millisecond || router.ClientIdleLifetime != 2*time.Minute || router.StreamMaxCount != 9 {
		t.Fatalf("router settings %+v", router)
	}
}
