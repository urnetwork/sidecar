//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageHintRouter (§11.13.1's hints row, D-PROTO-24): a client's table as pushservice's hint script keeps it, a
// version never lowered and a clock topic raised past it; a stream's reset from the table in parts under one epoch,
// then each hint with a seq one past the last; HintSidecars through each sidecar's newest stream; a stream that falls
// behind reset, and one its client replaced; a client with no stream forgotten when its life is over or its room is
// needed; streams for admitted peers alone; and the hints the format refuses.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/pushservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The router's defaults with each hint sent at once, so a test reads every hint as it is given: the batches are
// storage_hints_test.go's.
func storageTestUncoalesced() *sidecar.StorageHintRouterSettings {
	settings := sidecar.DefaultStorageHintRouterSettings()
	settings.CoalesceInterval = 0
	return settings
}

// An admitted peer of the store, as the stream server classifies it.
func storageTestAdmittedPeer(networkId sidecar.Id) *sidecar.StoragePeer {
	return &sidecar.StoragePeer{
		NetworkId: networkId,
		ClientId:  sidecar.NewId(),
		SidecarId: sidecar.NewId(),
		Class:     sidecar.StoragePeerAdmitted,
	}
}

// The next frame, failing the test when none is queued.
func storageTestNextFrame(t *testing.T, stream *sidecar.StorageHintStream) *sidecar.StorageHintFrame {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	frame, err := stream.Next(ctx)
	if err != nil {
		t.Fatalf("no frame queued: %v", err)
	}
	return frame
}

// Whether the stream holds nothing more: Next on a done ctx answers that ctx's error.
func storageTestNoFrame(t *testing.T, stream *sidecar.StorageHintStream) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if frame, err := stream.Next(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a frame %+v, %v where none is queued", frame, err)
	}
}

// How the stream ended, its frames read past, or a done ctx's error where it has not: never a wait.
func storageTestStreamEnd(t *testing.T, stream *sidecar.StorageHintStream) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for {
		if _, err := stream.Next(ctx); err != nil {
			return err
		}
	}
}

// One hint, as an engine gives it.
func storageTestHint(topic string, version uint64, body string) *sidecar.ClientHint {
	return &sidecar.ClientHint{Topic: topic, Version: version, Kind: 7, Body: []byte(body)}
}

func TestStoragePushFansHintsOutToTheClientsStreams(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	reset := storageTestNextFrame(t, stream).Reset
	if reset == nil || !reset.GetComplete() || len(reset.GetVersions()) != 0 {
		t.Fatalf("the first frame %+v, want an empty complete reset", reset)
	}
	repoTopic := sidecar.PushTopicEvs(sidecar.NewId())
	other := storageTestAdmittedPeer(networkId)
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(other.ClientId)}, storageTestHint(repoTopic, 3, "other")); err != nil {
		t.Fatal(err)
	}
	storageTestNoFrame(t, stream)
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId), connect.Id(other.ClientId)}, storageTestHint(repoTopic, 5, "mine")); err != nil {
		t.Fatal(err)
	}
	hint := storageTestNextFrame(t, stream).Hint
	if hint == nil || hint.GetSeq() != 1 || hint.GetTopic() != repoTopic || hint.GetVersion() != 5 || hint.GetKind() != 7 || string(hint.GetHint()) != "mine" {
		t.Fatalf("the hint %+v", hint)
	}
	storageTestNoFrame(t, stream)
	if stats := router.Stats(); stats.HintCount != 3 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestStoragePushResetsCarryTheTableInParts(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	topics := []string{}
	for i := 0; i < 100; i += 1 {
		topic := sidecar.PushTopicEvs(sidecar.NewId())
		topics = append(topics, topic)
		if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(topic, uint64(i+1), "")); err != nil {
			t.Fatal(err)
		}
	}
	// a later hint of a topic raises its version in the table
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(topics[0], 1000, "")); err != nil {
		t.Fatal(err)
	}
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]uint64{}
	names := []string{}
	epoch := uint64(0)
	for i, want := range []int{48, 48, 4} {
		reset := storageTestNextFrame(t, stream).Reset
		if reset == nil || len(reset.GetVersions()) != want || reset.GetComplete() != (i == 2) {
			t.Fatalf("part %d: %d versions, complete %v", i, len(reset.GetVersions()), reset.GetComplete())
		}
		if i == 0 {
			epoch = reset.GetEpoch()
		} else if reset.GetEpoch() != epoch {
			t.Fatalf("part %d's epoch %d, the run's %d", i, reset.GetEpoch(), epoch)
		}
		for _, version := range reset.GetVersions() {
			versions[version.GetTopic()] = version.GetVersion()
			names = append(names, version.GetTopic())
		}
	}
	if !slices.IsSorted(names) || len(versions) != 100 {
		t.Fatalf("%d topics, sorted %v", len(versions), slices.IsSorted(names))
	}
	for i, topic := range topics {
		want := uint64(i + 1)
		if i == 0 {
			want = 1000
		}
		if versions[topic] != want {
			t.Fatalf("%s at %d, want %d", topic, versions[topic], want)
		}
	}
	storageTestNoFrame(t, stream)
	// another stream of the client starts another run
	second, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	if reset := storageTestNextFrame(t, second).Reset; reset == nil || reset.GetEpoch() == epoch {
		t.Fatalf("a second stream's reset %+v", reset)
	}
}

func TestStoragePushNeverLowersAVersion(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	storageTestNextFrame(t, stream)
	repoTopic := sidecar.PushTopicEvs(sidecar.NewId())
	clientIds := []connect.Id{connect.Id(peer.ClientId)}
	for _, step := range []struct {
		hint *sidecar.ClientHint
		want uint64
	}{
		{hint: storageTestHint(repoTopic, 10, ""), want: 10},
		// a lower push sequence carries the stored one: never a fall
		{hint: storageTestHint(repoTopic, 5, ""), want: 10},
		{hint: storageTestHint(repoTopic, 11, ""), want: 11},
		// the team log's position is durable: the same
		{hint: storageTestHint(sidecar.PushTopicTeam, 7, ""), want: 7},
		{hint: storageTestHint(sidecar.PushTopicTeam, 6, ""), want: 7},
		// gkm's clock is raised one past the stored value, so a second writer's hint is never stale
		{hint: storageTestHint(sidecar.PushTopicGkm, 100, ""), want: 100},
		{hint: storageTestHint(sidecar.PushTopicGkm, 50, ""), want: 101},
		{hint: storageTestHint(sidecar.PushTopicGkm, 101, ""), want: 102},
	} {
		if err := router.Hint(context.Background(), clientIds, step.hint); err != nil {
			t.Fatal(err)
		}
		if hint := storageTestNextFrame(t, stream).Hint; hint.GetVersion() != step.want {
			t.Fatalf("%s at %d went out at %d, want %d", step.hint.Topic, step.hint.Version, hint.GetVersion(), step.want)
		}
	}
}

func TestStoragePushNumbersEachStreamsHintsInOrder(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	first, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	storageTestNextFrame(t, first)
	for i := 1; i <= 3; i += 1 {
		if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(sidecar.PushTopicMail, uint64(i), "")); err != nil {
			t.Fatal(err)
		}
	}
	// a stream opened later starts its own count after its reset
	second, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	storageTestNextFrame(t, second)
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(sidecar.PushTopicMail, 4, "")); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 4; i += 1 {
		if hint := storageTestNextFrame(t, first).Hint; hint.GetSeq() != i || hint.GetVersion() != i {
			t.Fatalf("the first stream's hint %d: %+v", i, hint)
		}
	}
	if hint := storageTestNextFrame(t, second).Hint; hint.GetSeq() != 1 || hint.GetVersion() != 4 {
		t.Fatalf("the second stream's first hint %+v", hint)
	}
}

func TestStoragePushHintSidecarsReachEachSidecarsNewestClient(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	// a sidecar no stream named yet is lost, counted
	if err := router.HintSidecars(context.Background(), []connect.Id{connect.Id(peer.SidecarId)}, storageTestHint(sidecar.PushTopicTeam, 1, "")); err != nil {
		t.Fatal(err)
	}
	if stats := router.Stats(); stats.UnresolvedCount != 1 || stats.HintCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
	old, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	storageTestNextFrame(t, old)
	// the sidecar comes back on a new client: its newest stream's
	moved := *peer
	moved.ClientId = sidecar.NewId()
	current, err := router.OpenStream(&moved)
	if err != nil {
		t.Fatal(err)
	}
	storageTestNextFrame(t, current)
	if err := router.HintSidecars(context.Background(), []connect.Id{connect.Id(peer.SidecarId)}, storageTestHint(sidecar.PushTopicTeam, 2, "")); err != nil {
		t.Fatal(err)
	}
	if hint := storageTestNextFrame(t, current).Hint; hint.GetTopic() != sidecar.PushTopicTeam || hint.GetVersion() != 2 {
		t.Fatalf("the sidecar's hint %+v", hint)
	}
	storageTestNoFrame(t, old)
}

func TestStoragePushResetsAStreamThatFallsBehind(t *testing.T) {
	networkId := sidecar.NewId()
	settings := storageTestUncoalesced()
	settings.StreamQueueMaxCount = 3
	router := sidecar.NewStorageHintRouter(nil, settings)
	peer := storageTestAdmittedPeer(networkId)
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i += 1 {
		if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(sidecar.PushTopicEvs(sidecar.NewId()), uint64(i), "")); err != nil {
			t.Fatal(err)
		}
	}
	if err := storageTestStreamEnd(t, stream); !errors.Is(err, sidecar.ErrStorageHintStreamReset) {
		t.Fatalf("a stream past its queue: %v", err)
	}
	if stats := router.Stats(); stats.ResetCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
	// the client's next stream starts from a reset holding all four
	again, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	if reset := storageTestNextFrame(t, again).Reset; reset == nil || len(reset.GetVersions()) != 4 || !reset.GetComplete() {
		t.Fatalf("the new stream's reset %+v", reset)
	}
}

func TestStoragePushOpensStreamsForAdmittedPeersAlone(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	for _, class := range []sidecar.StoragePeerClass{0, sidecar.StoragePeerUnadmitted, sidecar.StoragePeerMemberDevice, sidecar.StoragePeerPaired} {
		peer := storageTestAdmittedPeer(networkId)
		peer.Class = class
		if _, err := router.OpenStream(peer); err == nil {
			t.Fatalf("a %s peer got a hints stream", class)
		}
	}
	if _, err := router.OpenStream(&sidecar.StoragePeer{NetworkId: networkId, Class: sidecar.StoragePeerAdmitted}); err == nil {
		t.Fatal("a peer with no client got a hints stream")
	}
}

func TestStoragePushRefusesHintsTheFormatRefuses(t *testing.T) {
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	clientIds := []connect.Id{connect.Id(sidecar.NewId())}
	long := make([]byte, 257)
	for _, hint := range []*sidecar.ClientHint{
		nil,
		{Topic: "not-a-topic", Version: 1},
		{Topic: "evs:not-an-id", Version: 1},
		{Topic: sidecar.PushTopicTeam, Version: 0},
		{Topic: sidecar.PushTopicTeam, Version: 1, Body: long},
	} {
		if err := router.Hint(context.Background(), clientIds, hint); !errors.Is(err, sidecar.ErrStorageHintInvalid) {
			t.Fatalf("%+v: %v", hint, err)
		}
		if err := router.HintSidecars(context.Background(), clientIds, hint); !errors.Is(err, sidecar.ErrStorageHintInvalid) {
			t.Fatalf("by sidecar, %+v: %v", hint, err)
		}
	}
	if err := router.Hint(context.Background(), clientIds, &sidecar.ClientHint{Topic: sidecar.PushTopicTeam, Version: 1, Body: long[:256]}); err != nil {
		t.Fatalf("256 B: %v", err)
	}
}

func TestStoragePushCloseEndsTheStream(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	storageTestNextFrame(t, stream)
	nexts := make(chan error, 1)
	go func() {
		_, err := stream.Next(context.Background())
		nexts <- err
	}()
	stream.Close()
	if err := storageTestReceive(t, nexts); !errors.Is(err, sidecar.ErrStorageHintStreamClosed) {
		t.Fatalf("a waiting Next answered %v", err)
	}
	// a closed stream takes no more hints, and the router keeps the client's table
	if err := router.Hint(context.Background(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(sidecar.PushTopicDns, 9, "")); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Next(context.Background()); !errors.Is(err, sidecar.ErrStorageHintStreamClosed) {
		t.Fatalf("Next after the close: %v", err)
	}
	again, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	reset := storageTestNextFrame(t, again).Reset
	if want := []*protocol.TopicVersion{{Topic: sidecar.PushTopicDns, Version: 9}}; reset == nil || fmt.Sprint(reset.GetVersions()) != fmt.Sprint(want) {
		t.Fatalf("the table after a close: %+v", reset)
	}
}

// A stream for peer whose reset is read.
func storageTestOpenStream(t *testing.T, router *sidecar.StorageHintRouter, peer *sidecar.StoragePeer) *sidecar.StorageHintStream {
	t.Helper()
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	if reset := storageTestNextFrame(t, stream).Reset; reset == nil || !reset.GetComplete() {
		t.Fatalf("the first frame %+v, want a complete reset", reset)
	}
	return stream
}

// The versions a new stream of peer's starts from, the stream closed.
func storageTestResetVersions(t *testing.T, router *sidecar.StorageHintRouter, peer *sidecar.StoragePeer) map[string]uint64 {
	t.Helper()
	stream, err := router.OpenStream(peer)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	versions := map[string]uint64{}
	for {
		reset := storageTestNextFrame(t, stream).Reset
		if reset == nil {
			t.Fatal("a hint before the reset was complete")
		}
		for _, version := range reset.GetVersions() {
			versions[version.GetTopic()] = version.GetVersion()
		}
		if reset.GetComplete() {
			return versions
		}
	}
}

// A hint of a topic of its own to each client named, failing the test on an error.
func storageTestHintTo(t *testing.T, router *sidecar.StorageHintRouter, topic string, peers ...*sidecar.StoragePeer) {
	t.Helper()
	clientIds := []connect.Id{}
	for _, peer := range peers {
		clientIds = append(clientIds, connect.Id(peer.ClientId))
	}
	if err := router.Hint(context.Background(), clientIds, storageTestHint(topic, 1, "")); err != nil {
		t.Fatal(err)
	}
}

func TestStoragePushForgetsAnIdleClientAtTheEndOfItsLife(t *testing.T) {
	networkId := sidecar.NewId()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	router := sidecar.NewStorageHintRouter(clock, storageTestUncoalesced())
	idle, streaming := storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId)
	stream := storageTestOpenStream(t, router, streaming)
	storageTestHintTo(t, router, sidecar.PushTopicMail, idle, streaming)
	storageTestNextFrame(t, stream)
	lifetime := sidecar.DefaultStorageHintRouterSettings().ClientIdleLifetime
	clock.Advance(lifetime - time.Millisecond)
	if versions := storageTestResetVersions(t, router, idle); versions[sidecar.PushTopicMail] != 1 {
		t.Fatalf("a client within its life: %v", versions)
	}
	// its stream's end starts its life again; past it the client is forgotten, one with a stream open is not
	clock.Advance(lifetime)
	if versions := storageTestResetVersions(t, router, idle); len(versions) != 0 {
		t.Fatalf("an idle client past its life: %v", versions)
	}
	stream.Close()
	if versions := storageTestResetVersions(t, router, streaming); versions[sidecar.PushTopicMail] != 1 {
		t.Fatalf("a client whose stream just ended: %v", versions)
	}
	// and no call of its own is needed: another client's hint sweeps it out
	before := router.Stats()
	clock.Advance(2 * lifetime)
	storageTestHintTo(t, router, sidecar.PushTopicMail, storageTestAdmittedPeer(networkId))
	if after := router.Stats(); after.ForgottenCount != before.ForgottenCount+2 || after.ClientCount != 1 {
		t.Fatalf("swept from %+v to %+v", before, after)
	}
}

// A client whose life ends between two sweeps is forgotten as its next stream opens.
func TestStoragePushForgetsAnIdleClientBetweenSweeps(t *testing.T) {
	networkId := sidecar.NewId()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	router := sidecar.NewStorageHintRouter(clock, storageTestUncoalesced())
	halfLifetime := sidecar.DefaultStorageHintRouterSettings().ClientIdleLifetime / 2
	first, second := storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId)
	// the first sweep, and the second client half a life after it
	storageTestHintTo(t, router, sidecar.PushTopicMail, first)
	clock.Advance(halfLifetime)
	storageTestHintTo(t, router, sidecar.PushTopicMail, second)
	// the next sweep, which forgets the first and finds the second within its life
	clock.Advance(halfLifetime)
	storageTestHintTo(t, router, sidecar.PushTopicTeam, first)
	if stats := router.Stats(); stats.ForgottenCount != 1 || stats.ClientCount != 2 {
		t.Fatalf("stats %+v at the second sweep", stats)
	}
	// the second's life ends with the sweep after that still to come
	clock.Advance(halfLifetime)
	if versions := storageTestResetVersions(t, router, second); len(versions) != 0 {
		t.Fatalf("a client past its life: %v", versions)
	}
	if versions := storageTestResetVersions(t, router, first); len(versions) != 1 || versions[sidecar.PushTopicTeam] != 1 {
		t.Fatalf("a client within its life: %v", versions)
	}
}

func TestStoragePushForgetsTheClientTouchedLongestAgoForRoom(t *testing.T) {
	networkId := sidecar.NewId()
	settings := storageTestUncoalesced()
	settings.ClientOverheadByteCount = 1000
	settings.TopicOverheadByteCount = 100
	// three clients of one topic each
	topicByteCount := int64(len(sidecar.PushTopicMail)) + 100
	settings.TableMaxByteCount = 3 * (1000 + topicByteCount)
	router := sidecar.NewStorageHintRouter(nil, settings)
	streaming, first, second := storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId)
	// the oldest holds a stream, so it is not the one forgotten
	storageTestOpenStream(t, router, streaming)
	storageTestHintTo(t, router, sidecar.PushTopicMail, streaming, first, second)
	if stats := router.Stats(); stats.TableByteCount != settings.TableMaxByteCount || stats.ForgottenCount != 0 {
		t.Fatalf("stats %+v at the bound", stats)
	}
	storageTestHintTo(t, router, sidecar.PushTopicMail, storageTestAdmittedPeer(networkId))
	if stats := router.Stats(); stats.ForgottenCount != 1 || stats.ClientCount != 3 || stats.TableByteCount != settings.TableMaxByteCount {
		t.Fatalf("stats %+v past the bound", stats)
	}
	if versions := storageTestResetVersions(t, router, second); versions[sidecar.PushTopicMail] != 1 {
		t.Fatalf("the client touched later: %v", versions)
	}
	if versions := storageTestResetVersions(t, router, first); len(versions) != 0 {
		t.Fatalf("the client touched longest ago: %v", versions)
	}
}

func TestStoragePushSendsATopicItHasNoRoomToKeep(t *testing.T) {
	networkId := sidecar.NewId()
	settings := storageTestUncoalesced()
	settings.ClientOverheadByteCount = 1000
	settings.TopicOverheadByteCount = 100
	settings.TableMaxByteCount = 1000 + int64(len(sidecar.PushTopicMail)) + 100
	router := sidecar.NewStorageHintRouter(nil, settings)
	peer := storageTestAdmittedPeer(networkId)
	stream := storageTestOpenStream(t, router, peer)
	for _, topic := range []string{sidecar.PushTopicMail, sidecar.PushTopicTeam} {
		storageTestHintTo(t, router, topic, peer)
		if hint := storageTestNextFrame(t, stream).Hint; hint.GetTopic() != topic || hint.GetVersion() != 1 {
			t.Fatalf("%s went out as %+v", topic, hint)
		}
	}
	if stats := router.Stats(); stats.UnkeptCount != 1 || stats.TableByteCount != settings.TableMaxByteCount {
		t.Fatalf("stats %+v", stats)
	}
	if versions := storageTestResetVersions(t, router, peer); len(versions) != 1 || versions[sidecar.PushTopicMail] != 1 {
		t.Fatalf("the next reset %v, want the kept topic alone", versions)
	}
	// a client the table has no room for opens no stream, and its hint is lost, as its resync covers
	other := storageTestAdmittedPeer(networkId)
	storageTestHintTo(t, router, sidecar.PushTopicMail, other)
	if _, err := router.OpenStream(other); err == nil {
		t.Fatal("a stream for a client the table has no room for")
	}
}

func TestStoragePushEndsTheStreamItsClientReplaced(t *testing.T) {
	networkId := sidecar.NewId()
	router := sidecar.NewStorageHintRouter(nil, storageTestUncoalesced())
	peer := storageTestAdmittedPeer(networkId)
	streams := []*sidecar.StorageHintStream{}
	for range 3 {
		streams = append(streams, storageTestOpenStream(t, router, peer))
	}
	if err := storageTestStreamEnd(t, streams[0]); !errors.Is(err, sidecar.ErrStorageHintStreamReset) {
		t.Fatalf("the client's oldest stream of three: %v", err)
	}
	storageTestHintTo(t, router, sidecar.PushTopicMail, peer)
	for _, stream := range streams[1:] {
		if hint := storageTestNextFrame(t, stream).Hint; hint.GetTopic() != sidecar.PushTopicMail {
			t.Fatalf("a newer stream's hint %+v", hint)
		}
	}
	if stats := router.Stats(); stats.StreamCount != 2 || stats.ResetCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
	// closing the replaced one changes nothing, and each of the others' ends counts once
	for _, stream := range []*sidecar.StorageHintStream{streams[0], streams[1], streams[1], streams[2]} {
		stream.Close()
	}
	if stats := router.Stats(); stats.StreamCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestStoragePushBoundsItsStreams(t *testing.T) {
	networkId := sidecar.NewId()
	settings := storageTestUncoalesced()
	settings.StreamMaxCount = 2
	router := sidecar.NewStorageHintRouter(nil, settings)
	first, second := storageTestAdmittedPeer(networkId), storageTestAdmittedPeer(networkId)
	stream := storageTestOpenStream(t, router, first)
	storageTestOpenStream(t, router, second)
	if _, err := router.OpenStream(storageTestAdmittedPeer(networkId)); err == nil {
		t.Fatal("a third stream past the bound")
	}
	// one that ends makes room
	stream.Close()
	storageTestOpenStream(t, router, storageTestAdmittedPeer(networkId))
}

// §6.8's wire limits are pushservice's, which the root cannot import.
func TestStoragePushLimitsArePushservices(t *testing.T) {
	format := pushservice.DefaultPushFormatSettings()
	settings := storageTestUncoalesced()
	if settings.HintMaxByteCount != format.MaxHintByteCount || settings.ResetPartVersionMaxCount != format.ResetPartVersionCount {
		t.Fatalf("%d B and %d versions, pushservice's %d and %d", settings.HintMaxByteCount, settings.ResetPartVersionMaxCount, format.MaxHintByteCount, format.ResetPartVersionCount)
	}
}
