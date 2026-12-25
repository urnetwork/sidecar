//go:build !sidecar_http && !js

// §6.8's client on the connect legs: the resident's PushReset and PushHint frames from ControlId over a
// platform carrier reach the machine through the dispatcher, Subscribe reaches the subscribers through
// the Subprotocol, a frame that does not decode asks for a resync, and the same frames from a peer are
// dropped at the source guard.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A push frame from ControlId, as the resident sends it.
func testPushFrame(t testing.TB, messageType protocol.MessageType, message proto.Message) *protocol.Envelope {
	t.Helper()
	body, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	envelope := testRequest(messageType, body)
	envelope.Flags = EnvelopeFlagNoReply
	return envelope
}

func TestPushClientTakesTheResidentsFrames(t *testing.T) {
	fixture := newTestSubprotocol(t, nil)
	if _, err := fixture.subprotocol.Subscribe(PushTopicTeam, func(notice PushNotice) {}); !errors.Is(err, ErrSidecarPushUnattached) {
		t.Fatalf("Subscribe with no client: %v", err)
	}
	fetches := make(chan struct{}, 16)
	client, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol,
		Store:       newTestPushStore(),
		Clock:       newTestEnvelopeClock(),
		Log:         NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		fetches <- struct{}{}
		return &protocol.PollResponse{Reset_: &protocol.PushReset{Epoch: 1, Complete: true}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	testAwait(t, fetches, "the first resync")
	notices := make(chan PushNotice, 16)
	remove, err := fixture.subprotocol.Subscribe(PushTopicTeam, func(notice PushNotice) {
		notices <- notice
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	platform := connect.Peer{TransportType: connect.TransportTypeH1}
	fixture.receive(connect.ControlId, testPushFrame(t, protocol.MessageType_PUSH_RESET, &protocol.PushReset{
		Epoch: 9, Complete: true, Versions: []*protocol.TopicVersion{{Topic: PushTopicTeam, Version: 3}},
	}), platform)
	if notice := testAwait(t, notices, "the reset's notice"); notice.Version != 3 || !notice.Resync {
		t.Errorf("notice %+v", notice)
	}
	fixture.receive(connect.ControlId, testPushFrame(t, protocol.MessageType_PUSH_HINT, &protocol.PushHint{
		Seq: 1, Topic: PushTopicTeam, Version: 4, Kind: 0x1201, Hint: []byte{2},
	}), platform)
	if notice := testAwait(t, notices, "the hint's notice"); notice.Version != 4 || notice.Resync || notice.Kind != 0x1201 {
		t.Errorf("notice %+v", notice)
	}
	if client.Version(PushTopicTeam) != 4 || !client.Consistent() {
		t.Errorf("team %d", client.Version(PushTopicTeam))
	}

	// a hint frame from a peer is dropped at the guard, verified or not
	peerId := connect.NewId()
	fixture.verify(peerId, "a")
	fixture.receive(peerId, testPushFrame(t, protocol.MessageType_PUSH_HINT, &protocol.PushHint{
		Seq: 2, Topic: PushTopicTeam, Version: 99,
	}), testNetworkPeer("a"))
	// and a frame that does not decode asks for a resync
	broken := testRequest(protocol.MessageType_PUSH_HINT, []byte{0xff})
	broken.Flags = EnvelopeFlagNoReply
	fixture.receive(connect.ControlId, broken, platform)
	testAwait(t, fetches, "the resync a broken frame asks for")
	if client.Version(PushTopicTeam) != 4 {
		t.Errorf("a peer's push applied: team %d", client.Version(PushTopicTeam))
	}
	if _, err := newPushClient(t.Context(), &PushClientEnv{Subprotocol: fixture.subprotocol, Store: newTestPushStore(), Clock: newTestEnvelopeClock()}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		return nil, ctx.Err()
	}); err == nil {
		t.Errorf("a second push client on one Subprotocol")
	}
}

// A burst of hints may fill the push's queue while the first of them is being taken. The resident counts the ones that
// found no place as delivered, and the last leaves no gap in seq, so the client asks for the versions, which show them.
func TestPushFrameItsQueueHasNoPlaceForIsAskedFor(t *testing.T) {
	fixture := newTestSubprotocol(t, func(env *SubprotocolEnv) { env.Settings.PeerQueueMessageCount = 1 })
	fetches := make(chan struct{}, 16)
	asked := false
	client, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol,
		Store:       newTestPushStore(),
		Clock:       newTestEnvelopeClock(),
		Log:         NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		fetches <- struct{}{}
		page := &protocol.PushReset{Epoch: 1, Complete: true}
		if asked {
			page.Epoch, page.Versions = 2, []*protocol.TopicVersion{
				{Topic: PushTopicTeam, Version: 3}, {Topic: PushTopicSock, Version: 5}, {Topic: PushTopicMail, Version: 7},
			}
		}
		asked = true
		return &protocol.PollResponse{Reset_: page}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	testAwait(t, fetches, "the first resync")

	held, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	mail := make(chan PushNotice, 4)
	for topic, callback := range map[string]PushNoticeFunction{
		PushTopicTeam: func(notice PushNotice) {
			held <- struct{}{}
			<-release
		},
		PushTopicMail: func(notice PushNotice) { mail <- notice },
	} {
		remove, err := client.Subscribe(topic, callback)
		if err != nil {
			t.Fatal(err)
		}
		defer remove()
	}
	hint := func(seq uint64, topic string, version uint64) {
		fixture.receive(connect.ControlId, testPushFrame(t, protocol.MessageType_PUSH_HINT, &protocol.PushHint{
			Seq: seq, Topic: topic, Version: version,
		}), connect.Peer{TransportType: connect.TransportTypeH1})
	}
	hint(1, PushTopicTeam, 3)
	testAwait(t, held, "the first hint's subscriber")
	hint(2, PushTopicSock, 5)
	if count := fixture.subprotocol.Stats().QueueFullCount; count != 0 {
		t.Fatalf("%d frames dropped with a place free", count)
	}
	hint(3, PushTopicMail, 7)
	if count := fixture.subprotocol.Stats().QueueFullCount; count != 1 {
		t.Fatalf("%d frames dropped, not the burst's last", count)
	}
	if notice := testAwait(t, mail, "the dropped hint's topic"); notice.Version != 7 || !notice.Resync {
		t.Errorf("notice %+v", notice)
	}
}

// The end of a reset says that the client has a new resident, which its key's listing is read for once: said too where the
// queue has no place for the reset, or it does not read, and never for a hint.
func TestPushResetItsQueueHasNoPlaceForIsAResidentsStart(t *testing.T) {
	fixture := newTestSubprotocol(t, func(env *SubprotocolEnv) { env.Settings.PeerQueueMessageCount = 1 })
	fetches, started := make(chan struct{}, 16), make(chan struct{}, 16)
	client, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol:     fixture.subprotocol,
		Store:           newTestPushStore(),
		Clock:           newTestEnvelopeClock(),
		Log:             NewNoopLogger(),
		ResidentStarted: func() { started <- struct{}{} },
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		fetches <- struct{}{}
		return &protocol.PollResponse{Reset_: &protocol.PushReset{Epoch: 1, Complete: true}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	testAwait(t, fetches, "the first resync")

	held, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	remove, err := client.Subscribe(PushTopicTeam, func(notice PushNotice) {
		select {
		case held <- struct{}{}:
		default:
		}
		<-release
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	receive := func(messageType protocol.MessageType, body proto.Message) {
		fixture.receive(connect.ControlId, testPushFrame(t, messageType, body), connect.Peer{TransportType: connect.TransportTypeH1})
	}
	receive(protocol.MessageType_PUSH_HINT, &protocol.PushHint{Seq: 1, Topic: PushTopicTeam, Version: 3})
	testAwait(t, held, "the first hint's subscriber")
	receive(protocol.MessageType_PUSH_HINT, &protocol.PushHint{Seq: 2, Topic: PushTopicSock, Version: 5})
	receive(protocol.MessageType_PUSH_HINT, &protocol.PushHint{Seq: 3, Topic: PushTopicMail, Version: 7})
	if count := fixture.subprotocol.Stats().QueueFullCount; count != 1 || len(started) != 0 {
		t.Fatalf("%d frames dropped, %d residents' starts told for a hint", count, len(started))
	}
	receive(protocol.MessageType_PUSH_RESET, &protocol.PushReset{Epoch: 2, Complete: true})
	if count := fixture.subprotocol.Stats().QueueFullCount; count != 2 || len(started) != 1 {
		t.Errorf("%d frames dropped, a resident's start told %d times for its reset", count, len(started))
	}
}

// A running Sidecar's generation carries a PushClient: a core hint from its resident reaches the core,
// which counts it as the bare resync it is at M1.
func TestCoreHintReachesTheSidecarThroughThePush(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(platform))
	platform.connected.Set(true)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOnline, 1))
	generation := sidecar.runningGeneration()
	if generation == nil {
		t.Fatal("no generation")
	}
	connectGeneration := generation.leg.(*sidecarConnectGeneration)
	notices := make(chan PushNotice, 8)
	remove, err := connectGeneration.subprotocol.Subscribe(PushTopicCore, func(notice PushNotice) {
		notices <- notice
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	platformPeer := connect.Peer{TransportType: connect.TransportTypeH1}
	for seq := uint64(1); seq <= 2; seq += 1 {
		connectGeneration.subprotocol.receive(connect.SourceId(connect.ControlId), testPushFrame(t, protocol.MessageType_PUSH_HINT, &protocol.PushHint{
			Seq: seq, Topic: PushTopicCore, Version: 10 + seq, Kind: uint32(protocol.MessageType_CORE_HINT), Hint: []byte{0x08, 0x02},
		}), platformPeer)
		for {
			if notice := testAwait(t, notices, "core's notice"); notice.Version == 10+seq {
				break
			}
		}
	}
	// the second notice came after every subscriber of the first had run, on the one push goroutine
	if count := sidecar.Stats().CoreHintCount; count < 1 {
		t.Errorf("core hints %d", count)
	}
}
