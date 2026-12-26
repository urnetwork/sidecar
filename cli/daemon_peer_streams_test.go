package cli

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

const testUrPeerStreamTarget = "test-peer-stream"

// A device's end of the streams of a test: its dispatcher, listening on one target of the test's own that judges
// nobody, so that only the dispatcher's own rule ends a stream.
type testUrPeerStreams struct {
	ready    chan *sidecar.Subprotocol
	accepted chan *sidecar.SubprotocolStream
}

func (self *testUrPeerStreams) Name() string { return "test-peer-streams" }
func (self *testUrPeerStreams) Close()       {}

func (self *testUrPeerStreams) Attach(env *sidecar.SidecarEnv) error {
	_, err := env.Subprotocol.Listen(testUrPeerStreamTarget, func(ctx context.Context, incoming *sidecar.StreamIncoming) error {
		self.accepted <- incoming.Stream
		return nil
	})
	if err != nil {
		return err
	}
	select {
	case self.ready <- env.Subprotocol:
	default:
	}
	return nil
}

func newTestUrPeerStreams(t *testing.T, ctx context.Context, running *sidecar.Sidecar) (*testUrPeerStreams, *sidecar.Subprotocol) {
	t.Helper()
	streams := &testUrPeerStreams{ready: make(chan *sidecar.Subprotocol, 1), accepted: make(chan *sidecar.SubprotocolStream, 4)}
	if _, err := running.AddComponent(streams); err != nil {
		t.Fatal(err)
	}
	select {
	case dispatcher := <-streams.ready:
		return streams, dispatcher
	case <-ctx.Done():
		t.Fatal("the device runs no dispatcher")
	}
	return nil, nil
}

// The daemon's streams with another device end once the network suspends that device, and once it removes one, whoever
// opened them, while its stream with a device that stays runs on. The daemon hosts its network and follows its log as
// ur daemon does, and nothing but that log tells it.
func TestDaemonStreamsEndWithTheOtherDevicesRights(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	settings := enginenet.DefaultEnginesSettings()
	settings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, net, settings)
	instance, err := net.StartInstance("streams", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	engines.OpenNetwork(networkId)
	engines.Api().SetPersonalOwner(networkId, sidecar.NewId())
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := startUrConfigFollower(running, sidecar.NewNoopLogger()).WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := (&urDaemonNetwork{daemon: daemon}).addSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
	})
	own, dispatcher := newTestUrPeerStreams(t, ctx, running)
	post := func(kind bridge.SignedType, body func(header *bridge.StatementHeader) proto.Message) {
		t.Helper()
		pin, err := engines.PostStatement(ctx, running, kind, body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.WaitFor(ctx, pin.GetVersion()); err != nil {
			t.Fatal(err)
		}
	}

	type peerDevice struct {
		name       string
		id         sidecar.Id
		dispatcher *sidecar.Subprotocol
		// the daemon's ends of a stream it opened to the device, and of one the device opened to it
		streams []*sidecar.SubprotocolStream
		// the device's end of the first
		far *sidecar.SubprotocolStream
	}
	accept := func(streams *testUrPeerStreams) *sidecar.SubprotocolStream {
		t.Helper()
		select {
		case stream := <-streams.accepted:
			t.Cleanup(func() { stream.Close() })
			return stream
		case <-ctx.Done():
			t.Fatal("no stream was accepted")
		}
		return nil
	}
	open := func(from *sidecar.Subprotocol, to *sidecar.Sidecar) (*sidecar.SubprotocolStream, error) {
		return from.OpenStream(ctx, to.Identity().ClientId, &sidecar.StreamOpenRequest{Target: testUrPeerStreamTarget})
	}
	device := func(name string) (*peerDevice, *sidecar.Sidecar) {
		t.Helper()
		host, err := net.AddSidecarIn(name, networkId, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(host.Close)
		other := host.Sidecar()
		identity := other.Identity()
		post(bridge.SignedType_SIGNED_SIDECAR_ADMIT, func(header *bridge.StatementHeader) proto.Message {
			return &protocol.SidecarAdmit{Header: header, NetworkId: networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
				MemberId: client.State().Genesis().GetOwnerMemberId(), IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: "mldsa65-ed25519"}
		})
		t.Cleanup(other.InstallAuthority(client.Authority()))
		theirs, theirDispatcher := newTestUrPeerStreams(t, ctx, other)
		peer := &peerDevice{name: name, id: identity.SidecarId, dispatcher: theirDispatcher}
		opened, err := open(dispatcher, other)
		if err != nil {
			t.Fatalf("a stream to the %s device: %v", name, err)
		}
		t.Cleanup(func() { opened.Close() })
		peer.far = accept(theirs)
		back, err := open(theirDispatcher, running)
		if err != nil {
			t.Fatalf("a stream from the %s device: %v", name, err)
		}
		t.Cleanup(func() { back.Close() })
		peer.streams = []*sidecar.SubprotocolStream{opened, accept(own)}
		return peer, other
	}
	suspended, suspendedSidecar := device("suspended")
	removed, _ := device("removed")
	staying, _ := device("staying")

	// what the daemon's two streams with a device end with, once the keepalive has read the log's new state
	ended := func(peer *peerDevice) {
		t.Helper()
		net.Clock().Advance(sidecar.DefaultSidecarProtocolSettings().PingTimeout)
		for i, stream := range peer.streams {
			read := make(chan error, 1)
			go func() {
				_, err := stream.Read(make([]byte, 1))
				read <- err
			}()
			select {
			case err := <-read:
				var reset *sidecar.StreamResetError
				if !errors.As(err, &reset) || reset.Code != protocol.StreamResetCode_RST_REVOKED {
					t.Errorf("stream %d with the %s device ended with %v", i, peer.name, err)
				}
			case <-time.After(urTestTimeout):
				t.Fatalf("stream %d with the %s device stays open", i, peer.name)
			}
		}
	}
	stands := func(peer *peerDevice) {
		t.Helper()
		if _, err := peer.streams[0].Write([]byte("on")); err != nil {
			t.Fatalf("the stream with the %s device: %v", peer.name, err)
		}
		got := make([]byte, 2)
		if _, err := io.ReadFull(peer.far, got); err != nil || string(got) != "on" {
			t.Fatalf("the %s device read %q, %v", peer.name, got, err)
		}
	}
	for _, peer := range []*peerDevice{suspended, removed, staying} {
		stands(peer)
	}

	post(bridge.SignedType_SIGNED_SUSPEND, func(header *bridge.StatementHeader) proto.Message {
		return &bridge.Suspend{Header: header, Subject: suspended.id.Bytes(), SuspendId: sidecar.NewId().Bytes()}
	})
	ended(suspended)
	stands(removed)
	stands(staying)
	if _, err := open(dispatcher, suspendedSidecar); err == nil {
		t.Error("the daemon opened a stream to a suspended device")
	}
	if _, err := open(suspended.dispatcher, running); err == nil {
		t.Error("a suspended device opened a stream to the daemon")
	}

	post(bridge.SignedType_SIGNED_SIDECAR_REVOKE, func(header *bridge.StatementHeader) proto.Message {
		return &bridge.SidecarRevoke{Header: header, SidecarId: removed.id.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED}
	})
	ended(removed)
	stands(staying)
}
