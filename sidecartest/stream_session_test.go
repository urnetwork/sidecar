package sidecartest

// QD-1864 on T2 (D-PROTO-28; §6.4's session proof and Hello endings, §6.7): a sidecar stream's frames are held to the
// session its open went on, at an epoch a Hello proved (stream_session.go). Over two real connect clients, a's first
// send to b on connect's stream lane starts a new send sequence there, which restarts a's handshake with b, so their
// session moves to a new epoch. That send is the stream's own open where the two may go direct, as they do by default
// (SidecarProtocolSettings.EnablePeerP2p), and a send beside a stream that rides the plain lane where they may not. In
// both the stream carries bytes both ways after it, a's fresh Hello having proved the new epoch at once, with nothing
// reset and nothing dropped.

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Writes data on from and reads it whole at to within testStreamTimeout in real time.
func testStreamSessionCarries(t *testing.T, from *sidecar.SubprotocolStream, to *sidecar.SubprotocolStream, data string) {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := from.Write([]byte(data))
		written <- err
	}()
	read := make([]byte, len(data))
	if err := testStreamReadFull(t, to, read); err != nil || string(read) != data {
		t.Fatalf("read %q, %v; want %q", read, err, data)
	}
	if err := testStreamWritten(t, written); err != nil {
		t.Fatalf("the write of %q: %v", data, err)
	}
}

// Bytes both ways on a's stream to b, once both ends hold the epoch after first, which the caller's send began; helloCount
// is what a had run for its streams before that send. The new epoch has a fresh Hello of a's own and nothing reset.
func testStreamCarriesPastEpoch(t *testing.T, a *SubprotocolSidecar, b *SubprotocolSidecar, opened *sidecar.SubprotocolStream, stream *sidecar.SubprotocolStream, first connect.Id, helloCount uint64) {
	t.Helper()
	testAwaitSessionEpochMoved(t, a.Client().Client, b.Client().Client, first)
	testStreamSessionCarries(t, opened, stream, "after the new epoch")
	testStreamSessionCarries(t, stream, opened, "and back after it")

	aStats, bStats := a.Subprotocol().StreamStats(), b.Subprotocol().StreamStats()
	if aStats.SessionHelloCount <= helloCount {
		t.Errorf("a proved its session with b afresh %d times", aStats.SessionHelloCount-helloCount)
	}
	if bStats.SessionHelloCount != 0 {
		t.Errorf("b, the acceptor, started %d Hellos for the stream", bStats.SessionHelloCount)
	}
	for _, c := range []struct {
		name  string
		stats sidecar.SubprotocolStreamStats
	}{{name: "a", stats: aStats}, {name: "b", stats: bStats}} {
		if c.stats.LocalResetCount != 0 || c.stats.IdentityResetCount != 0 || c.stats.SessionDroppedFrameCount != 0 {
			t.Errorf("%s: stats %+v", c.name, c.stats)
		}
	}
	t.Logf("a held %d frames, b held %d, a ran %d Hellos for the stream", aStats.SessionHeldFrameCount, bStats.SessionHeldFrameCount, aStats.SessionHelloCount)
}

// The stream outlives its session's new epoch under a fresh Hello, the real route end to end: OpenStream, Write and
// Read on the sidecars' dispatchers over connect's sessions on the Net's exchange. With direct connections off no send of
// the sidecars' own takes the stream lane, so the Ping below is the first there and it alone begins the new epoch. With
// them on the stream's open would have begun it already, and could have ended it before first is read.
func TestStreamCarriesBytesAcrossANewEpochOfItsSession(t *testing.T) {
	_, a, b, accepted := newTestStreamPairWith(t, func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.ProtocolSettings.EnablePeerP2p = false
		return settings
	})
	opened, stream := testOpenStream(t, a, b, accepted)
	testStreamSessionCarries(t, opened, stream, "before the new epoch")
	testStreamSessionCarries(t, stream, opened, "back before it")
	helloCount := a.Subprotocol().StreamStats().SessionHelloCount

	first := testSessionEpoch(t, a.Client().Client, b.ClientId())
	// a NO_REPLY Ping, which b drops unanswered, on connect's stream lane: a new send sequence of a's toward b
	ping, err := proto.Marshal(&protocol.Envelope{
		Version:   sidecar.WireVersionMajor,
		Type:      uint32(protocol.MessageType_PING),
		RequestId: 1,
		Flags:     sidecar.EnvelopeFlagNoReply,
	})
	if err != nil {
		t.Fatal(err)
	}
	sent, err := a.Client().Client.SendSubprotocolBytesWithTimeout(connect.SubprotocolId(sidecar.SubprotocolId), ping, b.ClientId(),
		func(error) {}, testStreamTimeout, connect.ForceStream())
	if err != nil || !sent {
		t.Fatalf("the send on a new lane: %t, %v", sent, err)
	}
	testStreamCarriesPastEpoch(t, a, b, opened, stream, first, helloCount)
}

// By default a stream's own open is a's first send on the stream lane, so it begins the new epoch under itself: the open
// goes under the Hello that proved the first epoch, and the stream's bytes meet the second one while it establishes.
func TestStreamCarriesBytesAcrossTheEpochItsOpenBegins(t *testing.T) {
	_, a, b, accepted := newTestStreamPair(t)
	// the Hello goes on the plain lane (rpc_subprotocol.go, peerLaneOpts)
	if err := a.Subprotocol().EnsureHello(t.Context(), sidecar.Id(b.ClientId())); err != nil {
		t.Fatal(err)
	}
	first := testSessionEpoch(t, a.Client().Client, b.ClientId())
	opened, stream := testOpenStream(t, a, b, accepted)
	testStreamSessionCarries(t, opened, stream, "while the new epoch may still establish")
	testStreamSessionCarries(t, stream, opened, "and back")
	testStreamCarriesPastEpoch(t, a, b, opened, stream, first, 0)
}

// The epoch of client's own session with peerId, the one its sends to the peer seal under (C25).
func testSessionEpoch(t *testing.T, client *connect.Client, peerId connect.Id) connect.Id {
	t.Helper()
	_, epoch, err := client.SessionExporter(peerId, sidecar.SessionProofExporterLabel, nil, 32)
	if err != nil {
		t.Fatalf("no session with %s: %v", peerId, err)
	}
	return epoch
}

// Waits for both ends of the initiator's session to establish the same new epoch. While only one has moved, the
// other can still take the first write at the old epoch. Its reply can then be held at an epoch that recovery
// supersedes before a Hello proves it, which must reset the stream. Leave the fresh Hello to the stream itself.
func testAwaitSessionEpochMoved(t *testing.T, client *connect.Client, peer *connect.Client, first connect.Id) {
	t.Helper()
	changed := make(chan struct{}, 1)
	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	for _, end := range []*connect.Client{client, peer} {
		remove := end.EncryptionSessionManager().AddPeerIdentityChangeCallback(notify)
		defer remove()
	}
	guard := time.After(testStreamTimeout)
	for {
		exporter, epoch, err := client.SessionExporter(peer.ClientId(), sidecar.SessionProofExporterLabel, nil, 32)
		if err == nil && epoch != first {
			other, err := peer.SessionExporterForEpoch(client.ClientId(), epoch, sidecar.SessionProofExporterLabel, nil, 32)
			if err == nil {
				if !bytes.Equal(exporter, other) {
					t.Fatal("the two ends of the new epoch have different exporters")
				}
				return
			}
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatal("the two ends never established the same new epoch")
		}
	}
}
