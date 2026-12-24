// A sidecar daemon restarted under its kept generation (§5.5, §5.9), the daemon's half of what QD-1174 settled for edges
// (TestEdgeClientPoolRestartedInPlaceReachesItsListenerAgain): the restarted Sidecar's client comes back under the
// same client id, as the generation its keychain keeps names it, while a peer that served it keeps its send sequence to
// that id and the contract that sequence holds, HMAC'd with the daemon's earlier Network provide key and committed to
// its earlier sequence certificate. A daemon that keeps its connect identity with the generation presents both again,
// so the peer's contract verifies and the restarted daemon's stream to the peer carries bytes both ways within
// RecoveryTimeout. One that drew fresh ones refuses the contract, and the peer's answers wait on its AckTimeout,
// connect's 60 s. A new generation, a new client, draws a connect identity of its own.
//
// The issuer commits each contract to its destination's certificate (Net.CommitSequenceCertificates), so the peer
// checks the certificate the restarted daemon presents, as it does on a platform. Real connect clients keep real
// timers, so the bounds are real time, each one a broken run's, never a sleep: a context's deadline for an open or a
// call, and a real timer for a stream read, since a stream's own deadline runs on the Net's fake clock.
//
// In the first test the restarted daemon opens the stream, as the restarted edge does in the edge's test, so its own
// first sends start the pair's new TLS session. In the waiting tests the restarted daemon only listens or answers, and
// the peer reaches it first over its stale session. That took about two minutes before QD-1176: the peer's re-handshake
// with the restarted responder waited behind the records sealed under the epoch it demoted, and its earlier attempts'
// records met the restarted responder's TLS state, until connect's timeouts ended the session. Connect's per-peer
// session now recovers against a restarted responder at once. The restarted gate holds no Hello with the peer while
// the peer's still stands: a call meets the gate's UNAUTHENTICATED with one fresh Hello, and a stream open meets its
// INVALID with one, since connect reports that the daemon lost its session with the peer, which ends the peer's Hello
// (QD-1185).
//
// Connect also replays to the restarted daemon what the peer sent before the restart and the old process never
// acknowledged: the peer's Hello, the earlier stream's open and its held write. The restarted daemon answers the Hello,
// and its gate opens to the peer, so frames that reach the gate after it are admitted. In about one run in five that
// is the call. The daemon answers it, and the peer's own gate, whose Hello connect's report ended, refuses the answer.
// The call used to wait out RecoveryTimeout for an answer its gate had dropped, failing ERR_DEADLINE_EXCEEDED in a run
// that followed another test as often as in one alone (QD-1195). It now meets that refusal as it meets the restarted
// gate's, with one fresh Hello and the same request again (rpc_call.go;
// TestCallAnsweredAfterItsHelloEndedRunsHelloAgain reproduces the order on demand). Now and then it is the earlier
// stream's open. The daemon's listener takes it as a new stream ahead of the peer's new one, and the peer resets it
// RST_PROTOCOL, since it answered that open before the restart. So a test waits for the incoming of the stream it
// opened (restartIdentityOpen).

package sidecartest

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
)

// The restart tests' bounds (QD-702).
type restartIdentitySettings struct {
	// How soon after the restarted daemon starts its stream must carry the peer's bytes back: above a resend of the
	// peer's held item, which backs off to connect's MaxResendInterval (8 s), and well below the AckTimeout (60 s) a
	// stale contract waits on.
	RecoveryTimeout time.Duration
	// Each step before the restart, and each wait for a state, a broken run's bound.
	StepTimeout time.Duration
	// The peer's stream target.
	Target string
}

func defaultRestartIdentitySettings() *restartIdentitySettings {
	return &restartIdentitySettings{
		RecoveryTimeout: 20 * time.Second,
		StepTimeout:     Scaled(45 * time.Second),
		Target:          "restart-identity",
	}
}

// What a generation's client presents to its peers: its client id, its provide secret keys by mode and its sequence
// certificate.
type restartIdentityMaterial struct {
	clientId          connect.Id
	provideSecretKeys map[connectprotocol.ProvideMode][]byte
	tlsCertificatePem []byte
}

// The material of testSidecar's newest client.
func restartIdentityOf(t *testing.T, testSidecar *TestSidecar) *restartIdentityMaterial {
	t.Helper()
	netClient := testSidecar.Client()
	if netClient == nil {
		t.Fatalf("%s has no client", testSidecar.Name)
	}
	material := &restartIdentityMaterial{
		clientId:          netClient.ClientId,
		provideSecretKeys: netClient.Client.ContractManager().GetProvideSecretKeys(),
	}
	if manager := netClient.Client.EncryptionSessionManager(); manager != nil {
		material.tlsCertificatePem = manager.ProvideTlsCertificatePem()
	}
	if len(material.tlsCertificatePem) == 0 {
		t.Fatalf("%s's client presents no sequence certificate", testSidecar.Name)
	}
	if len(material.provideSecretKeys[connectprotocol.ProvideMode_Network]) == 0 {
		t.Fatalf("%s's client holds no Network provide key", testSidecar.Name)
	}
	return material
}

// Whether two clients present the same connect identity: the same certificate and the same key for every mode the
// first holds.
func (self *restartIdentityMaterial) same(other *restartIdentityMaterial) bool {
	if !bytes.Equal(self.tlsCertificatePem, other.tlsCertificatePem) {
		return false
	}
	for mode, key := range self.provideSecretKeys {
		if !bytes.Equal(key, other.provideSecretKeys[mode]) {
			return false
		}
	}
	return true
}

// Whether two clients share nothing of a connect identity: another certificate and another key for every mode both
// hold.
func (self *restartIdentityMaterial) disjoint(other *restartIdentityMaterial) bool {
	if bytes.Equal(self.tlsCertificatePem, other.tlsCertificatePem) {
		return false
	}
	for mode, key := range self.provideSecretKeys {
		if otherKey, ok := other.provideSecretKeys[mode]; ok && bytes.Equal(key, otherKey) {
			return false
		}
	}
	return true
}

// Opens a stream from opener's dispatcher to the target on peerId and waits for the peer's incoming of that stream,
// both within ctx. An incoming of another stream is passed over: the open of a stream from before a restart, which
// connect replays to the restarted listener and its opener resets.
func restartIdentityOpen(t *testing.T, ctx context.Context, opener *SubprotocolSidecar, peerId connect.Id, target string, incomings <-chan *sidecar.StreamIncoming) (*sidecar.SubprotocolStream, *sidecar.StreamIncoming) {
	t.Helper()
	stream, err := opener.Subprotocol().OpenStream(ctx, sidecar.Id(peerId), &sidecar.StreamOpenRequest{Target: target})
	if err != nil {
		t.Fatalf("%s's open: %v", opener.Name, err)
	}
	for {
		select {
		case incoming := <-incomings:
			if incoming.Stream.StreamId() == stream.StreamId() {
				return stream, incoming
			}
		case <-ctx.Done():
			t.Fatal("the peer never saw the open")
			return nil, nil
		}
	}
}

// Reads exactly len(want) bytes from stream by deadline in real time and fails unless they are want. The stream's own
// read deadline would run on its dispatcher's clock, the Net's fake one, which no real wait moves: a read set that way
// once waited twelve minutes for bytes the test had written to a replayed stream's incoming (testStreamReadBy).
func restartIdentityRead(t *testing.T, stream *sidecar.SubprotocolStream, deadline time.Time, want string, what string) {
	t.Helper()
	got := make([]byte, len(want))
	err := testStreamReadBy(t, stream, deadline, what, func() error {
		_, err := io.ReadFull(stream, got)
		return err
	})
	if err != nil || string(got) != want {
		t.Fatalf("%s read %q, %v", what, got, err)
	}
}

// Stops subprotocolSidecar as a killed daemon is, runs whileStopped, then starts it again on its durable state alone,
// puts authority back as the network's verified state and the dispatcher's component back on it, as a daemon's host
// does at every start, and waits for the restarted generation's dispatcher. Answers when the start began.
func restartSubprotocolSidecar(t *testing.T, net *Net, subprotocolSidecar *SubprotocolSidecar, authority *FakeAuthority, whileStopped func()) time.Time {
	t.Helper()
	if err := subprotocolSidecar.stop(); err != nil {
		t.Fatal(err)
	}
	whileStopped()
	attached := make(chan struct{})
	func() {
		subprotocolSidecar.stateLock.Lock()
		defer subprotocolSidecar.stateLock.Unlock()
		subprotocolSidecar.subprotocol = nil
		subprotocolSidecar.attached = attached
	}()
	startTime := time.Now()
	if err := subprotocolSidecar.start(); err != nil {
		t.Fatal(err)
	}
	running := subprotocolSidecar.Sidecar()
	running.InstallAuthority(authority)
	if _, err := running.AddComponent(&subprotocolComponent{owner: subprotocolSidecar}); err != nil {
		t.Fatal(err)
	}
	attachTimeout := net.settings.SubprotocolAttachTimeout
	if attachTimeout <= 0 {
		attachTimeout = DefaultNetSettings().SubprotocolAttachTimeout
	}
	select {
	case <-attached:
	case <-time.After(attachTimeout):
		t.Fatalf("%s: no dispatcher attached after the restart", subprotocolSidecar.Name)
	}
	return startTime
}

// The daemon closes mid-stream, as a crash or a SIGTERM ends it, and starts again on its durable state, so its client
// is the same generation's under the same id. The peer's last write before the restart is still waiting for its ack,
// so the peer's send sequence to that id lives through the restart with the contract it holds, as a live peer's does.
// The restarted daemon's stream to the peer opens, and carries bytes both ways, within RecoveryTimeout, and its client
// presents the provide keys and the sequence certificate it had.
func TestRestartedSidecarIsReachedAtOnceUnderItsKeptGeneration(t *testing.T) {
	settings := defaultRestartIdentitySettings()
	net := newTestNet(t)
	net.CommitSequenceCertificates()
	sidecars, authority, err := net.AddSubprotocolSidecars("daemon", "peer")
	if err != nil {
		t.Fatal(err)
	}
	daemon, peer := sidecars[0], sidecars[1]
	daemonClientId := daemon.ClientId()
	generation := daemon.Sidecar().Status().Generation
	incomings := make(chan *sidecar.StreamIncoming, 8)
	remove, err := peer.Subprotocol().Listen(settings.Target, func(ctx context.Context, incoming *sidecar.StreamIncoming) error {
		incomings <- incoming
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)

	stepCtx, cancelStep := context.WithTimeout(t.Context(), settings.StepTimeout)
	defer cancelStep()
	stream, incoming := restartIdentityOpen(t, stepCtx, daemon, peer.ClientId(), settings.Target, incomings)
	if _, err := incoming.Stream.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, stream, time.Now().Add(settings.StepTimeout), "before", "the daemon before the restart")
	before := restartIdentityOf(t, daemon.TestSidecar)

	// the daemon goes away mid-stream; the peer's next write waits for an ack the old process never sends
	restartTime := restartSubprotocolSidecar(t, net, daemon, authority, func() {
		if _, err := incoming.Stream.Write([]byte("held")); err != nil {
			t.Fatal(err)
		}
	})
	if daemon.ClientId() != daemonClientId || daemon.Sidecar().Status().Generation != generation {
		t.Fatal("the restarted daemon runs another generation")
	}
	recoveryCtx, cancelRecovery := context.WithDeadline(t.Context(), restartTime.Add(settings.RecoveryTimeout))
	defer cancelRecovery()
	restartedStream, restartedIncoming := restartIdentityOpen(t, recoveryCtx, daemon, peer.ClientId(), settings.Target, incomings)
	if _, err := restartedIncoming.Stream.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, restartedStream, restartTime.Add(settings.RecoveryTimeout), "after", "the restarted daemon")
	if _, err := restartedStream.Write([]byte("daemon")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, restartedIncoming.Stream, restartTime.Add(settings.RecoveryTimeout), "daemon", "the peer after the restart")
	t.Logf("the restarted daemon's stream carried bytes both ways %s after its start", time.Since(restartTime))

	after := restartIdentityOf(t, daemon.TestSidecar)
	if after.clientId != before.clientId || !before.same(after) || !after.same(before) {
		t.Error("the restarted generation's client presents another connect identity")
	}
	for _, mode := range []connectprotocol.ProvideMode{connectprotocol.ProvideMode_Service, connectprotocol.ProvideMode_FriendsAndFamily} {
		if len(after.provideSecretKeys[mode]) == 0 {
			t.Errorf("the restarted client holds no kept %s key for a hold to provide", mode)
		}
	}
}

// A daemon restarted under its kept generation while the peer's last write waits for its ack, after a stream from the
// peer that carried bytes both ways, so the peer holds an established epoch toward the daemon's client id and a Hello
// with it. Answers the restarted daemon, the peer and when the restart began.
func waitingRestartedSidecar(t *testing.T, settings *restartIdentitySettings) (*SubprotocolSidecar, *SubprotocolSidecar, time.Time) {
	t.Helper()
	net := newTestNet(t)
	net.CommitSequenceCertificates()
	sidecars, authority, err := net.AddSubprotocolSidecars("daemon", "peer")
	if err != nil {
		t.Fatal(err)
	}
	daemon, peer := sidecars[0], sidecars[1]
	daemonClientId := daemon.ClientId()
	generation := daemon.Sidecar().Status().Generation
	incomings := make(chan *sidecar.StreamIncoming, 8)
	remove, err := daemon.Subprotocol().Listen(settings.Target, func(ctx context.Context, incoming *sidecar.StreamIncoming) error {
		incomings <- incoming
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)

	stepCtx, cancelStep := context.WithTimeout(t.Context(), settings.StepTimeout)
	defer cancelStep()
	stream, incoming := restartIdentityOpen(t, stepCtx, peer, daemonClientId, settings.Target, incomings)
	if _, err := incoming.Stream.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, stream, time.Now().Add(settings.StepTimeout), "before", "the peer before the restart")
	if _, err := stream.Write([]byte("peer")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, incoming.Stream, time.Now().Add(settings.StepTimeout), "peer", "the daemon before the restart")

	// the daemon goes away mid-stream; the peer's next write waits for an ack the old process never sends
	restartTime := restartSubprotocolSidecar(t, net, daemon, authority, func() {
		if _, err := stream.Write([]byte("held")); err != nil {
			t.Fatal(err)
		}
	})
	if daemon.ClientId() != daemonClientId || daemon.Sidecar().Status().Generation != generation {
		t.Fatal("the restarted daemon runs another generation")
	}
	return daemon, peer, restartTime
}

// The restarted daemon waits, as a tls/ or smtp/ listener does, which edges reach and which never dials them: its new
// dispatcher listens again and sends nothing, and the peer, which still holds its session to the daemon's client id and
// the send sequence its held write keeps, opens the stream after the restart. The stream opens, and carries bytes both
// ways, within RecoveryTimeout of the restart, which takes connect's per-peer session recovering against a restarted
// responder (QD-1176), and the peer's open meeting the restarted gate's INVALID with one fresh Hello (QD-1185), or
// admitted at once when connect's replay of the peer's earlier Hello opened that gate first.
func TestWaitingRestartedSidecarIsReachedAtOnceUnderItsKeptGeneration(t *testing.T) {
	settings := defaultRestartIdentitySettings()
	daemon, peer, restartTime := waitingRestartedSidecar(t, settings)
	incomings := make(chan *sidecar.StreamIncoming, 8)
	remove, err := daemon.Subprotocol().Listen(settings.Target, func(ctx context.Context, incoming *sidecar.StreamIncoming) error {
		incomings <- incoming
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	recoveryCtx, cancelRecovery := context.WithDeadline(t.Context(), restartTime.Add(settings.RecoveryTimeout))
	defer cancelRecovery()
	restartedStream, restartedIncoming := restartIdentityOpen(t, recoveryCtx, peer, daemon.ClientId(), settings.Target, incomings)
	if _, err := restartedIncoming.Stream.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, restartedStream, restartTime.Add(settings.RecoveryTimeout), "after", "the peer after the restart")
	if _, err := restartedStream.Write([]byte("peer")); err != nil {
		t.Fatal(err)
	}
	restartIdentityRead(t, restartedIncoming.Stream, restartTime.Add(settings.RecoveryTimeout), "peer", "the restarted daemon")
	t.Logf("the peer's stream to the waiting restarted daemon carried bytes both ways %s after its start", time.Since(restartTime))
}

// The waiting restarted daemon answers a call instead: the peer's call is answered within RecoveryTimeout of the
// restart, which takes connect's per-peer session recovering against a restarted responder (QD-1176), and the call
// meeting the restarted gate's UNAUTHENTICATED with one fresh Hello. Or, when connect's replay of the peer's earlier
// Hello opened that gate first, it takes the call's answer meeting the peer's own gate, which connect's report closed,
// with one fresh Hello and the same request.
func TestWaitingRestartedSidecarAnswersACallAtOnceUnderItsKeptGeneration(t *testing.T) {
	settings := defaultRestartIdentitySettings()
	daemon, peer, restartTime := waitingRestartedSidecar(t, settings)
	if _, err := daemon.Subprotocol().Handle(testSubprotocolCallType, func(ctx context.Context, request *sidecar.SubprotocolRequest) ([]byte, error) {
		return append(bytes.Clone(request.Body), []byte(" answered")...), nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	recoveryCtx, cancelRecovery := context.WithDeadline(t.Context(), restartTime.Add(settings.RecoveryTimeout))
	defer cancelRecovery()
	answer, err := peer.Subprotocol().Call(recoveryCtx, sidecar.Id(daemon.ClientId()), testSubprotocolCallType, []byte("after"), nil)
	if err != nil {
		t.Fatalf("the peer's call to the waiting restarted daemon: %v", err)
	}
	if string(answer) != "after answered" {
		t.Fatalf("the restarted daemon answered %q", answer)
	}
	t.Logf("the waiting restarted daemon answered the peer's call %s after its start", time.Since(restartTime))
}

// A refused refresh ends generation 1, and the person's re-enrollment binds generation 2, a new client: its connect
// identity is its own, sharing no key or certificate with generation 1's, and a restart under generation 2 keeps it.
// The refusal comes before any restart: the fake clock keeps a stopped refresher's timer pending, which the refresh
// point's wait could take for the running one's.
func TestNewSidecarGenerationDrawsAFreshConnectIdentity(t *testing.T) {
	settings := defaultRestartIdentitySettings()
	net := newTestNet(t)
	ctx, cancel := context.WithTimeout(t.Context(), settings.StepTimeout)
	defer cancel()
	// the re-enrollment is the same person's
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	api.SetPersonalOwner(net.DefaultNetworkId(), sidecar.NewId())
	daemon := addCoreSidecar(t, net, "daemon")
	first := restartIdentityOf(t, daemon)

	record := coreNetworkRecord(t, daemon)
	daemon.Api.RefuseRefresh(record.ClientId)
	advancePastRefreshPoint(t, net, daemon, record.ClientId)
	if err := daemon.AwaitStateReason(ctx, sidecar.SidecarStateUnenrolled, sidecar.SidecarReasonRefused); err != nil {
		t.Fatal(err)
	}
	if err := daemon.Enroll(ctx, record.NetworkId); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	if generation := daemon.Sidecar().Status().Generation; generation != 2 {
		t.Fatalf("generation %d", generation)
	}
	second := restartIdentityOf(t, daemon)
	if second.clientId == first.clientId || !first.disjoint(second) {
		t.Fatal("generation 2's client presents generation 1's connect identity")
	}

	if err := daemon.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	if restarted := restartIdentityOf(t, daemon); restarted.clientId != second.clientId || !second.same(restarted) {
		t.Fatal("a restart under generation 2 drew another connect identity")
	}
	requireS1Clean(t, net)
}
