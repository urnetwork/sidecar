//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// testEnclaveDaemonClock releases lifecycle checks from the test while delivering other timers immediately.
type testEnclaveDaemonClock struct {
	RealClock
	held              time.Duration
	liveness          <-chan time.Time
	livenessScheduled chan<- struct{}
}

// After supplies an immediate tick for each timer the test does not hold.
func (self testEnclaveDaemonClock) After(duration time.Duration) <-chan time.Time {
	if duration == DefaultEnclaveDaemonSettings().LivenessInterval {
		if self.livenessScheduled != nil {
			self.livenessScheduled <- struct{}{}
		}
		return self.liveness
	}
	if duration == self.held {
		return nil
	}
	tick := make(chan time.Time)
	close(tick)
	return tick
}

type testEnclaveDaemonSupport func(SupportLogCode, ...SupportLogField)

func (self testEnclaveDaemonSupport) Event(code SupportLogCode, fields ...SupportLogField) {
	self(code, fields...)
}

// testEnclaveDaemonArgs is one enrolled guest with controlled role, evidence and lifecycle dependencies.
func testEnclaveDaemonArgs(t *testing.T) *EnclaveDaemonArgs {
	t.Helper()
	bootstrapBytes, bootstrap := testEnclaveGuestBootstrap(t)
	seed := sha256.Sum256([]byte("test enclave daemon SSH key"))
	services := func() *EnclaveDaemonService {
		done := make(chan struct{})
		return &EnclaveDaemonService{Done: done, Close: func() { close(done) }}
	}
	return &EnclaveDaemonArgs{
		Joined: &EnclaveGuestJoined{
			BootstrapBytes: bootstrapBytes, Bootstrap: bootstrap,
			SidecarId: testConfigId("daemon incarnation"), SshHostKey: ed25519.NewKeyFromSeed(seed[:]),
		},
		Clock:          testEnclaveDaemonClock{},
		JoinNetwork:    func(context.Context) (netip.Addr, error) { return netip.MustParseAddr("192.0.2.1"), nil },
		AttachEvidence: func(*EnclaveEvidenceServer) (func(), error) { return func() {}, nil },
		Quote: func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			return nil, ErrEnclaveGuestQuote
		},
		AuthorizeEvidence: func(Id) bool { return false },
		Logout:            func(context.Context) error { return nil },
		Lifecycle: func(context.Context) (protocol.EnclaveState, error) {
			return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
		},
		Agents: &EnclaveDaemonAgents{
			ReadSettings: func(context.Context) (*EnclaveDaemonSponsorSettings, error) {
				return &EnclaveDaemonSponsorSettings{Enclave: &EnclaveSettingsFile{}, Harness: &MemberHarnessConfigRead{}}, nil
			},
			RegisterHostKey: func(context.Context, ed25519.PublicKey) error { return nil },
			StartSSH: func(context.Context, netip.Addr, *EnclaveHostKeySigner) (*EnclaveDaemonService, error) {
				return services(), nil
			},
			StartHarness: func(context.Context, netip.Addr, func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonService, error) {
				return services(), nil
			},
			TakeOverCards: func(context.Context) error { return nil },
		},
	}
}

// TestEnclaveDaemonAgentsRole holds the measured key, start order, role readiness and cleanup.
func TestEnclaveDaemonAgentsRole(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	public := args.Joined.SshHostKey.Public().(ed25519.PublicKey)
	order := []string{}
	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var daemon *EnclaveDaemon
	var signer *EnclaveHostKeySigner
	args.Agents.RegisterHostKey = func(ctx context.Context, key ed25519.PublicKey) error {
		order = append(order, "key")
		if !bytes.Equal(key, public) {
			return errors.New("registered another SSH key")
		}
		return nil
	}
	startSSH := args.Agents.StartSSH
	args.Agents.StartSSH = func(ctx context.Context, address netip.Addr, hostKey *EnclaveHostKeySigner) (*EnclaveDaemonService, error) {
		order = append(order, "ssh")
		signer = hostKey
		if address != netip.MustParseAddr("192.0.2.1") || !bytes.Equal(signer.PublicKey(), public) {
			return nil, errors.New("SSH began on another address or key")
		}
		return startSSH(ctx, address, hostKey)
	}
	startHarness := args.Agents.StartHarness
	args.Agents.StartHarness = func(ctx context.Context, address netip.Addr, readSettings func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonService, error) {
		order = append(order, "harness")
		return startHarness(ctx, address, readSettings)
	}
	args.Agents.TakeOverCards = func(context.Context) error {
		order = append(order, "cards")
		if health := daemon.Readiness(); health != (EnclaveReadiness{HarnessServing: true}) {
			return fmt.Errorf("readiness before cards: %+v", health)
		}
		return nil
	}
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		if health := daemon.Readiness(); health != (EnclaveReadiness{}) {
			t.Errorf("readiness before role start: %+v", health)
		}
		return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
	}
	args.Support = testEnclaveDaemonSupport(func(code SupportLogCode, fields ...SupportLogField) {
		if code == SupportLogCodeEnclaveDaemonServing {
			if health := daemon.Readiness(); health != (EnclaveReadiness{HarnessServing: true, CardsTakenOver: true}) {
				t.Errorf("readiness when serving: %+v", health)
			}
			cancel()
		}
	})
	var err error
	daemon, err = NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(runCtx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []string{"key", "ssh", "harness", "cards"}) {
		t.Fatalf("role order: %v", order)
	}
	if health := daemon.Readiness(); health != (EnclaveReadiness{}) {
		t.Fatalf("readiness after shutdown: %+v", health)
	}
	if _, err := signer.sign([]byte("SSH transcript")); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Fatalf("host key used after shutdown: %v", err)
	}
	if !bytes.Equal(args.Joined.SshHostKey, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("boot's copy of the SSH host key was retained")
	}
}

// A guest that enrolls before a device has delivered its first wraps waits for them, at the settings and at the cards,
// and ends with the missing key's own reason where none comes before the joining bound.
func TestEnclaveDaemonWaitsForItsFirstWraps(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reads, takeovers := 0, 0
	readSettings := args.Agents.ReadSettings
	args.Agents.ReadSettings = func(ctx context.Context) (*EnclaveDaemonSponsorSettings, error) {
		reads++
		if reads < 3 {
			return nil, fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable)
		}
		return readSettings(ctx)
	}
	args.Agents.TakeOverCards = func(context.Context) error {
		takeovers++
		if takeovers < 2 {
			return fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable)
		}
		return nil
	}
	served := false
	args.Support = testEnclaveDaemonSupport(func(code SupportLogCode, _ ...SupportLogField) {
		if code == SupportLogCodeEnclaveDaemonServing {
			served = true
			cancel()
		}
	})
	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(ctx); err != nil || !served || reads != 3 || takeovers != 2 {
		t.Fatalf("a guest ahead of its wraps: served %t, %d settings reads, %d takeovers, %v", served, reads, takeovers, err)
	}

	late := testEnclaveDaemonArgs(t)
	joining, end := context.WithCancel(t.Context())
	defer end()
	late.Agents.ReadSettings = func(context.Context) (*EnclaveDaemonSponsorSettings, error) {
		end()
		return nil, fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable)
	}
	late.Clock = testEnclaveDaemonClock{held: DefaultEnclaveDaemonSettings().ReadinessPollInterval}
	if daemon, err = NewEnclaveDaemon(late); err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(joining); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrGkmUnavailable) {
		t.Fatalf("a guest whose wraps never came: %v", err)
	}
}

// A guest started right after a stop joins while the config repo still waits for the generation past the last
// incarnation's revocation. Its address claim is refused with nothing signed, and it claims again until a device has
// rotated the key. Any other refusal ends the boot at once.
func TestEnclaveDaemonJoinWaitsForACoveringConfigKey(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	refused := func(reason error) error {
		return fmt.Errorf("%w: %w: no current config key: %w", ErrSidecarEffectNotDone, ErrBridgeFileNoState, errors.Join(reason, ErrConfigSealGenerationMissing))
	}
	waits := []error{refused(ErrGkmWait), refused(ErrGkmAuthAhead), refused(ErrGkmKeyMissing)}
	claims := 0
	join := args.JoinNetwork
	args.JoinNetwork = func(ctx context.Context) (netip.Addr, error) {
		claims++
		if claims <= len(waits) {
			return netip.Addr{}, waits[claims-1]
		}
		return join(ctx)
	}
	served := false
	args.Support = testEnclaveDaemonSupport(func(code SupportLogCode, _ ...SupportLogField) {
		if code == SupportLogCodeEnclaveDaemonServing {
			served = true
			cancel()
		}
	})
	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(ctx); err != nil || !served || claims != len(waits)+1 {
		t.Fatalf("a guest ahead of the rotation: served %t after %d claims, %v", served, claims, err)
	}

	denied := testEnclaveDaemonArgs(t)
	claims = 0
	denied.JoinNetwork = func(context.Context) (netip.Addr, error) {
		claims++
		return netip.Addr{}, refused(ErrGkmNotWriter)
	}
	if daemon, err = NewEnclaveDaemon(denied); err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(t.Context()); !errors.Is(err, ErrGkmNotWriter) || claims != 1 {
		t.Fatalf("a refused claim: %d claims, %v", claims, err)
	}
}

// A key found missing between two agents' cards has the join try again, and the first agent's card then names this
// incarnation already: its receipt is kept, so the held runs of both agents are there to reopen.
func TestEnclaveDaemonKeepsCardReceiptsAcrossTries(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	if _, err := world.client(env.first).Register(world.ctx, &AgentRegisterArgs{Name: "tester", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	second := testConfigId("agents build1 incarnation 2")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	client := world.client(second)
	world.nextWriteErrs = []error{nil, fmt.Errorf("%w: the commit got no answer", ErrGkmUnavailable)}
	daemon, err := NewEnclaveDaemon(testEnclaveDaemonArgs(t))
	if err != nil {
		t.Fatal(err)
	}
	cards := &enclaveCardTakeover{}
	tries := 0
	var transfers map[AgentName]enclaveCardTransfer
	if err := daemon.awaitKeys(t.Context(), func(ctx context.Context) (err error) {
		tries++
		transfers, err = cards.take(ctx, client)
		return err
	}); err != nil || tries != 2 {
		t.Fatalf("the takeover after %d tries: %v", tries, err)
	}
	for _, name := range []AgentName{"builder", "tester"} {
		transfer := transfers[name]
		if transfer.previous.SidecarId != env.first || transfer.current.SidecarId != second || transfer.version == 0 {
			t.Errorf("%s's receipt: %+v", name, transfer)
		}
	}
}

// TestEnclaveDaemonSelfRevokesOnStopping distinguishes a failed liveness read from an authenticated stop.
func TestEnclaveDaemonSelfRevokesOnStopping(t *testing.T) {
	testEnclaveDaemonStop(t, nil)
}

// testEnclaveDaemonStop drives the same lifecycle when the support canary owns the writer.
func testEnclaveDaemonStop(t *testing.T, support SupportLogWriter) {
	t.Helper()
	args := testEnclaveDaemonArgs(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	liveness := make(chan time.Time, 1)
	args.Clock = testEnclaveDaemonClock{liveness: liveness}
	args.Support = testEnclaveDaemonSupport(func(code SupportLogCode, fields ...SupportLogField) {
		if support != nil {
			support.Event(code, fields...)
		}
		if code == SupportLogCodeEnclaveDaemonServing {
			liveness <- time.Time{}
		}
	})
	reads := 0
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		reads++
		if reads == 1 {
			return protocol.EnclaveState_ENCLAVE_STATE_STOPPING, errors.New(testSupportLogCanaryStrings[0])
		}
		cancel()
		return protocol.EnclaveState_ENCLAVE_STATE_STOPPING, nil
	}
	revoked := 0
	var daemon *EnclaveDaemon
	args.Logout = func(revokeCtx context.Context) error {
		revoked++
		if ctx.Err() == nil || revokeCtx.Err() != nil {
			t.Fatal("the confirmed stop could not use the bounded authority after process cancellation")
		}
		if reads != 2 || daemon.Readiness() != (EnclaveReadiness{}) {
			t.Fatal("self-revocation ran without a verified stop or with live readiness")
		}
		if revoked == 1 {
			return ErrSidecarLogoutPending
		}
		return nil
	}
	var err error
	daemon, err = NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if reads != 2 || revoked != 2 {
		t.Fatalf("liveness reads %d, logout attempts %d", reads, revoked)
	}
}

// TestEnclaveDaemonStopsBeforeNetworkAdmission keeps a stopped or deleted incarnation from claiming an address, and it
// revokes itself (QD-1808: stopping and deleting are each its stop).
func TestEnclaveDaemonStopsBeforeNetworkAdmission(t *testing.T) {
	for _, state := range []protocol.EnclaveState{protocol.EnclaveState_ENCLAVE_STATE_STOPPING, protocol.EnclaveState_ENCLAVE_STATE_DELETING} {
		args := testEnclaveDaemonArgs(t)
		args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
			return state, nil
		}
		args.JoinNetwork = func(context.Context) (netip.Addr, error) {
			t.Fatalf("an incarnation reading %v started network admission", state)
			return netip.Addr{}, nil
		}
		revoked := false
		args.Logout = func(context.Context) error {
			revoked = true
			return nil
		}
		daemon, err := NewEnclaveDaemon(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := daemon.Run(t.Context()); err != nil || !revoked {
			t.Fatalf("confirmed %v: revoked %t, error %v", state, revoked, err)
		}
	}
}

// TestEnclaveDaemonStopsOnlyOnStoppingOrDeleting takes those two states of its own row as the incarnation's stop, and
// no other state, nor any read that failed (QD-1808, §11.11).
func TestEnclaveDaemonStopsOnlyOnStoppingOrDeleting(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	var state protocol.EnclaveState
	var readErr error
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		return state, readErr
	}
	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, readErr = range []error{nil, errors.New("synthetic broker outage")} {
		for state = protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED; state <= protocol.EnclaveState_ENCLAVE_STATE_FAILED; state++ {
			want := readErr == nil &&
				(state == protocol.EnclaveState_ENCLAVE_STATE_STOPPING || state == protocol.EnclaveState_ENCLAVE_STATE_DELETING)
			if got := daemon.readStopping(t.Context()); got != want {
				t.Errorf("state %v, read error %v: stop %t", state, readErr, got)
			}
		}
	}
}

// TestEnclaveIncarnationLifecycleReadsItsOwnRow reads the incarnation's own row through the broker's enclave route,
// with the compute credentials and their proof, over the client it was handed: the row's state, a newer
// incarnation's row as stopping, and as no answer a row older than this incarnation, another enclave's row, a refusal
// and a redirect, which it does not follow (QD-1808).
func TestEnclaveIncarnationLifecycleReadsItsOwnRow(t *testing.T) {
	_, parsed := testEnclaveGuestBootstrap(t)
	bootstrap := proto.Clone(parsed).(*protocol.EnclaveBootstrap)
	bootstrap.Incarnation = 3
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		t.Fatal(err)
	}
	otherId := enclaveId
	otherId[0] ^= 0xff
	const accessToken = "synthetic-compute-token"
	target := bootstrap.GetBrokerUrl() + "/v1/enclaves/" + EvsKeyId(enclaveId)
	view := func(id Id, incarnation uint64, state protocol.EnclaveState) *http.Response {
		body, err := proto.Marshal(&protocol.EnclaveView{
			EnclaveId: id.Bytes(), Incarnation: incarnation, State: state, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		})
		if err != nil {
			t.Fatal(err)
		}
		return testEnclaveClientReply(http.StatusOK, "application/x-protobuf", body)
	}
	redirect := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"https://elsewhere.example/v1/enclaves/" + EvsKeyId(enclaveId)}},
		Body:       http.NoBody,
	}
	cases := []struct {
		answer *http.Response
		state  protocol.EnclaveState
		err    error
	}{
		{answer: view(enclaveId, 3, protocol.EnclaveState_ENCLAVE_STATE_RUNNING), state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING},
		{answer: view(enclaveId, 3, protocol.EnclaveState_ENCLAVE_STATE_STOPPING), state: protocol.EnclaveState_ENCLAVE_STATE_STOPPING},
		{answer: view(enclaveId, 3, protocol.EnclaveState_ENCLAVE_STATE_DELETING), state: protocol.EnclaveState_ENCLAVE_STATE_DELETING},
		{answer: view(enclaveId, 4, protocol.EnclaveState_ENCLAVE_STATE_RUNNING), state: protocol.EnclaveState_ENCLAVE_STATE_STOPPING},
		{answer: view(enclaveId, 2, protocol.EnclaveState_ENCLAVE_STATE_STOPPING), err: ErrEnclaveIncarnationUnknown},
		{answer: view(otherId, 3, protocol.EnclaveState_ENCLAVE_STATE_STOPPING), err: ErrComputeServiceAnswer},
		{answer: testEnclaveClientReply(http.StatusServiceUnavailable, "application/json", []byte(`{"code":"not_built"}`)), err: &ComputeServiceError{Code: "not_built"}},
		{answer: redirect, err: ErrComputeServiceAnswer},
	}
	var answer *http.Response
	requests := 0
	// the measured boot's marked client follows redirects; the reader's copy of it must not
	client := &http.Client{Transport: testEnclaveClientRoundTrip(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Method != http.MethodGet || request.URL.String() != target || request.Body != nil {
			t.Errorf("request %s %s did not match the incarnation's own row", request.Method, request.URL)
		}
		if request.Header.Get("Authorization") != "Bearer "+accessToken ||
			request.Header.Get("DPoP") != "proof GET "+target+" "+dpopAth(accessToken) ||
			request.Header.Get("Accept") != "application/x-protobuf" {
			t.Error("request was missing the compute credentials, their proof or the protobuf media type")
		}
		return answer, nil
	})}
	credentials := &testComputeCredentials{tokens: []string{accessToken}}
	read, err := newEnclaveIncarnationLifecycle(bootstrap, client, credentials, DefaultSidecarSettings(), newTestEnvelopeClock(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, test := range cases {
		answer = test.answer
		state, err := read(t.Context())
		if requests != i+1 || state != test.state || (test.err == nil) != (err == nil) || (test.err != nil && !errors.Is(err, test.err)) {
			t.Errorf("case %d: state %v, error %v after %d requests", i, state, err, requests)
		}
	}
}

// TestEnclaveIncarnationLifecycleRefusals builds no reader without B's enclave, incarnation and https broker, or without
// a client, and a Sidecar that cannot get a service token reads no state and reaches no broker.
func TestEnclaveIncarnationLifecycleRefusals(t *testing.T) {
	_, bootstrap := testEnclaveGuestBootstrap(t)
	client := &http.Client{Transport: testEnclaveClientRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Error("a refused reader reached the broker")
		return nil, errors.New("synthetic unreachable broker")
	})}
	credentials := &testComputeCredentials{tokens: []string{"synthetic-compute-token"}}
	settings := testDefaultSettings()
	broken := []*protocol.EnclaveBootstrap{nil}
	for _, change := range []func(*protocol.EnclaveBootstrap){
		func(changed *protocol.EnclaveBootstrap) { changed.Incarnation = 0 },
		func(changed *protocol.EnclaveBootstrap) {
			changed.EnclaveId = changed.EnclaveId[:len(changed.EnclaveId)-1]
		},
		func(changed *protocol.EnclaveBootstrap) { changed.EnclaveId = make([]byte, len(Id{})) },
		func(changed *protocol.EnclaveBootstrap) { changed.BrokerUrl = "http://compute.example" },
		func(changed *protocol.EnclaveBootstrap) { changed.BrokerUrl = "https://compute.example/elsewhere" },
	} {
		changed := proto.Clone(bootstrap).(*protocol.EnclaveBootstrap)
		change(changed)
		broken = append(broken, changed)
	}
	for i, changed := range broken {
		if read, err := newEnclaveIncarnationLifecycle(changed, client, credentials, settings, newTestEnvelopeClock(), nil); read != nil || !errors.Is(err, ErrEnclaveDaemonUnavailable) {
			t.Errorf("bootstrap %d: a reader, or error %v", i, err)
		}
	}
	if read, err := newEnclaveIncarnationLifecycle(bootstrap, nil, credentials, settings, newTestEnvelopeClock(), nil); read != nil || !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Errorf("no client: a reader, or error %v", err)
	}

	// a Sidecar with no api, as before enrollment, gets no service token, so a read is no stop
	running := &Sidecar{settings: settings, clock: RealClock{}}
	if read, err := running.EnclaveIncarnationLifecycle(nil, client); read != nil || !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Errorf("no bootstrap: a reader, or error %v", err)
	}
	read, err := running.EnclaveIncarnationLifecycle(bootstrap, client)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := read(t.Context()); state != protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED || err == nil {
		t.Errorf("a Sidecar with no service token read %v, error %v", state, err)
	}
}

// TestEnclaveDaemonStopsDuringNetworkAdmission drives a second lifecycle read while address admission waits.
func TestEnclaveDaemonStopsDuringNetworkAdmission(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	args.Settings = DefaultEnclaveDaemonSettings()
	args.Settings.JoiningTimeout = 5 * time.Second
	liveness := make(chan time.Time, 1)
	args.Clock = testEnclaveDaemonClock{liveness: liveness}
	var joinDeadline time.Time
	args.JoinNetwork = func(ctx context.Context) (netip.Addr, error) {
		joinDeadline, _ = ctx.Deadline()
		liveness <- time.Time{}
		<-ctx.Done()
		// An admission implementation may return success concurrently with cancellation.
		return netip.MustParseAddr("192.0.2.1"), nil
	}
	reads := 0
	args.Lifecycle = func(ctx context.Context) (protocol.EnclaveState, error) {
		reads++
		if reads == 1 {
			return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
		}
		if got, ok := ctx.Deadline(); !ok || !got.Equal(joinDeadline) {
			t.Errorf("startup liveness deadline %v, joining deadline %v", got, joinDeadline)
		}
		return protocol.EnclaveState_ENCLAVE_STATE_STOPPING, nil
	}
	args.AttachEvidence = func(*EnclaveEvidenceServer) (func(), error) {
		t.Fatal("evidence attached after stop canceled admission")
		return nil, nil
	}
	revoked := false
	args.Logout = func(context.Context) error {
		revoked = true
		return nil
	}
	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(t.Context()); err != nil || !revoked {
		t.Fatalf("stop during network admission: revoked %t, error %v", revoked, err)
	}
}

// TestEnclaveDaemonStopsDuringHarnessStartup cancels admissions and tears down the partially started services.
func TestEnclaveDaemonStopsDuringHarnessStartup(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	args.Settings = DefaultEnclaveDaemonSettings()
	args.Settings.JoiningTimeout = 5 * time.Second
	liveness := make(chan time.Time, 1)
	scheduled := make(chan struct{}, 2)
	args.Clock = testEnclaveDaemonClock{liveness: liveness, livenessScheduled: scheduled}
	runCtx, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	authorityCtx, releaseAuthority := context.WithCancel(t.Context())
	defer releaseAuthority()
	args.ReleaseAuthority = releaseAuthority
	reads := 0
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		select {
		case <-scheduled:
		default:
			t.Error("the next lifecycle read was not scheduled from the current read's start")
		}
		reads++
		if reads == 1 {
			return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
		}
		cancelRun()
		return protocol.EnclaveState_ENCLAVE_STATE_STOPPING, nil
	}
	var serviceCtx context.Context
	sshDone, harnessDone := make(chan struct{}), make(chan struct{})
	args.Agents.StartSSH = func(context.Context, netip.Addr, *EnclaveHostKeySigner) (*EnclaveDaemonService, error) {
		return &EnclaveDaemonService{Done: sshDone, Close: func() { close(sshDone) }}, nil
	}
	args.Agents.StartHarness = func(ctx context.Context, _ netip.Addr, _ func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonService, error) {
		serviceCtx = ctx
		liveness <- time.Time{}
		<-ctx.Done()
		// A role can still be waiting for its supervisor to exit after admission stops.
		cleanup, cancel := context.WithTimeout(t.Context(), args.Settings.JoiningTimeout)
		defer cancel()
		select {
		case <-authorityCtx.Done():
		case <-cleanup.Done():
			t.Error("revocation and authority release waited for role cleanup")
		}
		return &EnclaveDaemonService{Done: harnessDone, Close: func() { close(harnessDone) }}, nil
	}
	args.Agents.TakeOverCards = func(context.Context) error {
		t.Fatal("card takeover started after Harness startup was canceled")
		return nil
	}
	var evidence *EnclaveEvidenceServer
	removed := false
	args.AuthorizeEvidence = func(Id) bool { return true }
	args.AttachEvidence = func(server *EnclaveEvidenceServer) (func(), error) {
		evidence = server
		return func() { removed = true }, nil
	}
	revoked := false
	args.Logout = func(ctx context.Context) error {
		if serviceCtx.Err() == nil || ctx.Err() != nil || authorityCtx.Err() != nil || evidence.authorize(args.Joined.SidecarId) {
			t.Error("revocation ran with evidence admission or without live authority")
		}
		revoked = true
		return nil
	}
	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(runCtx); err != nil || !revoked || !removed || !evidence.closed.Load() {
		t.Fatalf("stop during Harness startup: revoked %t, evidence removed %t, error %v", revoked, removed, err)
	}
	for _, done := range []<-chan struct{}{sshDone, harnessDone} {
		select {
		case <-done:
		default:
			t.Fatal("a partially started service was left open")
		}
	}
}

type testEnclaveStartupFirewall struct {
	EnclaveContainerFirewall
	cancel          context.CancelFunc
	cleanupCanceled bool
}

func (self *testEnclaveStartupFirewall) AdmitContainer(ctx context.Context, network *EnclaveContainerNetwork) error {
	err := self.EnclaveContainerFirewall.AdmitContainer(ctx, network)
	self.cancel()
	return err
}

func (self *testEnclaveStartupFirewall) WithdrawContainer(ctx context.Context, network *EnclaveContainerNetwork) error {
	self.cleanupCanceled = ctx.Err() != nil
	return self.EnclaveContainerFirewall.WithdrawContainer(ctx, network)
}

// TestEnclaveContainerCanceledAdmissionLeavesNoSupervisor stops startup after installing the veth rules.
func TestEnclaveContainerCanceledAdmissionLeavesNoSupervisor(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	container, system, firewall := newEnclaveContainerTest(t)
	wrapped := &testEnclaveStartupFirewall{EnclaveContainerFirewall: firewall, cancel: cancel}
	container.firewall = wrapped
	if err := container.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled admission: %v", err)
	}
	if got := system.noted(); !slices.Equal(got, []string{"kernel", "root", "admit ve-ur-agents", "withdraw ve-ur-agents", "release"}) || wrapped.cleanupCanceled {
		t.Fatalf("canceled admission did not withdraw its resources: %v", got)
	}
}

type testEnclaveStartupSystem struct {
	EnclaveContainerSystem
	cancel context.CancelFunc
}

func (self *testEnclaveStartupSystem) Start(ctx context.Context, command *EnclaveContainerCommand) (EnclaveContainerProcess, error) {
	process, err := self.EnclaveContainerSystem.Start(ctx, command)
	self.cancel()
	return process, err
}

// TestEnclaveContainerCancellationJoinsRacingSupervisor handles a launch already in progress when admission ends.
func TestEnclaveContainerCancellationJoinsRacingSupervisor(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	container, system, _ := newEnclaveContainerTest(t)
	container.system = &testEnclaveStartupSystem{EnclaveContainerSystem: system, cancel: cancel}
	if err := container.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled supervisor launch: %v", err)
	}
	want := []string{"kernel", "root", "admit ve-ur-agents", "start", "terminate", "kill", "withdraw ve-ur-agents", "release"}
	if got := system.noted(); !slices.Equal(got, want) {
		t.Fatalf("canceled supervisor launch ran %v, want %v", got, want)
	}
}

type testEnclaveIdleSocketScope struct{}

func (self testEnclaveIdleSocketScope) Contains(pid int) (int, bool) { return pid, true }

func (self testEnclaveIdleSocketScope) OwnsUid(uid uint32) bool { return true }

func (self testEnclaveIdleSocketScope) Process(pid int) (*ProcessInfo, error) {
	return nil, ErrProcessUnknown
}

type testEnclaveIdleSocketConn struct {
	net.Conn
	reading chan struct{}
}

func (self *testEnclaveIdleSocketConn) Read(data []byte) (int, error) {
	close(self.reading)
	return self.Conn.Read(data)
}

type testEnclaveFailingListener struct {
	first   net.Conn
	reading <-chan struct{}
	err     error
}

func (self *testEnclaveFailingListener) Accept() (net.Conn, error) {
	if self.first != nil {
		first := self.first
		self.first = nil
		return first, nil
	}
	<-self.reading
	return nil, self.err
}

func (self *testEnclaveFailingListener) Close() error { return nil }

func (self *testEnclaveFailingListener) Addr() net.Addr { return nil }

// TestEnclaveContainerSocketDrainsIdleSessionAfterAcceptFailure holds a live session in its first read.
func TestEnclaveContainerSocketDrainsIdleSessionAfterAcceptFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	reading := make(chan struct{})
	listener := &testEnclaveFailingListener{
		first: &testEnclaveIdleSocketConn{Conn: server, reading: reading}, reading: reading,
		err: errors.New("test listener ended"),
	}
	settings := testDefaultSettings()
	scope := testEnclaveIdleSocketScope{}
	socket := &EnclaveContainerSocket{
		settings: DefaultEnclaveContainerSocketSettings(), local: settings.LocalSettings, ingest: settings.Ingest,
		container: scope, processes: scope, log: NewNoopLogger(),
		peer: func(net.Conn) (EnclaveContainerPeer, error) { return EnclaveContainerPeer{Pid: 2}, nil },
	}
	result := make(chan error, 1)
	go func() { result <- socket.Serve(ctx, listener) }()
	select {
	case err := <-result:
		if !errors.Is(err, listener.err) || ctx.Err() != nil {
			t.Fatalf("listener shutdown: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("listener failure did not close the idle session")
	}
}

// TestEnclaveDaemonSignsNothingButItsOwn exercises the consumer-facing operation boundary when a role cannot serve.
func TestEnclaveDaemonSignsNothingButItsOwn(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	args.Agents.StartSSH = nil
	args.Agents.RegisterHostKey = func(context.Context, ed25519.PublicKey) error {
		t.Fatal("the daemon filed a key without required role services")
		return nil
	}
	args.Logout = func(context.Context) error {
		t.Fatal("the daemon revoked itself without a stop")
		return nil
	}
	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(t.Context()); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Fatalf("missing SSH service: %v", err)
	}
	if daemon.Readiness() != (EnclaveReadiness{}) {
		t.Fatal("the absent agents' role became ready")
	}
}

// TestEnclaveDaemonReadsSponsorSettingsOnly holds both vault paths to ordinary sponsor devices.
func TestEnclaveDaemonReadsSponsorSettingsOnly(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	delete(world.authority.members, world.enclave)
	authority := &enclaveDaemonSponsorAuthority{
		MemberHarnessConfigAuthority: world.authority, sidecarId: world.enclave, sponsorId: world.member,
	}
	self := func() (Id, error) { return world.enclave, nil }
	verified := func() (MemberHarnessConfigAuthority, error) { return authority, nil }
	vault := func(repoId Id) MemberHarnessConfigVault {
		if repoId == world.vaultId {
			return world.vault
		}
		return nil
	}
	enclave, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{Self: self, Authority: verified, Vault: vault})
	if err != nil {
		t.Fatal(err)
	}
	harness, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{Self: self, Authority: verified, Vault: vault})
	if err != nil {
		t.Fatal(err)
	}
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepAdmitted)
	data, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	world.vault.put(path, world.phone, data)
	world.vault.put(path, world.enclave, nil)
	world.vault.put(MemberHarnessConfigPath, world.phone, []byte(`{"version":1,"approvals":{"strict":true}}`))
	world.vault.put(MemberHarnessConfigPath, world.other, []byte(`{"version":1,"approvals":{"strict":false}}`))
	world.vault.put(MemberHarnessConfigPath, world.enclave, nil)
	settings, err := readEnclaveDaemonSponsorSettings(t.Context(), file.EnclaveId, enclave, harness)
	if err != nil {
		t.Fatal(err)
	}
	approved, found := settings.Harness.Key("approvals", "strict")
	if settings.Enclave.Name != file.Name || !found || string(approved) != "true" || settings.Harness.Version != 1 {
		t.Fatal("the daemon did not read the ordinary sponsor device's settings")
	}
	if len(world.vault.written) != 0 {
		t.Fatal("the daemon wrote to the sponsor's vault")
	}
}

// TestEnclaveHostKeyStaysInDaemon exercises the same signing frames used by the isolated Linux transport.
func TestEnclaveHostKeyStaysInDaemon(t *testing.T) {
	key := sha256.Sum256([]byte("test signing channel seed"))
	private := ed25519.NewKeyFromSeed(key[:])
	public := private.Public().(ed25519.PublicKey)
	signer, err := NewEnclaveHostKeySigner(private)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	result := make(chan error, 1)
	bound := DefaultEnclaveDaemonSettings().HostKeySignMaxByteCount
	go func() {
		defer server.Close()
		result <- serveEnclaveHostKey(server, signer, bound)
	}()
	message := []byte("test SSH exchange")
	signature, err := requestEnclaveHostKeySignature(client, message, bound)
	if err != nil || !ed25519.Verify(public, message, signature) || bytes.Contains(signature, key[:]) {
		t.Fatalf("the signing client did not receive only a valid signature: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(private, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("the key input was not wiped")
	}
}

func init() {
	// enclave_verify_support_test.go drives the component's verifier codes under "enclave"; this drives the daemon's.
	registerSupportLogCanaryDriver("enclave_daemon", func(t *testing.T, log *SupportLog) {
		testEnclaveDaemonStop(t, log)
		args := testEnclaveDaemonArgs(t)
		args.Support = log
		args.JoinNetwork = func(context.Context) (netip.Addr, error) {
			return netip.Addr{}, errors.New(testSupportLogCanaryStrings[1])
		}
		daemon, err := NewEnclaveDaemon(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := daemon.Run(t.Context()); err == nil {
			t.Fatal("the controlled join error was dropped")
		}
	})
}

// TestEnclaveDaemonIndexerRole starts only the indexer and keeps the agents' readiness and SSH dark.
func TestEnclaveDaemonIndexerRole(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	liveness := make(chan time.Time, 1)
	args.Clock = testEnclaveDaemonClock{held: DefaultEnclaveDaemonSettings().ReadinessPollInterval, liveness: liveness}
	_, bootstrapArgs := testEnclaveBootstrap(t)
	bootstrapArgs.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	formats := DefaultEnclaveFormatSettings()
	var err error
	args.Joined.BootstrapBytes, err = NewEnclaveBootstrap(bootstrapArgs, formats)
	if err != nil {
		t.Fatal(err)
	}
	args.Joined.Bootstrap, err = ParseEnclaveBootstrap(args.Joined.BootstrapBytes, formats)
	if err != nil {
		t.Fatal(err)
	}
	args.Agents.ReadSettings = func(context.Context) (*EnclaveDaemonSponsorSettings, error) {
		t.Fatal("the indexer read the sponsor's vault")
		return nil, nil
	}
	args.Agents.RegisterHostKey = func(context.Context, ed25519.PublicKey) error {
		t.Fatal("the indexer registered an SSH key")
		return nil
	}
	done := make(chan struct{})
	args.StartIndexer = func(context.Context, netip.Addr) (*EnclaveDaemonIndexer, error) {
		return &EnclaveDaemonIndexer{
			Service: &EnclaveDaemonService{Done: done, Close: func() { close(done) }},
			Health: func() EnclaveReadiness {
				select {
				case liveness <- time.Time{}:
				default:
				}
				// what an agents' enclave says is nothing of its
				return EnclaveReadiness{MailReceiverUp: true, HarnessServing: true, CardsTakenOver: true}
			},
		}, nil
	}
	var joinCtx context.Context
	args.JoinNetwork = func(ctx context.Context) (netip.Addr, error) {
		joinCtx = ctx
		return netip.MustParseAddr("192.0.2.1"), nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	argsReads := 0
	var daemon *EnclaveDaemon
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		argsReads++
		if argsReads == 2 {
			defer cancel()
			if got := daemon.Readiness(); got != (EnclaveReadiness{MailReceiverUp: true}) {
				t.Errorf("indexer readiness: %+v", got)
			}
			if joinCtx.Err() != nil {
				t.Error("partial indexer health disarmed the joining deadline")
			}
		}
		return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
	}
	daemon, err = NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestEnclaveDaemonNeedsLifecycleMode refuses a broker launch without an authenticated status reader.
func TestEnclaveDaemonNeedsLifecycleMode(t *testing.T) {
	args := testEnclaveDaemonArgs(t)
	args.Lifecycle = nil
	if _, err := NewEnclaveDaemon(args); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Fatalf("a managed daemon without lifecycle status was accepted: %v", err)
	}
	args.OwnerOperated = true
	if _, err := NewEnclaveDaemon(args); err != nil {
		t.Fatalf("an explicit owner-operated mode was refused: %v", err)
	}
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
	}
	if _, err := NewEnclaveDaemon(args); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Fatalf("ambiguous lifecycle mode was accepted: %v", err)
	}
}

// TestEnclaveDaemonWithdrawsReadinessWhenContainerExits keeps the parent service live while its supervisor ends.
func TestEnclaveDaemonWithdrawsReadinessWhenContainerExits(t *testing.T) {
	settings := DefaultEnclaveContainerSettings()
	container, system, _ := newEnclaveContainerTest(t, settings.StartPollInterval)
	if err := container.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer container.Stop(t.Context())
	supervisorDone, err := container.SupervisorDone()
	if err != nil {
		t.Fatal(err)
	}
	daemon := &EnclaveDaemon{
		ssh: &EnclaveDaemonService{Done: make(chan struct{}), Close: func() {}},
		harness: &EnclaveDaemonService{
			Done: make(chan struct{}), Close: func() {}, Dependencies: []<-chan struct{}{supervisorDone},
		},
		cards: true,
	}
	if got := daemon.Readiness(); got != (EnclaveReadiness{HarnessServing: true, CardsTakenOver: true}) {
		t.Fatalf("starting readiness %+v", got)
	}
	system.supervisor.exit()
	<-supervisorDone
	if got := daemon.Readiness(); got != (EnclaveReadiness{}) {
		t.Fatalf("readiness after supervisor exit: %+v", got)
	}
}

// A Sidecar on the incarnation's identity following net's log, its clock at the log's time.
func newTestEnclaveDaemonSidecar(net *testConfigNet, incarnation testConfigDevice) *Sidecar {
	running := newTestConnectionLifecycleSidecar(net, incarnation)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	running.clock = clock
	return running
}

// Who may ask a real Sidecar for EVIDENCE, read from its verified state (EnclaveEvidencePeer, §11.10's "a member's
// device"): a live untagged device with its member's consent, the sponsor's or another member's; never an enclave's
// incarnation, itself included, a device without consent, an ephemeral worker, a tagged server, a revoked or suspended
// device, an id no row names, nor anyone on a Sidecar that follows no config.
func TestEnclaveEvidencePeerIsAConsentedMembersDevice(t *testing.T) {
	net := newTestEnclaveNet(t)
	incarnation := net.incarnation("evidence peer incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("evidence peer enclave")))
	otherIncarnation := net.incarnation("evidence peer other incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(otherIncarnation, net.member, testConfigId("evidence peer other enclave")))
	_, otherMembersDevice := net.consentedMember("evidence peer other member")
	unconsented := net.device("evidence peer unconsented device", net.member)
	net.admitDevice(net.owner, unconsented, 0)
	worker := net.device("evidence peer worker", net.member)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(worker, nil, true, net.timeMs+60*60*1000, 0))
	serverTag := testConfigId("evidence peer server tag")
	net.withTagOwner(serverTag, net.member)
	server := net.incarnation("evidence peer tagged server")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(server, []Id{serverTag}, false, net.timeMs+60*60*1000, 0))
	revoked := net.device("evidence peer revoked device", net.member)
	net.admitDevice(net.sponsorDevice, revoked, 0)
	suspended := net.device("evidence peer suspended device", net.member)
	net.admitDevice(net.sponsorDevice, suspended, 0)
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !acl.ConsentedFor(revoked.sidecarId, net.member) || !acl.ConsentedFor(suspended.sidecarId, net.member) ||
		acl.ConsentedFor(unconsented.sidecarId, net.member) {
		t.Fatal("the fixture's consent is not as the cases need")
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(revoked, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: suspended.sidecarId.Bytes(), SuspendId: aclTestSuspendId("evidence peer suspension"),
	})
	if !net.log.State().Suspended(suspended.sidecarId) {
		t.Fatal("the suspension did not hold")
	}

	running := newTestEnclaveDaemonSidecar(net.testConfigNet, incarnation)
	for _, peer := range []struct {
		name string
		id   Id
		want bool
	}{
		{name: "the sponsor's device", id: net.sponsorDevice.sidecarId, want: true},
		{name: "another member's consented device", id: otherMembersDevice.sidecarId, want: true},
		{name: "the incarnation itself", id: incarnation.sidecarId, want: false},
		{name: "another enclave's incarnation", id: otherIncarnation.sidecarId, want: false},
		{name: "a device without consent", id: unconsented.sidecarId, want: false},
		{name: "an ephemeral worker", id: worker.sidecarId, want: false},
		{name: "a tagged server", id: server.sidecarId, want: false},
		{name: "a revoked device", id: revoked.sidecarId, want: false},
		{name: "a suspended device", id: suspended.sidecarId, want: false},
		{name: "an id no row names", id: testConfigId("evidence peer nobody"), want: false},
	} {
		if got := running.EnclaveEvidencePeer(peer.id); got != peer.want {
			t.Errorf("%s: %v, want %v", peer.name, got, peer.want)
		}
		// of them all, the sponsor's own device alone reads what the enclave took in while it was offline (QD-1991)
		if got, want := running.EnclaveSponsorPeer(peer.id), peer.id == net.sponsorDevice.sidecarId; got != want {
			t.Errorf("%s: the sponsor's %v, want %v", peer.name, got, want)
		}
	}
	if idle := testComputeSidecar(); idle.EnclaveEvidencePeer(net.sponsorDevice.sidecarId) || idle.EnclaveSponsorPeer(net.sponsorDevice.sidecarId) {
		t.Error("a Sidecar following no config took a peer")
	}
}

// What a real Sidecar refuses before it files its host key (RegisterEnclaveHostKey), each with nothing posted: a call
// for another sidecar than its identity, a key of the wrong size, another enclave's id, an indexer's incarnation, a
// Sidecar following no config, and a suspended incarnation; a key the log already holds as this incarnation's live ssh
// key files nothing and succeeds, and one whose id the log holds otherwise refuses, since the log refuses a key_id twice.
func TestEnclaveHostKeyRegistrationRefusesOutsideItsAdmission(t *testing.T) {
	ctx := t.Context()
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("host key refusals enclave")
	incarnation := net.incarnation("host key refusals incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	indexerEnclaveId := testConfigId("host key refusals indexer enclave")
	indexer := net.incarnation("host key refusals indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, indexerEnclaveId))
	public := testConfigDeviceKey("host key refusals ssh key").Public().(ed25519.PublicKey)
	keyId := sha256.Sum256(public)
	notAfter := net.log.State().SidecarRow(incarnation.sidecarId).GetNotAfter()
	net.mustPost(incarnation, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{
		Header: net.header(), MemberId: net.member.Bytes(), Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, KeyId: keyId[:],
		Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, PublicKey: bytes.Clone(public), NotAfter: notAfter,
	})
	// another key whose id is the hash of a third key, so its id is held under other bytes
	held := testConfigDeviceKey("host key refusals held under another key").Public().(ed25519.PublicKey)
	heldId := sha256.Sum256(held)
	net.mustPost(incarnation, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{
		Header: net.header(), MemberId: net.member.Bytes(), Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, KeyId: heldId[:],
		Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, PublicKey: testConfigDeviceKey("host key refusals other bytes").Public().(ed25519.PublicKey), NotAfter: notAfter,
	})
	running := newTestEnclaveDaemonSidecar(net.testConfigNet, incarnation)
	indexerSidecar := newTestEnclaveDaemonSidecar(net.testConfigNet, indexer)
	following := testComputeSidecar()
	following.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: incarnation.sidecarId, IdentityPublicKey: incarnation.publicKey()}
	fresh := testConfigDeviceKey("host key refusals fresh key").Public().(ed25519.PublicKey)
	n := net.n

	if err := running.RegisterEnclaveHostKey(ctx, enclaveId, incarnation.sidecarId, public); err != nil {
		t.Fatalf("the live key: %v", err)
	}
	for _, refused := range []struct {
		name      string
		running   *Sidecar
		enclaveId Id
		sidecarId Id
		public    ed25519.PublicKey
	}{
		{name: "another sidecar than its identity", running: running, enclaveId: enclaveId, sidecarId: net.sponsorDevice.sidecarId, public: fresh},
		{name: "a short key", running: running, enclaveId: enclaveId, sidecarId: incarnation.sidecarId, public: fresh[:31]},
		{name: "another enclave's id", running: running, enclaveId: indexerEnclaveId, sidecarId: incarnation.sidecarId, public: fresh},
		{name: "an indexer's incarnation", running: indexerSidecar, enclaveId: indexerEnclaveId, sidecarId: indexer.sidecarId, public: fresh},
		{name: "a Sidecar following no config", running: following, enclaveId: enclaveId, sidecarId: incarnation.sidecarId, public: fresh},
		{name: "a key whose id the log holds for other bytes", running: running, enclaveId: enclaveId, sidecarId: incarnation.sidecarId, public: held},
	} {
		if err := refused.running.RegisterEnclaveHostKey(ctx, refused.enclaveId, refused.sidecarId, refused.public); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
	if net.n != n {
		t.Fatalf("the log moved from %d to %d", n, net.n)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: incarnation.sidecarId.Bytes(), SuspendId: aclTestSuspendId("host key refusals suspension"),
	})
	n = net.n
	if err := running.RegisterEnclaveHostKey(ctx, enclaveId, incarnation.sidecarId, public); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Errorf("a suspended incarnation: %v", err)
	}
	if net.n != n {
		t.Fatalf("the log moved from %d to %d", n, net.n)
	}
}

// The test's stand-in for a follow of net's log: each hint wakes it, and it publishes the log's position, as a follow that
// applied the posted entry would; the net's log applied it before the post was answered.
func testEnclaveDaemonFollow(t *testing.T, running *Sidecar, net *testConfigNet) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	client := &ConfigClient{
		args: &ConfigClientArgs{NetworkId: net.networkId}, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1),
		position: NewMonitorValue(net.n), stopped: NewMonitorValue[*ConfigForkError](nil),
	}
	client.configLog.Store(net.log)
	running.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-client.wake:
				client.position.Set(net.log.State().n)
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// An agents' incarnation files its host key through its real Sidecar's act on the test log (RegisterEnclaveHostKey, ENC-M14-15
// with ENC-M14-03's rule): one KeyRegister of purpose ssh, signed by the incarnation's own identity key, naming its
// sponsor, the key's hash as its id and the admission's not_after, which the log takes, the call returning once the
// follower holds it; a second call finds it live and posts nothing.
func TestEnclaveHostKeyRegistersOnceThroughItsOwnAct(t *testing.T) {
	ctx := t.Context()
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("host key filing enclave")
	incarnationId := testConfigId("host key filing incarnation")
	running := newTestBridgeFileSidecar(t, net.networkId, incarnationId)
	admit := net.enclaveAdmission(testConfigDevice{sidecarId: incarnationId, key: testConfigDeviceKey("host key filing incarnation")}, net.member, enclaveId)
	admit.IdentityPublicKey = bytes.Clone(running.currentIdentity().IdentityPublicKey)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	row := net.log.State().SidecarRow(incarnationId)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	running.clock = clock
	api := &testBridgeFileApi{net: net.testConfigNet}
	sidecarApi, err := newSidecarApi(running.settings, api, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecarApi.SetByJwt("a-synthetic-client-token-for-the-host-key")
	sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) {
		return "a-synthetic-proof", nil
	})
	running.sidecarApi = sidecarApi
	t.Cleanup(running.InstallAuthority(&testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: net.testConfigNet}))
	testEnclaveDaemonFollow(t, running, net.testConfigNet)

	public := testConfigDeviceKey("host key filing ssh key").Public().(ed25519.PublicKey)
	if err := running.RegisterEnclaveHostKey(ctx, enclaveId, incarnationId, public); err != nil {
		t.Fatal(err)
	}
	if len(api.posts) != 1 {
		t.Fatalf("%d posts", len(api.posts))
	}
	keyId := sha256.Sum256(public)
	key := net.log.State().RegisteredKey(keyId[:])
	if key == nil || key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH || key.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 ||
		!bytes.Equal(key.GetPublicKey(), public) || !bytes.Equal(key.GetSigner(), incarnationId.Bytes()) ||
		!bytes.Equal(key.GetMemberId(), net.member.Bytes()) || key.GetNotAfter() != row.GetNotAfter() || key.GetRevokedAt() != 0 {
		t.Fatalf("the key's row: %v", key)
	}
	n := net.n
	if err := running.RegisterEnclaveHostKey(ctx, enclaveId, incarnationId, public); err != nil {
		t.Fatalf("the second call: %v", err)
	}
	if len(api.posts) != 1 || net.n != n {
		t.Fatalf("the second call posted: %d posts, the log at %d from %d", len(api.posts), net.n, n)
	}
}

// An agents' incarnation's real Sidecar beside its sponsor's vault: the enclaves base on the test log; the vault the
// sponsor's device created, an EVS test world whose pushes that device signs; the incarnation admitted under the
// sponsor for file's enclave; and a Sidecar on the incarnation's persisted identity whose follower holds the log and
// whose member replica's EVS client reads the vault over the world's transport, judged by the log's verified state.
// The client's read-receipt gate has no depositor yet, as before RecordReplica binds RecordReceipts to it.
type testEnclaveSponsorWorld struct {
	net         *testEnclaveNet
	vault       *evsTestWorld
	incarnation testConfigDevice
	file        *EnclaveSettingsFile
	core        *Sidecar
	evs         *EvsClient
}

// The world, nothing pushed to the vault yet.
func newTestEnclaveSponsorWorld(t *testing.T) *testEnclaveSponsorWorld {
	t.Helper()
	net := newTestEnclaveNet(t)
	vault := newEvsTestWorld(t)
	writer := net.sponsorDevice
	net.mustPost(writer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	state := net.log.State()
	pin := state.Pin()
	vault.signer = &evsTestSigner{sidecarId: writer.sidecarId, privateKey: writer.key}
	vault.authVersion, vault.authChain = pin.GetVersion(), pin.GetChain()
	vault.config.repo = state.Repo(vault.repoId)
	vault.config.identityKeys = map[Id][]byte{writer.sidecarId: state.IdentityKey(writer.sidecarId)}
	vault.config.writers, vault.config.readers = []Id{writer.sidecarId}, []Id{writer.sidecarId}

	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepAdmitted)
	incarnation := net.incarnation("sponsor reader incarnation")
	net.mustPost(writer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, file.EnclaveId))

	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	keys := &sidecarIdentityKeys{
		identitySeed:  incarnation.key.Seed(),
		clientKeySeed: testConfigDeviceKey("sponsor reader client").Seed(),
	}
	defer keys.erase()
	clientId := testConfigId("sponsor reader client")
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: net.networkId, SidecarId: incarnation.sidecarId, ClientId: clientId,
		Generation: 1, IssuedAt: time.UnixMilli(net.timeMs),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	identity, err := persistSidecarIdentity(secrets, keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: net.networkId, SidecarId: incarnation.sidecarId, ClientId: clientId,
		Generation: 1, ConnectInstanceId: testConfigId("sponsor reader instance"),
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	core := &Sidecar{
		ctx: ctx, cancel: cancel, instance: instance, networkId: &net.networkId, identity: identity,
		coreSecrets: secrets, settings: cheapKeychainSettings(), clock: clock, log: NewNoopLogger(),
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	follower := &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client}
	core.configFollower.Store(follower)
	core.authorities.authority = client.Authority()
	reader := vault.reader(t, incarnation.sidecarId)
	reader.client.args.NetworkId = net.networkId
	reader.client.args.Identity = core.Identity
	reader.client.args.Config = func() GkmAuthView { return client.State() }
	core.memberReplica = &MemberReplica{
		running: core, ctx: ctx, identity: *identity.clone(), evs: reader.client, follower: follower,
	}
	return &testEnclaveSponsorWorld{net: net, vault: vault, incarnation: incarnation, file: file, core: core, evs: reader.client}
}

// The vault's commits so far.
func (self *testEnclaveSponsorWorld) commitCount() int {
	self.vault.stateLock.Lock()
	defer self.vault.stateLock.Unlock()
	return len(self.vault.commits)
}

// For the nonwriter control, withhold just this incarnation's vault writer role in EVS's current view.
// The admission, signer, readers, historical pins and all other writers still come from the verified log.
type testEnclaveReadOnlyVault struct {
	GkmAuthView
	vaultId       Id
	incarnationId Id
}

// Retain the sponsor's own writer status and leave the underlying view unchanged.
func (self *testEnclaveReadOnlyVault) RepoWriters(repoId Id) []Id {
	writers := self.GkmAuthView.RepoWriters(repoId)
	if repoId != self.vaultId {
		return writers
	}
	return slices.DeleteFunc(slices.Clone(writers), func(id Id) bool { return id == self.incarnationId })
}

// The time of the state it stands for, before which no read is judged.
func (self *testEnclaveReadOnlyVault) TimeMs() int64 {
	return self.GkmAuthView.(interface{ TimeMs() int64 }).TimeMs()
}

// EnclaveDaemonSponsorReader, what ur enclave boot hands the agents' role, on a real Sidecar whose identity is the
// incarnation: its tagged row maps to its sponsor for this read alone, so it reads enclaves/<id>.json and
// harness/config.json from the sponsor's vault as the sponsor's device wrote them, through the replica's verifying EVS
// client, and writes nothing. QD-1987 grants the incarnation its own writer stream in this vault. A writer
// reads without receipts. With only read access, §16.8 requires a receipt before decryption and refuses a
// read with no depositor. A missing harness config reads as missing, which
// the role takes. Each is refused (ErrEnclaveSettingsUnavailable): no file yet, a reader for another enclave of the
// sponsor than the admission's tag, though the sponsor wrote that enclave's file, one for another sidecar than the
// identity, a file whose role is not agents, a removed file, and a suspended incarnation; a reader built before a
// change reads the change.
func TestEnclaveDaemonSponsorReaderReadsTheSponsorsVault(t *testing.T) {
	testEnclaveDaemonSponsorReader(t, true)
	testEnclaveDaemonSponsorReader(t, false)
}

// Each case starts without a depositor or cached vault state.
func testEnclaveDaemonSponsorReader(t *testing.T, writer bool) {
	t.Helper()
	ctx := t.Context()
	world := newTestEnclaveSponsorWorld(t)
	net, core, file := world.net, world.core, world.file
	enclaveId, incarnationId := file.EnclaveId, world.incarnation.sidecarId
	vaultId := world.vault.repoId
	config := world.evs.args.Config
	if !slices.Contains(config().RepoReaders(vaultId), incarnationId) ||
		!slices.Contains(config().RepoWriters(vaultId), incarnationId) {
		t.Fatal("signed admission did not grant the sponsor's vault stream")
	}
	if !writer {
		world.evs.args.Config = func() GkmAuthView {
			return &testEnclaveReadOnlyVault{GkmAuthView: config(), vaultId: vaultId, incarnationId: incarnationId}
		}
	}
	settingsPath := EnclaveSettingsPath(enclaveId)
	read, err := core.EnclaveDaemonSponsorReader(enclaveId, incarnationId)
	if err != nil {
		t.Fatal(err)
	}
	pushFile := func(file *EnclaveSettingsFile, changes ...*evsTestChange) {
		t.Helper()
		var data []byte
		if file != nil {
			if data, err = MarshalEnclaveSettingsFile(file, core.settings.Enclave); err != nil {
				t.Fatal(err)
			}
		}
		world.vault.push(append(changes, &evsTestChange{path: settingsPath, content: data, segment: data != nil})...)
	}
	refused := func(what string, read func(context.Context) (*EnclaveDaemonSponsorSettings, error)) {
		t.Helper()
		if settings, err := read(ctx); !errors.Is(err, ErrEnclaveSettingsUnavailable) {
			t.Errorf("%s: %+v, %v", what, settings, err)
		}
	}

	refused("no file yet", read)
	pushFile(file, &evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}})
	if sponsor, err := read(ctx); writer {
		if err != nil || sponsor == nil || sponsor.Enclave == nil || sponsor.Enclave.EnclaveId != enclaveId {
			t.Fatalf("writer without a depositor: %+v, %v", sponsor, err)
		}
	} else if !errors.Is(err, ErrEvsReceiptGate) || sponsor != nil {
		t.Fatalf("nonwriter without a depositor: %+v, %v", sponsor, err)
	}
	// the depositor's stand-in: each read's repo and the objects it names, an inline file naming none, which
	// RecordReceipts deposits nothing for
	var depositLock sync.Mutex
	deposited := map[Id][]int{}
	world.evs.SetReceiptDepositor(func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
		depositLock.Lock()
		defer depositLock.Unlock()
		deposited[repoId] = append(deposited[repoId], len(objectIds))
		return nil
	})
	sponsor, err := read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	depositLock.Lock()
	if writer {
		if len(deposited) != 0 {
			t.Errorf("writer deposited receipts %v", deposited)
		}
	} else if len(deposited) != 1 || !slices.ContainsFunc(deposited[vaultId], func(count int) bool { return 0 < count }) {
		t.Errorf("receipts deposited %v, want the sponsor's vault's naming the file's segment", deposited)
	}
	depositLock.Unlock()
	if sponsor.Enclave.EnclaveId != enclaveId || sponsor.Enclave.Name != file.Name || sponsor.Enclave.Role != "agents" ||
		string(sponsor.Enclave.Harness) != string(file.Harness) || sponsor.Harness.Source != MemberHarnessConfigSourceMissing {
		t.Fatalf("the sponsor's settings without a harness config: %+v %+v", sponsor.Enclave, sponsor.Harness)
	}
	harnessVersion := world.vault.push(
		&evsTestChange{path: path.Dir(MemberHarnessConfigPath), children: []string{path.Base(MemberHarnessConfigPath)}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"approvals":{"strict":true}}`)},
	)
	if sponsor, err = read(ctx); err != nil {
		t.Fatal(err)
	}
	approved, found := sponsor.Harness.Key("approvals", "strict")
	if sponsor.Enclave.Name != file.Name || sponsor.Harness.Source != MemberHarnessConfigSourceFile || !found ||
		string(approved) != "true" || sponsor.Harness.Version != harnessVersion ||
		sponsor.Harness.WriterSidecarId != net.sponsorDevice.sidecarId || sponsor.Harness.VaultId != world.vault.repoId {
		t.Fatalf("the sponsor's settings: %+v %+v", sponsor.Enclave, sponsor.Harness)
	}
	// another enclave of the same sponsor, its file the sponsor's too: only the admission's tag keeps it from this
	// incarnation
	other := *file
	other.EnclaveId, other.Name, other.Incarnations = testConfigId("sponsor reader other enclave"), "other", nil
	otherPath := EnclaveSettingsPath(other.EnclaveId)
	otherData, err := MarshalEnclaveSettingsFile(&other, core.settings.Enclave)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.push(
		&evsTestChange{path: path.Dir(otherPath), children: []string{path.Base(otherPath)}},
		&evsTestChange{path: otherPath, content: otherData, segment: true},
	)
	commits := world.commitCount()

	otherEnclave, err := core.EnclaveDaemonSponsorReader(other.EnclaveId, incarnationId)
	if err != nil {
		t.Fatal(err)
	}
	refused("another enclave than the admission's tag", otherEnclave)
	notItself, err := core.EnclaveDaemonSponsorReader(enclaveId, net.sponsorDevice.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	refused("another sidecar than the identity", notItself)

	indexer := *file
	indexer.Role, indexer.Incarnations = "indexer", nil
	pushFile(&indexer)
	refused("a file whose role is not agents", read)
	pushFile(nil)
	refused("a removed file", read)
	pushFile(file)
	if sponsor, err = read(ctx); err != nil || sponsor.Enclave.Role != "agents" {
		t.Fatalf("the file written again: %+v, %v", sponsor, err)
	}
	if world.commitCount() != commits+3 {
		t.Fatalf("the vault holds %d commits, want the test's %d", world.commitCount(), commits+3)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: incarnationId.Bytes(), SuspendId: aclTestSuspendId("sponsor reader suspension"),
	})
	refused("a suspended incarnation", read)
}
