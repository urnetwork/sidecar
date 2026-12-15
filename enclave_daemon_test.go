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
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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
	settings := DefaultSidecarSettings()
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
	settings := DefaultSidecarSettings()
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
	daemon.MarkTaintedInput(EnclaveEgressExits)
	if daemon.TaintedInput() {
		t.Fatal("the flag was set outside egress none")
	}
	daemon.MarkTaintedInput(EnclaveEgressNone)
	daemon.MarkTaintedInput(EnclaveEgressAuto)
	if !daemon.TaintedInput() {
		t.Fatal("a tainted input taken at egress none was forgotten")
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
			Health: func() (bool, bool) {
				select {
				case liveness <- time.Time{}:
				default:
				}
				return true, false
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
