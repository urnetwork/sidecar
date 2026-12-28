//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the explicitly selected as-offered room path accepts a key-only
// response. The general verifier and post-join identity stay separate.
func TestEnclaveRoomBootIdentity(t *testing.T) {
	keys, _ := testEnclaveKeys(t)
	full := bridge.TestSigningKey("enclave-room-test-public").PublicKey()
	hash := bridge.SigningKeyHash(full)
	keys.IdentityPublicKey = hash[:]
	expected := &protocol.EnclaveEvidenceAnswer{Keys: keys, IdentityPublicKey: full}
	nonce := bytes.Repeat([]byte{0x55}, 32)
	for _, change := range []string{"", "missing", "substitution", "malformed", "quote", "mixed", "extra", "duplicate", "hash"} {
		answer := proto.Clone(expected).(*protocol.EnclaveEvidenceAnswer)
		switch change {
		case "missing":
			answer.IdentityPublicKey = nil
		case "substitution":
			answer.IdentityPublicKey[1] ^= 1
		case "malformed":
			answer.IdentityPublicKey = answer.IdentityPublicKey[1:]
		case "quote":
			answer.Evidence = []byte{1}
		case "mixed":
			answer.CertificateTable = []byte{2}
		case "hash":
			answer.Keys.IdentityPublicKey[0] ^= 1
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		switch change {
		case "extra":
			body = append(body, 0x40, 0x01)
		case "duplicate":
			body = append(body, body...)
		}
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(r *http.Request) (*http.Response, error) {
			return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), nil
		})
		result, err := client.roomKeys(t.Context(), testEnclaveClientId, nonce)
		if change != "" {
			if result != nil || !errors.Is(err, ErrEnclaveEvidenceInvalid) {
				t.Fatalf("accepted %s boot response: %v", change, err)
			}
			continue
		}
		if err != nil || !proto.Equal(result, expected) {
			t.Fatalf("room public identity refused: %v", err)
		}
		if CheckEnclaveEvidenceAnswer(result, client.formats) == nil || enclaveRoomAnswer(result, false) {
			t.Fatal("boot answer accepted for an attested or peer exchange")
		}
		result.IdentityPublicKey = nil
		if !enclaveRoomAnswer(result, false) {
			t.Fatal("key-only health refused")
		}
	}
}

// Ensure the complete device request reaches the exact route, with
// one opaque bundle or a role-specific health report, never both.
func TestEnclaveProvisionDeviceRoutes(t *testing.T) {
	view := testEnclaveClientView()
	view.EnclaveId = testEnclaveClientId.Bytes()
	view.Incarnation = 2
	view.BootstrapSha256 = bytes.Repeat([]byte{0x43}, 32)
	sealed := []byte("synthetic ciphertext")
	count := 0
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(r *http.Request) (*http.Response, error) {
		count++
		path := "/v1/enclaves/" + EvsKeyId(testEnclaveClientId)
		if r.Header.Get("Authorization") != "Bearer synthetic-room-token" || r.Header.Get("DPoP") == "" {
			t.Fatal("missing authenticated device transport")
		}
		switch count {
		case 1, 2:
			raw, err := io.ReadAll(r.Body)
			var request protocol.EnclaveProvisionRequest
			if err != nil || !enclaveReadCanonical(raw, &request) || r.Method != http.MethodPost || r.URL.RequestURI() != path+"/provision" ||
				request.Incarnation != view.Incarnation || !bytes.Equal(request.BootstrapSha256, view.BootstrapSha256) {
				t.Fatal("changed provision binding")
			}
			if count == 1 && (!bytes.Equal(request.SealedBundle, sealed) || request.Ready != nil) || count == 2 && (len(request.SealedBundle) != 0 || !request.Ready.GetSearchUp() || !request.Ready.GetMailReceiverUp()) {
				t.Fatal("missing or combined step")
			}
		case 3:
			if r.Method != http.MethodPost || r.URL.RequestURI() != path+"/stop?incarnation=2" || r.Body != nil {
				t.Fatal("stop leaked additional information")
			}
		case 4:
			if r.Method != http.MethodDelete || r.URL.RequestURI() != path+"?incarnation=2" || r.Body != nil {
				t.Fatal("remove leaked additional information")
			}
		case 5:
			if r.Method != http.MethodGet || r.URL.RequestURI() != path || r.Header.Get("Idempotency-Key") != enclaveWireKey(view.BootstrapSha256) {
				t.Fatal("effect lookup changed key")
			}
		default:
			t.Fatal("unexpected mutation or retry")
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), nil
	})
	post := &protocol.EnclaveProvisionRequest{Incarnation: 2, BootstrapSha256: view.BootstrapSha256, SealedBundle: sealed}
	if _, err := client.provision(t.Context(), testEnclaveClientId, post); err != nil {
		t.Fatal(err)
	}
	post.Ready = &protocol.EnclaveReadyReport{Role: protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, MailReceiverUp: true, SearchUp: true}
	if _, err := client.provision(t.Context(), testEnclaveClientId, post); !errors.Is(err, ErrComputeServiceRequest) {
		t.Fatal("combined request reached wire")
	}
	post.SealedBundle = nil
	if _, err := client.provision(t.Context(), testEnclaveClientId, post); err != nil {
		t.Fatal(err)
	}
	for _, remove := range []bool{false, true} {
		if _, err := client.endRoom(t.Context(), testEnclaveClientId, 2, remove); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.effectView(t.Context(), testEnclaveClientId, view.BootstrapSha256); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatal("missing route")
	}
}

// New attempts require a different B. A tool cannot present a personal
// effect or bypass the approval context.
func TestEnclaveStartAuthorities(t *testing.T) {
	b := []byte("synthetic bootstrap")
	key, err := EnclaveStartEffectKey(EnclaveStartPerson, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []uint32{EnclaveStartApproved, EnclaveStartKeeper, EnclaveStartPerson, 3} {
		changed := bytes.Clone(b)
		if mode == EnclaveStartPerson {
			changed[0] ^= 1
		}
		other, err := EnclaveStartEffectKey(mode, changed)
		if other == key || (err == nil) != (mode == EnclaveStartKeeper || mode == EnclaveStartPerson) {
			t.Fatalf("accepted interchangeable mode %d", mode)
		}
	}
	var p EnclaveProvisioner
	if _, err := p.Run(context.Background(), EnclaveLaunchReview{}, nil, key[:]); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("grantless provisioning")
	}
}

// A synthetic native startup has no approved host until one is supplied.
// A rejected installer cannot leave a partially registered action.
func TestEnclaveProvisionHostRequiresCurrentBindings(t *testing.T) {
	client := newEnclaveClient(&enclaveClientArgs{})
	if client.provisionHost(nil) != nil || client.launch != nil {
		t.Fatal("unconfigured client exposed a launcher")
	}
	calls := 0
	client.settings.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		calls++
		return nil, nil, ErrEnclaveShapeUnoffered
	}
	if err := client.provisionHost(nil); !errors.Is(err, ErrEnclaveShapeUnoffered) || client.launch != nil || client.unregister != nil {
		t.Fatal("rejected provisioner was installed")
	}
	client.close()
	if err := client.provisionHost(nil); !errors.Is(err, ErrEnclaveNoProvider) || calls != 1 {
		t.Fatal("closed client retried provisioning")
	}
}

// What an app asks before it offers an install: the answer changes with the setting alone, and asking opens no provider.
func TestNoEnclaveProvider(t *testing.T) {
	settings := testDefaultSettings()
	device := &Sidecar{settings: settings}
	if !device.NoEnclaveProvider() || !(*Sidecar)(nil).NoEnclaveProvider() || !(&Sidecar{}).NoEnclaveProvider() {
		t.Fatal("a default device has an enclave provider")
	}
	settings.Enclave.Client.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		t.Fatal("asking opened the provider")
		return nil, nil, nil
	}
	if device.NoEnclaveProvider() {
		t.Fatal("a provided device says that nobody provides")
	}
	settings.Enclave.Client.Provision = nil
	if !device.NoEnclaveProvider() {
		t.Fatal("the provider is gone")
	}
	// a template runs in an enclave of the person's own agents, so a device that opens none takes none
	for _, without := range []*Sidecar{device, {}, nil} {
		if answer := *without.EnclaveProvider(); answer != (EnclaveProviderAnswer{None: true}) {
			t.Fatalf("a device without enclaves answers %+v", answer)
		}
	}
}

// A room may boot for longer than one request may take, so the device asks the broker for the same nonce until the room
// answers, at once where the broker held the ask and paced where it did not, and leaves a broker that never ends it
// (ATTACH-16).
func TestEnclaveRoomKeysAreAskedForUntilTheRoomAnswers(t *testing.T) {
	keys, _ := testEnclaveKeys(t)
	full := bridge.TestSigningKey("enclave-slow-room-public").PublicKey()
	hash := bridge.SigningKeyHash(full)
	keys.IdentityPublicKey = hash[:]
	expected := &protocol.EnclaveEvidenceAnswer{Keys: keys, IdentityPublicKey: full}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultEnclaveSettings()
	if request := DefaultInferSettings().ComputeServiceRequestTimeout; request <= settings.EvidencePollTimeout || settings.AttestingTimeout <= request {
		t.Fatalf("an ask is held %s and a room boots for %s, about a request's bound of %s", settings.EvidencePollTimeout, settings.AttestingTimeout, request)
	}
	nonce := bytes.Repeat([]byte{0x5c}, settings.Formats.NonceByteCount)
	for _, c := range []struct {
		name string
		// the asks the broker answers empty before the room's answer, 0 for a room that never gives one
		pending int
		held    time.Duration
		asks    int
	}{
		{name: "a slow room", pending: 5, held: settings.EvidencePollTimeout, asks: 6},
		{name: "a broker that holds nothing", pending: 3, asks: 4},
		{name: "a broker that never ends it", held: settings.EvidencePollTimeout, asks: int(settings.AttestingTimeout/settings.EvidencePollTimeout) + 1},
	} {
		clock := newTokenTestClock()
		targets := []string{}
		client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(request *http.Request) (*http.Response, error) {
			targets = append(targets, request.URL.String())
			if 0 < c.pending && c.pending < len(targets) {
				return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), nil
			}
			clock.Advance(c.held)
			return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, nil), nil
		})
		type outcome struct {
			answer *protocol.EnclaveEvidenceAnswer
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			answer, err := client.awaitRoomKeys(t.Context(), testEnclaveClientId, nonce, clock, settings)
			done <- outcome{answer: answer, err: err}
		}()
		if c.held == 0 {
			for pause := range c.pending {
				if waits := clock.awaitArmed(t, pause+1); waits != settings.ReadinessPollInterval {
					t.Errorf("%s was asked again after %s", c.name, waits)
				}
				clock.Advance(settings.ReadinessPollInterval)
			}
		}
		ended := <-done
		if c.pending == 0 && !errors.Is(ended.err, ErrEnclaveEvidencePending) || c.pending != 0 && (ended.err != nil || !proto.Equal(ended.answer, expected)) {
			t.Errorf("%s ended with %v, %v", c.name, ended.answer, ended.err)
		}
		if len(targets) != c.asks || len(slices.Compact(slices.Clone(targets))) != 1 {
			t.Errorf("%s was asked %d times, not %d for one nonce: %v", c.name, len(targets), c.asks, targets)
		}
	}
}

// The key client of a launching device: the repos it was asked to make writable, and its answer.
type testEnclaveConfigKeys struct {
	GkmClient
	err     error
	repoIds []Id
	// runs as a repo is asked for, where the test sets it
	asked func()
}

// Records the repo and refuses as the test set.
func (self *testEnclaveConfigKeys) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	self.repoIds = append(self.repoIds, repoId)
	if self.asked != nil {
		self.asked()
	}
	return nil, self.err
}

// §11.7 step 5: the launching device turns the config key a stopped incarnation's revocation retired, before it admits
// the next, which cannot. A key service that is away does not stop the launch, an ended launch does stop.
func TestEnclaveLaunchTurnsTheConfigKeyBeforeItAdmits(t *testing.T) {
	net := newTestEnclaveNet(t)
	device := newTestEnclaveDaemonSidecar(net.testConfigNet, net.sponsorDevice)
	keys := &testEnclaveConfigKeys{GkmClient: newGkmRefusingClient()}
	follower := device.ConfigFollower()
	follower.args = &SidecarConfigFollowerArgs{Gkm: keys}
	host := &EnclaveProvisioner{device: device}
	configRepoId, err := IdFromBytes(follower.Client().State().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := host.turnConfigKey(t.Context()); err != nil {
			t.Fatal(err)
		}
		keys.err = ErrGkmUnavailable
	}
	if !slices.Equal(keys.repoIds, []Id{configRepoId, configRepoId}) {
		t.Fatalf("the launch made %v writable, not the config repo %s", keys.repoIds, configRepoId)
	}
	ended, end := context.WithCancel(t.Context())
	end()
	if err := host.turnConfigKey(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("an ended launch: %v", err)
	}
}

// A provision source that has one image and answers nothing else.
type testEnclaveImageSource struct {
	EnclaveProvisionSource
	image EnclaveRoomImage
}

func (self *testEnclaveImageSource) RoomImage(context.Context, EnclaveLaunchReview) (EnclaveRoomImage, error) {
	return self.image, nil
}

// The launch's own step looks at the config key before the next incarnation has so much as an id: one that ends as it
// looks has named and admitted nobody.
func TestEnclaveAdmissionLooksAtTheConfigKeyFirst(t *testing.T) {
	gate := newTestAttestGateWorld(t, false)
	ticket := testAttestTicketAt(t, gate.batch(t, testAttestSitting, 3, false), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC))
	gate.clock.Set(ticket.ticket.NotBefore.Add(time.Hour))
	gate.keep(t, ticket)

	test := newTestEnclaveLaunch(t, true)
	net, deviceId := test.net, test.net.owner.sidecarId
	device := newTestEnclaveDaemonSidecar(net.testConfigNet, net.owner)
	t.Cleanup(device.InstallAuthority(&testEnclaveLogAuthority{testActAuthority: newTestActAuthority(), log: net.log}))
	ctx, end := context.WithCancel(t.Context())
	defer end()
	keys := &testEnclaveConfigKeys{GkmClient: newGkmRefusingClient(), asked: end}
	follower := device.ConfigFollower()
	follower.args = &SidecarConfigFollowerArgs{Gkm: keys}
	configRepoId, err := IdFromBytes(follower.Client().State().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	host := &EnclaveProvisioner{
		EnclaveProvisionSource: &testEnclaveImageSource{image: EnclaveRoomImage{Version: "current", PayloadRootSha256: sha256.Sum256([]byte("a room's image")),
			ProfileExpiresMs: net.timeMs + time.Hour.Milliseconds()}},
		device: device, store: test.launch.store, gate: gate.gate,
	}
	test.launch.device, test.launch.host = device, host
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveClientComponentName}, component: &EnclaveClient{launch: test.launch}},
	}})
	memberId, _ := configRowMember(net.log.State().SidecarRow(deviceId))
	// the enclave's settings, which stand as this attempt read them: nothing is admitted for one that was removed since
	enclaveId := testConfigId("an enclave started again")
	test.vault.save(t, deviceId, enclaveId, "studio")
	read, err := host.store.Read(ctx, enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	attempt := &enclaveAttempt{
		host: host, file: read.File, read: read, state: &EnclaveProvisionState{EffectKey: enclaveWireKey(bytes.Repeat([]byte{7}, 32))},
		review: EnclaveLaunchReview{EnclaveId: enclaveId, NetworkId: net.networkId, MemberId: memberId, DeviceId: deviceId,
			Role: "agents", Provider: EnclaveProviderCathedral, Shape: "cpu-1", Incarnation: 2, DisclosureVersion: 2},
	}
	if err := attempt.current(ctx); err != nil {
		t.Fatalf("the launch does not stand: %v", err)
	}
	if err := attempt.admit(ctx); !errors.Is(err, context.Canceled) || !slices.Equal(keys.repoIds, []Id{configRepoId}) {
		t.Fatalf("the launch made %v writable, not the config repo %s, and ended with %v", keys.repoIds, configRepoId, err)
	}
	if attempt.target != (EnclaveLifecycleTarget{}) || attempt.state.SidecarId != nil {
		t.Fatalf("a launch that ended at the key named an incarnation: %+v", attempt.target)
	}
}

// A direct ends with the incarnation its approval named (§11.8): the provisioner claims the next one from settings that
// still say direct, by a start reviewed at auto, and the file it will write names neither the direct nor its key.
func TestEnclaveProvisionStartEndsADirect(t *testing.T) {
	gate := newTestAttestGateWorld(t, false)
	ticket := testAttestTicketAt(t, gate.batch(t, testAttestSitting, 3, false), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC))
	gate.clock.Set(ticket.ticket.NotBefore.Add(time.Hour))
	gate.keep(t, ticket)

	test := newTestEnclaveLaunch(t, true)
	net, store, deviceId := test.net, test.launch.store, test.net.owner.sidecarId
	device := newTestEnclaveDaemonSidecar(net.testConfigNet, net.owner)
	t.Cleanup(device.InstallAuthority(&testEnclaveLogAuthority{testActAuthority: newTestActAuthority(), log: net.log}))
	source := &testEnclaveImageSource{image: EnclaveRoomImage{Version: "current", PayloadRootSha256: sha256.Sum256([]byte("a room's image")),
		ProfileExpiresMs: net.timeMs + time.Hour.Milliseconds()}}
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: device, State: test.launch.state, AdminCommands: source, Settings: store.settings})
	if err != nil {
		t.Fatal(err)
	}
	host := &EnclaveProvisioner{
		EnclaveProvisionSource: source, device: device, store: store, gate: gate.gate, admitter: admitter,
		client: newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}},
			func(*http.Request) (*http.Response, error) { return nil, errors.New("a claim asks the broker nothing") }),
	}
	test.launch.device, test.launch.host = device, host
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveClientComponentName}, component: &EnclaveClient{launch: test.launch}},
	}})

	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	key := sha256.Sum256([]byte("the direct's approval"))
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	file.Egress, file.EgressOffEffectKey = string(EnclaveEgressDirect), hex.EncodeToString(key[:])
	data, err := MarshalEnclaveSettingsFile(file, store.settings)
	if err != nil {
		t.Fatal(err)
	}
	test.vault.save(t, deviceId, file.EnclaveId, file.Name)
	test.vault.put(EnclaveSettingsPath(file.EnclaveId), deviceId, data)

	memberId, _ := configRowMember(net.log.State().SidecarRow(deviceId))
	attempt, err := host.prepare(t.Context(), EnclaveLaunchReview{EnclaveId: file.EnclaveId, NetworkId: net.networkId, MemberId: memberId, DeviceId: deviceId,
		Name: file.Name, Role: file.Role, Provider: file.Provider, Shape: file.Shape, Egress: string(EnclaveEgressAuto),
		Incarnation: file.Incarnations[0].Incarnation + 1, DisclosureVersion: 2})
	if err != nil {
		t.Fatalf("the next incarnation of a direct enclave is not claimed: %v", err)
	}
	if attempt.file.Egress != string(EnclaveEgressAuto) || attempt.file.EgressOffEffectKey != "" || len(attempt.file.Incarnations) != 2 {
		t.Fatalf("the claim of the next incarnation says %s under %q, with %d incarnations", attempt.file.Egress, attempt.file.EgressOffEffectKey, len(attempt.file.Incarnations))
	}
}

// A restart that ends before its first request for a room says so to the keeper, which then asks again at its next pass.
// It reads as what ended it.
func TestEnclaveProvisionRestartSaysItAskedNothing(t *testing.T) {
	host := &EnclaveProvisioner{EnclaveProvisionSource: &testEnclaveImageSource{}}
	target := EnclaveLifecycleTarget{EnclaveId: testConfigId("an enclave nobody may start"), Incarnation: 1}
	started, err := host.restart(t.Context(), target, EnclaveStartKeeper)
	if started != (EnclaveLifecycleTarget{}) || !errors.Is(err, ErrSidecarGateDenied) || err.Error() != ErrSidecarGateDenied.Error() {
		t.Fatalf("a restart no authority approves: %+v, %v", started, err)
	}
	if !enclaveStartAskedNothing(err) {
		t.Fatal("a restart that asked for no room is taken for one whose answer is not known")
	}
}
