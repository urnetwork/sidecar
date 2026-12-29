//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The shipped provisioning source over scripted reads: nothing offered without a pinned room, the quote and the start
// it follows, the one key command it runs, the harness config it hands over, the host key a handshake proves, what a
// removal reads as done, and whose enclaves it answers for. No broker, account or room is used.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The source on a member's device in a signed test network, each read scripted.
type testEnclaveBrokerSource struct {
	*enclaveBrokerSource
	net       *testEnclaveNet
	enclaveId Id
	target    EnclaveLifecycleTarget
	incarnate testConfigDevice

	line    string
	shapes  []*EnclaveShape
	seen    *protocol.EnclaveView
	viewErr error
	file    *EnclaveSettingsFile
	cards   bool
	cardErr error
	unready error
	retired []Id
	minted  []time.Duration
}

// A source of an enclave that the net admitted, over the test's broker.
func newTestEnclaveBrokerSource(t *testing.T) *testEnclaveBrokerSource {
	t.Helper()
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("source enclave")
	incarnation := net.incarnation("source incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	device := newTestEnclaveDaemonSidecar(net.testConfigNet, net.sponsorDevice)
	test := &testEnclaveBrokerSource{
		net: net, enclaveId: enclaveId, incarnate: incarnation,
		target: EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: incarnation.sidecarId, Incarnation: 1},
		line:   testEnclaveImagesLine(testEnclaveRoomImageJson("current", strings.Repeat("6b", 32), net.timeMs+time.Hour.Milliseconds())),
		shapes: []*EnclaveShape{{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2", HourNanoUsd: 70_000_000, RegionClaim: "eu-west"}},
		seen: &protocol.EnclaveView{EnclaveId: enclaveId.Bytes(), Incarnation: 1, Provider: EnclaveProviderCathedral, Shape: "cpu-2",
			State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING},
	}
	test.enclaveBrokerSource = &enclaveBrokerSource{
		device: device, clock: device.clock,
		policy: func() (*ComputePolicy, error) {
			if test.line == "" {
				return nil, ErrComputePolicyNotCurrent
			}
			return &ComputePolicy{Version: 1, Enclaves: json.RawMessage(test.line)}, nil
		},
		offers: func(context.Context) ([]*EnclaveShape, error) { return test.shapes, nil },
		view: func(context.Context, Id) (*protocol.EnclaveView, error) {
			if test.viewErr != nil {
				return nil, test.viewErr
			}
			return test.seen, nil
		},
		state: func() (*ConfigState, error) { return net.log.State(), nil },
		tier:  func(context.Context) (string, error) { return "", nil },
		settings: func(ctx context.Context, id Id) (*EnclaveSettingsRead, error) {
			return &EnclaveSettingsRead{EnclaveId: id, File: test.file}, nil
		},
		reach: func(context.Context) error { return test.unready },
		mint: func(ctx context.Context, lifetime time.Duration) (*AuthKey, error) {
			test.minted = append(test.minted, lifetime)
			return ParseAuthKey(testAuthKeyBearer(), DefaultAuthKeySettings())
		},
		cardsRetired: func(context.Context, Id) (bool, error) { return test.cards, test.cardErr },
		retireCards: func(ctx context.Context, id Id) error {
			test.retired = append(test.retired, id)
			return nil
		},
	}
	return test
}

// The enclave's saved settings, as a launch on Cathedral leaves them.
func (self *testEnclaveBrokerSource) saved(t *testing.T) *EnclaveSettingsFile {
	t.Helper()
	fields := testEnclaveBootstrapVectorFields()[0].args(t)
	fields.EnclaveId, fields.NetworkId, fields.Incarnation = self.enclaveId, self.net.networkId, 1
	bootstrap, err := NewEnclaveBootstrap(fields, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	return &EnclaveSettingsFile{EnclaveId: self.enclaveId, Name: "studio", Provider: EnclaveProviderCathedral, Role: "agents", Shape: "cpu-2",
		Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, Bootstrap: bootstrap, SidecarId: &self.incarnate.sidecarId}}}
}

// Revokes the incarnation in the signed config.
func (self *testEnclaveBrokerSource) revoked() {
	self.net.mustPost(self.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		self.net.revocation(self.incarnate, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
}

// §5.4, §11.3: without a policy, a pinned host, a payload root or an image still in force, a catalog that lists a
// machine offers none, and the refusal is a build's without a source.
func TestEnclaveBrokerSourceOffersOnlyAPinnedRoom(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	review := EnclaveLaunchReview{EnclaveId: test.enclaveId, Provider: EnclaveProviderCathedral, Shape: "cpu-2", Role: "agents", Incarnation: 1}
	image, err := test.RoomImage(ctx, review)
	if err != nil || image.Version != "current" || image.PersistentVolume {
		t.Fatalf("the pinned image: %+v, %v", image, err)
	}
	for name, line := range map[string]string{
		"no policy":       "",
		"no payload root": testEnclavePolicyLine,
		"an image ended":  testEnclaveImagesLine(testEnclaveRoomImageJson("old", strings.Repeat("6b", 32), test.net.timeMs)),
		"an unread line":  `{"cathedral":{}}`,
	} {
		test.line = line
		if shapes, err := test.EnclaveShapes(ctx); err != nil || len(shapes) != 0 {
			t.Errorf("%s: offered %d machines, %v", name, len(shapes), err)
		}
		if _, err := test.Quote(ctx, review); !errors.Is(err, ErrEnclaveNoProvider) {
			t.Errorf("%s: quoted: %v", name, err)
		}
		if _, err := test.RoomImage(ctx, review); !errors.Is(err, ErrEnclaveNoProvider) {
			t.Errorf("%s: an image: %v", name, err)
		}
	}
}

// §11.5: the quote is the price list's row for the chosen machine alone. A start follows only the stopped or failed
// incarnation before it. A label no room has evidence for and a store are refused.
func TestEnclaveBrokerSourceQuote(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	review := EnclaveLaunchReview{EnclaveId: test.enclaveId, Provider: EnclaveProviderCathedral, Shape: "cpu-2", Role: "agents", Incarnation: 1}
	quote, err := test.Quote(ctx, review)
	want := EnclaveLaunchQuote{Provider: EnclaveProviderCathedral, RegionClaim: "eu-west", HourNanoUsd: 70_000_000}
	if err != nil || quote != want {
		t.Fatalf("the quote: %+v, %v", quote, err)
	}
	// a device that could not read the new room's host key asks nobody to approve it
	test.unready = ErrSshDeviceKeyRefused
	if quote, err := test.Quote(ctx, review); quote != (EnclaveLaunchQuote{}) || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Errorf("a device with no registered SSH key: %+v, %v", quote, err)
	}
	test.unready = nil
	missing := review
	missing.Shape = "cpu-64"
	if _, err := test.Quote(ctx, missing); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Errorf("a machine nobody offers: %v", err)
	}
	for name, refusal := range map[string]struct {
		change func(*EnclaveLaunchReview)
		want   error
	}{
		"a store":            {change: func(r *EnclaveLaunchReview) { r.Store = true }, want: ErrEnclaveIndexerUnavailable},
		"an indexer's store": {change: func(r *EnclaveLaunchReview) { r.Role, r.Store = "indexer", true }, want: ErrEnclaveIndexerUnavailable},
		"another role":       {change: func(r *EnclaveLaunchReview) { r.Role = "owner" }, want: ErrEnclaveIndexerUnavailable},
		"a label":            {change: func(r *EnclaveLaunchReview) { r.Label = "A1" }, want: ErrEnclaveShapeUnoffered},
		"another seller":     {change: func(r *EnclaveLaunchReview) { r.Provider = "later" }, want: ErrEnclaveShapeUnoffered},
		"no incarnation":     {change: func(r *EnclaveLaunchReview) { r.Incarnation = 0 }, want: ErrEnclaveShapeUnoffered},
	} {
		refused := review
		refusal.change(&refused)
		if quote, err := test.Quote(ctx, refused); quote != (EnclaveLaunchQuote{}) || !errors.Is(err, refusal.want) {
			t.Errorf("%s: %+v, %v", name, quote, err)
		}
	}
	// the network's mail indexer costs what the same machine costs for agents, and needs no SSH key of this device
	test.unready = ErrSshDeviceKeyRefused
	indexer := review
	indexer.Role = "indexer"
	if quote, err := test.Quote(ctx, indexer); err != nil || quote != want {
		t.Errorf("the indexer: %+v, %v", quote, err)
	}
	test.unready = nil
	next := review
	next.Incarnation = 2
	for state, stopped := range map[protocol.EnclaveState]bool{
		protocol.EnclaveState_ENCLAVE_STATE_STOPPED:  true,
		protocol.EnclaveState_ENCLAVE_STATE_FAILED:   true,
		protocol.EnclaveState_ENCLAVE_STATE_RUNNING:  false,
		protocol.EnclaveState_ENCLAVE_STATE_STOPPING: false,
		protocol.EnclaveState_ENCLAVE_STATE_DELETED:  false,
	} {
		test.seen.State = state
		quote, err := test.Quote(ctx, next)
		if stopped && (err != nil || quote.StoppedIncarnation != 1) || !stopped && !errors.Is(err, ErrEnclaveLaunchChanged) {
			t.Errorf("a start after %s: %+v, %v", state, quote, err)
		}
	}
	// a launch cut off before its settings were saved left a later one at the broker, which the start follows
	test.seen.State, test.seen.Incarnation = protocol.EnclaveState_ENCLAVE_STATE_FAILED, 2
	if quote, err := test.Quote(ctx, next); err != nil || quote.StoppedIncarnation != 2 {
		t.Errorf("a start after an incarnation the settings never named: %+v, %v", quote, err)
	}
	next.Incarnation = 4
	if _, err := test.Quote(ctx, next); !errors.Is(err, ErrEnclaveLaunchChanged) {
		t.Errorf("a start past the broker's newest: %v", err)
	}
}

// §11.7 step 7, QD-2030: exactly the agents' key command mints, for its own lifetime. No other admin command, and no
// tagged key, runs on this device's credential.
func TestEnclaveBrokerSourceMintsOnlyTheAgentsKey(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	// the command as the provisioner's admitter makes it for each role
	commanded := func(owner bool, role protocol.EnclaveRole) *AdminCommand {
		t.Helper()
		world := newTestEnclaveAdmitWorld(t, owner, 0)
		place, err := world.admitter.place(world.bootstrap(t, role, testConfigId("key enclave")))
		if err != nil {
			t.Fatal(err)
		}
		command, err := world.admitter.authKeyCommand(place)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	command := commanded(false, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	answer, err := test.RunAdminCommand(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	result := &enclaveAuthKeyResult{}
	if json.Unmarshal(answer, result) != nil || result.AuthKey != testAuthKeyBearer() || result.Error != nil ||
		!slices.Equal(test.minted, []time.Duration{DefaultEnclaveSettings().AuthKeyDuration}) {
		t.Fatalf("minted for %v", test.minted)
	}
	tagged := commanded(true, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	if _, err := test.RunAdminCommand(ctx, tagged); !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("the indexer's tagged key: %v", err)
	}
	for name, refused := range map[string]*AdminCommand{
		"none":            nil,
		"another method":  {Method: "DELETE", Path: command.Path, Body: command.Body},
		"another path":    {Method: command.Method, Path: "/network/members", Body: command.Body},
		"two uses":        {Method: command.Method, Path: command.Path, Body: []byte(`{"duration_seconds":900,"max_uses":2}`)},
		"no uses":         {Method: command.Method, Path: command.Path, Body: []byte(`{"duration_seconds":900}`)},
		"no lifetime":     {Method: command.Method, Path: command.Path, Body: []byte(`{"max_uses":1}`)},
		"a lifetime wrap": {Method: command.Method, Path: command.Path, Body: []byte(`{"duration_seconds":9223372036854775807,"max_uses":1}`)},
		"a preapproval":   {Method: command.Method, Path: command.Path, Body: []byte(`{"duration_seconds":900,"max_uses":1,"pre_approved":true}`)},
		"a repeated name": {Method: command.Method, Path: command.Path, Body: []byte(`{"duration_seconds":900,"max_uses":1,"max_uses":1}`)},
	} {
		if answer, err := test.RunAdminCommand(ctx, refused); err == nil || answer != nil {
			t.Errorf("%s ran", name)
		}
	}
	if len(test.minted) != 1 {
		t.Errorf("a refused command minted: %v", test.minted)
	}
}

// §11.7 step 7: the enclave gets the member's models, disclosures and approvals as written and no other key. A file
// that does not read stops the launch, and none reads as no choice.
func TestEnclaveBrokerSourceHarnessConfig(t *testing.T) {
	file := []byte(`{"version":1,"models":{"default":"chutes-a-tee"},"mcp":{"secret":"canary"},"compute":{"disclosures":{"enclave:cathedral":2},"budget":5},"approvals":{"mode":"ask"}}`)
	object, err := parseHarnessJsonObject(file, 0, len(file))
	if err != nil {
		t.Fatal(err)
	}
	config, err := enclaveRoomHarnessConfig(&MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, data: file, object: object})
	want := `{"version":1,"models":{"default":"chutes-a-tee"},"compute":{"disclosures":{"enclave:cathedral":2}},"approvals":{"mode":"ask"}}`
	if err != nil || string(config) != want {
		t.Fatalf("the config: %s, %v", config, err)
	}
	if config, err := enclaveRoomHarnessConfig(&MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}); err != nil || string(config) != `{"version":1}` {
		t.Errorf("no file: %s, %v", config, err)
	}
	for _, source := range []MemberHarnessConfigSource{MemberHarnessConfigSourceUnreadable, MemberHarnessConfigSourceNoVault, ""} {
		if config, err := enclaveRoomHarnessConfig(&MemberHarnessConfigRead{Source: source}); config != nil || !errors.Is(err, ErrHarnessConfigUnavailable) {
			t.Errorf("%q: %s, %v", source, config, err)
		}
	}
	if _, err := enclaveRoomHarnessConfig(nil); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Errorf("no read: %v", err)
	}
}

// A connection to one SSH server of this test's that answers with key; done receives how its handshake ended.
func testEnclaveHostKeyServer(t *testing.T, key ssh.Signer) (net.Conn, <-chan error) {
	t.Helper()
	// both ends write their version first, so a pipe that holds nothing would block them
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	near, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { near.Close() })
	far, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(key)
	done := make(chan error, 1)
	go func() {
		defer far.Close()
		_, _, _, err := ssh.NewServerConn(far, config)
		done <- err
	}()
	return near, done
}

// §11.7 step 9: the key read is the one the server signed the exchange with, and the read ends before a session
// exists. A server without an Ed25519 key proves none, and one that never answers ends with the context.
func TestEnclaveBrokerSourceReadsAProvedHostKey(t *testing.T) {
	private := testConfigDeviceKey("source host key")
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	conn, done := testEnclaveHostKeyServer(t, signer)
	key, err := enclaveSshHostKey(t.Context(), conn)
	if err != nil || !bytes.Equal(key, private.Public().(ed25519.PublicKey)) {
		t.Fatalf("the key: %x, %v", key, err)
	}
	if err := <-done; err == nil {
		t.Error("the server took a session from a key read")
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	conn, done = testEnclaveHostKeyServer(t, otherSigner)
	if key, err := enclaveSshHostKey(t.Context(), conn); key != nil || !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Errorf("another kind of key: %x, %v", key, err)
	}
	conn.Close()
	<-done

	silent, far := net.Pipe()
	defer far.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if key, err := enclaveSshHostKey(ctx, silent); key != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("a silent server: %x, %v", key, err)
	}
}

// §11.11: a removal reads done part by part. Only the broker's delete, or its having no such enclave, says the room is
// gone; a stopped one is not. Another provider's or a person's own cloud's room is not known here.
func TestEnclaveBrokerSourceRemovalStatus(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	test.file = test.saved(t)
	expect := func(name string, want EnclaveRemovalStatus) {
		t.Helper()
		if status, err := test.status(ctx, test.target); err != nil || status != want {
			t.Errorf("%s: %+v, %v", name, status, err)
		}
	}
	expect("running", EnclaveRemovalStatus{Known: true})
	test.seen.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	expect("stopped", EnclaveRemovalStatus{Known: true})
	if err := test.retire(ctx, test.target, nil); !errors.Is(err, ErrEnclaveRemovalPending) || len(test.retired) != 0 {
		t.Errorf("cards retired before the revocation: %v", err)
	}
	test.revoked()
	expect("revoked", EnclaveRemovalStatus{Known: true, Revoked: true})
	if err := test.revoke(ctx, test.target, nil); err != nil {
		t.Errorf("a second revocation: %v", err)
	}
	test.seen.State = protocol.EnclaveState_ENCLAVE_STATE_DELETED
	test.cardErr = ErrAgentsRepoAbsent
	expect("deleted, its cards unread", EnclaveRemovalStatus{Known: true, Revoked: true, VmGone: true})
	test.viewErr = &ComputeServiceError{Status: http.StatusNotFound, Code: "not_found"}
	test.file, test.cards, test.cardErr = nil, true, nil
	expect("settings erased", EnclaveRemovalStatus{Known: true, Revoked: true, VmGone: true, CardsRetired: true})
	if err := test.retire(ctx, test.target, nil); !errors.Is(err, ErrSidecarGateDenied) || len(test.retired) != 0 {
		t.Errorf("cards retired with no effect's key: %v, %v", test.retired, err)
	}
	if err := test.retire(ctx, test.target, make([]byte, sha256.Size)); err != nil || !slices.Equal(test.retired, []Id{test.target.SidecarId}) {
		t.Errorf("the cards' retirement: %v, %v", test.retired, err)
	}
	test.viewErr = &ComputeServiceError{Status: http.StatusServiceUnavailable, Code: "unavailable"}
	if status, err := test.status(ctx, test.target); err == nil || status != (EnclaveRemovalStatus{}) {
		t.Errorf("an unavailable broker: %+v, %v", status, err)
	}
	test.viewErr = nil
	for name, change := range map[string]func(file *EnclaveSettingsFile){
		"another provider":    func(file *EnclaveSettingsFile) { file.Provider = "chutes" },
		"a labeled room":      func(file *EnclaveSettingsFile) { file.Label = "AP" },
		"another incarnation": func(file *EnclaveSettingsFile) { file.Incarnations[0].Incarnation = 2 },
		"an unread bootstrap": func(file *EnclaveSettingsFile) { file.Incarnations[0].Bootstrap = []byte("x") },
	} {
		test.file = test.saved(t)
		change(test.file)
		expect(name, EnclaveRemovalStatus{})
	}
}

// §11.11: a removal cut off after the broker's delete is asked for again. The keeper's card shows the incarnation as
// deleted, from the settings, where the broker holds no such enclave, and the person may remove it. Any other refusal,
// another provider's room and erased settings show nothing.
func TestEnclaveBrokerSourceShowsADeletedRoomFromItsSettings(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	test.file = test.saved(t)
	hash := EnclaveBootstrapSha256(test.file.Incarnations[0].Bootstrap)
	test.viewErr = &ComputeServiceError{Status: http.StatusNotFound, Code: "not_found"}
	seen, err := test.observe(ctx, test.target)
	if err != nil || seen.View.GetState() != protocol.EnclaveState_ENCLAVE_STATE_DELETED || seen.View.GetIncarnation() != 1 ||
		seen.View.GetProvider() != EnclaveProviderCathedral || !bytes.Equal(seen.View.GetBootstrapSha256(), hash[:]) {
		t.Errorf("an enclave the broker no longer holds: %+v, %v", seen, err)
	}
	test.viewErr = &ComputeServiceError{Status: http.StatusForbidden, Code: "scope"}
	if seen, err := test.observe(ctx, test.target); !errors.Is(err, test.viewErr) {
		t.Errorf("a refused read: %+v, %v", seen, err)
	}
	test.viewErr = &ComputeServiceError{Status: http.StatusNotFound, Code: "not_found"}
	test.file.Provider = "chutes"
	if seen, err := test.observe(ctx, test.target); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Errorf("another provider's: %+v, %v", seen, err)
	}
	test.file = nil
	if seen, err := test.observe(ctx, test.target); !errors.Is(err, ErrEnclaveSettingsUnavailable) {
		t.Errorf("erased settings: %+v, %v", seen, err)
	}
}

// §11.11: an enclave whose newest incarnation was never admitted is removed too. Its status counts every incarnation
// still admitted, its cards are those of the last one that was, and a room on its way is not ready to be removed. One
// the settings call admitted waits until this device has followed that admission.
func TestEnclaveBrokerSourceRemovesOneThatNeverRan(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	expect := func(name string, target EnclaveLifecycleTarget, want EnclaveRemovalStatus) {
		t.Helper()
		if status, err := test.status(ctx, target); err != nil || status != want {
			t.Errorf("%s: %+v, %v", name, status, err)
		}
	}
	// the first incarnation was admitted, and the second ended before it was
	test.file = test.saved(t)
	second := *test.file.Incarnations[0]
	second.Incarnation, second.Step, second.SidecarId = 2, EnclaveStepCreate, nil
	fields := testEnclaveBootstrapVectorFields()[0].args(t)
	fields.EnclaveId, fields.NetworkId, fields.Incarnation = test.enclaveId, test.net.networkId, 2
	bootstrap, err := NewEnclaveBootstrap(fields, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	second.Bootstrap = bootstrap
	test.file.Incarnations = append(test.file.Incarnations, &second)
	target, _, err := enclaveRemovalSubject(test.file, DefaultEnclaveSettings())
	if want := (EnclaveLifecycleTarget{EnclaveId: test.enclaveId, SidecarId: test.incarnate.sidecarId, Incarnation: 2}); err != nil || target != want {
		t.Fatalf("the removal addresses %+v, %v", target, err)
	}
	test.seen.Incarnation, test.seen.State = 2, protocol.EnclaveState_ENCLAVE_STATE_ATTESTING
	expect("on its way", target, EnclaveRemovalStatus{Known: true, Starting: true})
	test.seen.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	expect("failed, with the first still admitted", target, EnclaveRemovalStatus{Known: true})
	test.revoked()
	test.seen.State = protocol.EnclaveState_ENCLAVE_STATE_DELETING
	expect("its delete asked and not confirmed", target, EnclaveRemovalStatus{Known: true, Revoked: true})
	test.seen.State, test.cards = protocol.EnclaveState_ENCLAVE_STATE_DELETED, true
	expect("revoked and deleted", target, EnclaveRemovalStatus{Known: true, Revoked: true, VmGone: true, CardsRetired: true})
	if err := test.retire(ctx, target, make([]byte, sha256.Size)); err != nil || !slices.Equal(test.retired, []Id{test.incarnate.sidecarId}) {
		t.Errorf("its cards' retirement: %v, %v", test.retired, err)
	}

	// an enclave of which nothing was ever admitted: its settings and the broker's record are all there is
	never := newTestEnclaveBrokerSource(t)
	never.enclaveId = testConfigId("never admitted enclave")
	never.file = never.saved(t)
	never.file.Incarnations[0].Step, never.file.Incarnations[0].SidecarId = EnclaveStepCreate, nil
	target, _, err = enclaveRemovalSubject(never.file, DefaultEnclaveSettings())
	if want := (EnclaveLifecycleTarget{EnclaveId: never.enclaveId, SidecarId: never.enclaveId, Incarnation: 1}); err != nil || target != want {
		t.Fatalf("the removal addresses %+v, %v", target, err)
	}
	test = never
	test.seen.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	expect("never admitted", target, EnclaveRemovalStatus{Known: true, Revoked: true, CardsRetired: true})
	if err := errors.Join(test.revoke(ctx, target, nil), test.retire(ctx, target, nil)); err != nil || len(test.retired) != 0 {
		t.Errorf("with nothing to revoke or retire: %v, %v", test.retired, err)
	}
	// the settings know of an admission this device has not followed yet
	late := testConfigId("late incarnation")
	test.file.Incarnations[0].Step, test.file.Incarnations[0].SidecarId = EnclaveStepAdmitted, &late
	target.SidecarId = late
	if status, err := test.status(ctx, target); !errors.Is(err, ErrEnclaveSettingsConflict) || status != (EnclaveRemovalStatus{}) {
		t.Errorf("behind the settings: %+v, %v", status, err)
	}
}

// A device answers for its own member's enclaves alone: not another member's, not a device's, and not an id its
// admission does not name.
func TestEnclaveBrokerSourceAnswersForItsMember(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	ctx := t.Context()
	other, otherDevice := test.net.consentedMember("source other member")
	theirs := test.net.incarnation("source other incarnation")
	theirEnclave := testConfigId("source other enclave")
	test.net.mustPost(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, test.net.enclaveAdmission(theirs, other, theirEnclave))
	for name, target := range map[string]EnclaveLifecycleTarget{
		"another member's":   {EnclaveId: theirEnclave, SidecarId: theirs.sidecarId, Incarnation: 1},
		"a device":           {EnclaveId: test.enclaveId, SidecarId: test.net.sponsorDevice.sidecarId, Incarnation: 1},
		"another enclave id": {EnclaveId: theirEnclave, SidecarId: test.target.SidecarId, Incarnation: 1},
		"no enclave id":      {SidecarId: test.target.SidecarId, Incarnation: 1},
	} {
		if _, err := test.observe(ctx, target); !errors.Is(err, ErrEnclaveSettingsConflict) {
			t.Errorf("%s: observed: %v", name, err)
		}
		if _, err := test.status(ctx, target); !errors.Is(err, ErrEnclaveSettingsConflict) {
			t.Errorf("%s: its status: %v", name, err)
		}
		if err := test.revoke(ctx, target, nil); !errors.Is(err, ErrEnclaveSettingsConflict) {
			t.Errorf("%s: revoked: %v", name, err)
		}
		if err := test.retire(ctx, target, nil); !errors.Is(err, ErrEnclaveSettingsConflict) {
			t.Errorf("%s: its cards: %v", name, err)
		}
		if _, _, err := test.RoomPeer(ctx, target); !errors.Is(err, ErrEnclaveSettingsConflict) {
			t.Errorf("%s: its peer: %v", name, err)
		}
	}
	seen, err := test.observe(ctx, test.target)
	if err != nil || !proto.Equal(seen.View, test.seen) || !seen.PinnedHost || seen.CatalogOut || seen.Revoked || seen.Expires.IsZero() ||
		seen.ProviderLost || seen.BalanceReady || seen.OwnAccount || seen.Administrator || seen.Stop != (EnclaveStopRecord{}) {
		t.Fatalf("its own: %+v, %v", seen, err)
	}
	// a failure alone is no loss, and the broker's word that its seller lost it is
	test.seen.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	if seen, err := test.observe(ctx, test.target); err != nil || seen.ProviderLost {
		t.Errorf("a failed machine: %+v, %v", seen, err)
	}
	test.seen.Failure = EnclaveFailureLost
	if seen, err := test.observe(ctx, test.target); err != nil || !seen.ProviderLost {
		t.Errorf("a lost machine: %+v, %v", seen, err)
	}
	test.line, test.shapes = "", nil
	test.revoked()
	if seen, err := test.observe(ctx, test.target); err != nil || seen.PinnedHost || !seen.CatalogOut || !seen.Revoked {
		t.Errorf("its own, unpinned, unlisted and revoked: %+v, %v", seen, err)
	}
}

// The shipped assignment makes nothing on a device whose policy names no room: it refuses in the words of a device with no
// source at all, gates and all, however often it is asked.
func TestEnclaveBrokerProvisionStaysClosed(t *testing.T) {
	testStandInsOnly(t)
	review := EnclaveLaunchReview{EnclaveId: testConfigId("closed enclave"), Provider: EnclaveProviderCathedral, Shape: "cpu-2", Role: "agents", Incarnation: 1}
	refusal := func(provision func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error)) string {
		// the source files what it does in the network's record, which a device has once it is enrolled
		instance, enrollment := newTestEnrolledInstance(t)
		settings := testSidecarSettings(newTestSidecarPlatform())
		settings.Attest = DefaultAttestSettings()
		settings.Attest.FetchBaseUrls = []string{}
		settings.Enclave = DefaultEnclaveSettings()
		settings.Enclave.Client.Provision = provision
		device := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
		// its identity is read as it starts, and nothing is made without one
		awaitSidecarStatus(t, device, func(SidecarStatus) bool { return device.Identity() != nil })
		words := ""
		for range 2 {
			launch, err := device.EnclaveLauncher()
			if provision != nil {
				if err != nil {
					t.Fatalf("a device's launcher: %v", err)
				}
				source, ok := enclaveProvisionSourceAs[*enclaveBrokerSource](launch.host.(*EnclaveProvisioner).EnclaveProvisionSource)
				if !ok {
					t.Fatal("the launcher holds another source")
				}
				// a machine is on sale, and neither the policy nor a fetch of one pins where it runs
				source.offers = func(context.Context) ([]*EnclaveShape, error) {
					return []*EnclaveShape{{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2", HourNanoUsd: 1}}, nil
				}
				source.refresh = func(context.Context, ComputeRemoteOperation) error { return ErrComputePolicyNotCurrent }
				if shapes, err := launch.host.(*EnclaveProvisioner).EnclaveShapes(t.Context()); err != nil || len(shapes) != 0 {
					t.Fatalf("%d machines with no pinned room, %v", len(shapes), err)
				}
				_, err = launch.host.Quote(t.Context(), review)
			} else if launch != nil {
				t.Fatal("a launcher on a device with no source")
			}
			words = testEnclaveRefusal(t, err)
		}
		return words
	}
	if none, shipped := refusal(nil), refusal(EnclaveBrokerProvision); none != shipped {
		t.Errorf("the refusal changed from %q to %q", none, shipped)
	}
	if source, controls, err := EnclaveBrokerProvision(nil); source != nil || controls != nil || !errors.Is(err, ErrEnclaveNoProvider) {
		t.Errorf("no device: %v", err)
	}
}

// The source stands from a device's first start, in no network yet, so that the look-ups of its kinds stand too
// (DESIGN-COMPUTE §11.7's "The device's source"). It offers such a device no machine and files nothing of one.
func TestEnclaveSourceStandsBeforeANetwork(t *testing.T) {
	testStandInsOnly(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Attest = DefaultAttestSettings()
	settings.Attest.FetchBaseUrls = []string{}
	settings.Enclave = DefaultEnclaveSettings()
	settings.Enclave.Client.Provision = EnclaveBrokerProvision
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	device := newTestRunningSidecar(t, instance, nil, settings)
	launch, err := device.EnclaveLauncher()
	if err != nil {
		t.Fatalf("the launcher of a device in no network: %v", err)
	}
	if again, err := device.EnclaveLauncher(); err != nil || again != launch {
		t.Errorf("asked again it is another launcher: %v", err)
	}
	if machines, err := launch.Machines(t.Context()); err == nil || len(machines) != 0 {
		t.Errorf("it offers %d machines, %v", len(machines), err)
	}
	host := launch.host.(*EnclaveProvisioner)
	if host.recorder == nil || host.stops == nil {
		t.Fatal("its source has no record to file in")
	}
	if refs, err := host.recorder.Append(&RecordDraft{Kind: RecordKindEnclave}); !errors.Is(err, ErrSidecarStoreLocked) || len(refs) != 0 {
		t.Errorf("in no network it filed %d entries, %v", len(refs), err)
	}
}

// The words of err, which must be a build's without a provider.
func testEnclaveRefusal(t *testing.T, err error) string {
	t.Helper()
	refused := &EnclaveNoProviderError{}
	if !errors.As(err, &refused) || !slices.Equal(refused.Gates, enclaveProviderGates) {
		t.Fatalf("a device with no pinned room: %v", err)
	}
	return err.Error()
}

// A removal's decision is filed only for a whole removal, by a person and never for a run.
func TestEnclaveRemovalDecisionTakesNoRun(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	plan, err := enclaveRemovalPlan(test.saved(t), test.device.settings.Enclave)
	if err != nil {
		t.Fatal(err)
	}
	runId, agentId := testConfigId("removal run"), testConfigId("removal agent")
	for _, ids := range [][2]*Id{{&runId, nil}, {nil, &agentId}, {&runId, &agentId}} {
		if decision, err := test.device.enclaveDeviceDecision(t.Context(), plan.Bytes, ids[0], ids[1]); decision != nil || !errors.Is(err, ErrSidecarGateDenied) {
			t.Errorf("a run's removal: %v", err)
		}
	}
	// the person's own passes to the approval gate, which this device has none of, and it says where to go
	if decision, err := test.Decide(t.Context(), plan.Bytes); decision != nil || !errors.Is(err, ErrApprovalNoState) || !strings.Contains(err.Error(), "on your computer") {
		t.Errorf("the person's removal: %v", err)
	}
}
