//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const configMovedWireOrigin = "store-source.invalid"

type configMovedWireReply struct {
	path   string
	status int
	code   string
}

// The scripted edge supplies only HTTP replies to an actual client. It neither owns a log nor grants a route.
type configMovedWire struct {
	replies []configMovedWireReply
	bodies  [][]byte
}

func (self *configMovedWire) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body == nil {
		self.bodies = append(self.bodies, nil)
		return nil, errors.New("unexpected config request without a body")
	}
	defer request.Body.Close()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	self.bodies = append(self.bodies, body)
	if request.Method != http.MethodPost || request.URL.Scheme != "https" || request.URL.Host != configMovedWireOrigin ||
		len(self.replies) == 0 || self.replies[0].path != request.URL.Path {
		return nil, errors.New("unexpected config request")
	}
	reply := self.replies[0]
	self.replies = self.replies[1:]
	message := []byte("conflict")
	if reply.code != "" {
		message, err = json.Marshal(map[string]string{
			"code": reply.code, "sidecar_id": testConfigId("inert Store destination hint").String(),
		})
		if err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: reply.status, Request: request,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(message))}, nil
}

func newConfigMovedAPI(t *testing.T, settings *SidecarSettings, clock *identityTestClock, wire *configMovedWire) *SidecarApi {
	t.Helper()
	settings.ApiUrl = "https://" + configMovedWireOrigin
	api, err := newSidecarApi(settings, wire, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("synthetic-local-refusal-fixture-token")
	return api
}

func openConfigMovedDevice(t *testing.T, dir string, keys SidecarKeyStore, clock *identityTestClock,
	wire *configMovedWire, initialize bool) (*Sidecar, *SidecarInstance) {
	t.Helper()
	backend, err := NewSidecarOsBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, keys)
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	binding := testBindingFields()
	if initialize {
		if _, err := instance.createKeychain(binding.NetworkId); err != nil {
			t.Fatal(err)
		}
	}
	secrets := instance.secrets(binding.NetworkId, sidecarCoreSecretsNamespace)
	if initialize {
		identity, client := testBindingSeeds()
		signingKeys := &sidecarIdentityKeys{identitySeed: identity, clientKeySeed: client}
		defer signingKeys.erase()
		signed, err := NewSidecarIdentityBinding(binding, identity, client)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := persistSidecarIdentity(secrets, signingKeys, signed); err != nil {
			t.Fatal(err)
		}
	}
	settings := cheapKeychainSettings()
	api := newConfigMovedAPI(t, settings, clock, wire)
	device := newSidecarBase(nil, settings)
	t.Cleanup(device.Close)
	if !device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("the fixture did not enter the unenrolled state")
	}
	if err := device.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	device.clock, device.sidecarApi = clock, api
	// This fixture only supplies the local act's standing view. It cannot accept or sequence a post.
	t.Cleanup(device.InstallAuthority(newTestActAuthority()))
	return device, instance
}

func configMovedConfirmedAct(t *testing.T, device *Sidecar, count int) *sidecarAct {
	t.Helper()
	act, err := device.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	act.random = bytes.NewReader(countingBytes(0x80, count*configNonceByteCount+len(Id{})))
	for i := range count {
		subject := testConfigId(fmt.Sprintf("queue test subject %d", i))
		if err := act.Add(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: subject.Bytes()}); err != nil {
			t.Fatal(err)
		}
	}
	return act
}

func configMovedQueue(t *testing.T, device *Sidecar) map[string][]byte {
	t.Helper()
	secrets := device.currentCoreSecrets()
	snapshot := map[string][]byte{}
	for _, prefix := range []string{sidecarPendingStatementPrefix, sidecarPendingActPrefix} {
		names, err := secrets.List(prefix)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			body, err := secrets.Get(name)
			if err != nil {
				t.Fatal(err)
			}
			snapshot[name] = bytes.Clone(body)
		}
	}
	return snapshot
}

func assertConfigMovedDelta(t *testing.T, wire *configMovedWire, post int, want []byte) {
	t.Helper()
	var delta sidecarConfigDeltaWire
	if len(wire.bodies) <= post {
		t.Fatalf("missing delta request %d", post)
	}
	if err := json.Unmarshal(wire.bodies[post], &delta); err != nil || !bytes.Equal(delta.Signed, want) {
		t.Fatalf("delta %d did not carry the original Signed bytes: %v", post, err)
	}
}

func requireConfigMovedRefusal(t *testing.T, err error) {
	t.Helper()
	var apiErr *SidecarApiError
	if errors.Is(err, ErrSidecarActRefused) || errors.Is(err, ErrConfigTipMoved) ||
		!errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "local_store_moved" {
		t.Errorf("move must remain a distinct structured refusal: %v", err)
	}
}

func TestConfigLocalStoreMovedKeepsSignedActAcrossOSReopen(t *testing.T) {
	const path = "/network/config/delta"
	dir, keys, clock := t.TempDir(), newFakeKeyStore(), newIdentityTestClock()
	wire := &configMovedWire{replies: []configMovedWireReply{
		{path: path, status: http.StatusServiceUnavailable, code: "unavailable"},
		{path: path, status: http.StatusConflict, code: "local_store_moved"},
		{path: path, status: http.StatusConflict, code: "local_store_moved"},
	}}
	device, instance := openConfigMovedDevice(t, dir, keys, clock, wire, true)
	act := configMovedConfirmedAct(t, device, 2)
	if pins, err := act.Run(t.Context(), nil); len(pins) != 0 || !errors.Is(err, ErrSidecarActPending) || len(wire.bodies) != 1 {
		t.Fatalf("initial 503 did not leave an unlanded act: %d pins, %d requests, %v", len(pins), len(wire.bodies), err)
	}
	signed := act.Signed()
	pendings, err := device.pendingStatements()
	if err != nil || len(pendings) != len(signed) || len(signed) != 2 {
		t.Fatalf("expected two pending signed statements: %d, %v", len(pendings), err)
	}
	identity := device.Identity()
	for _, pending := range pendings {
		if pending.act == nil || int(pending.act.index) >= len(signed) ||
			!bytes.Equal(pending.signed, signed[pending.act.index]) || pending.notAfterMs <= clock.Now().UnixMilli() {
			t.Fatal("the confirmed act did not persist its Signed bytes, expiry and ordinal")
		}
		var wrapper bridge.Signed
		if err := proto.Unmarshal(pending.signed, &wrapper); err != nil {
			t.Fatal(err)
		}
		if err := bridge.VerifySigned(&wrapper, bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_OWNER_CONFIRM,
			bridge.SignedKeyAlgDouble, identity.IdentityPublicKey); err != nil {
			t.Fatalf("queued statement does not carry the device signature: %v", err)
		}
	}
	before := configMovedQueue(t, device)
	if len(before) != 4 {
		t.Fatalf("two signed records and their act records are required, got %d", len(before))
	}
	assertConfigMovedDelta(t, wire, 0, signed[0])

	requireConfigMovedRefusal(t, device.PostPendingStatements(t.Context()))
	if len(wire.bodies) != 2 {
		t.Errorf("the undelivered act advanced or rerouted after move: %d requests", len(wire.bodies))
	}
	assertConfigMovedDelta(t, wire, 1, signed[0])
	if !maps.EqualFunc(before, configMovedQueue(t, device), bytes.Equal) {
		t.Errorf("the move changed the durable pending act")
	}
	if t.Failed() {
		return
	}

	device.Close()
	instance.Close()
	reopened, _ := openConfigMovedDevice(t, dir, keys, clock, wire, false)
	if got := reopened.Identity(); got.SidecarId != identity.SidecarId || !bytes.Equal(got.IdentityPublicKey, identity.IdentityPublicKey) {
		t.Fatal("the reopened keychain did not adopt the original device identity")
	}
	if !maps.EqualFunc(before, configMovedQueue(t, reopened), bytes.Equal) {
		t.Fatal("the same pending records did not survive disk reopen")
	}
	requireConfigMovedRefusal(t, reopened.PostPendingStatements(t.Context()))
	if len(wire.bodies) != 3 || len(wire.replies) != 0 || !maps.EqualFunc(before, configMovedQueue(t, reopened), bytes.Equal) {
		t.Fatal("an explicit repost after reopen changed the act or sent another request")
	}
	assertConfigMovedDelta(t, wire, 2, signed[0])
}

// Our servers take no entry of a log that a store of the network's holds, or that is still on its way to them. A device
// that uses them hears that as an answer about the log and not about what its person did, which waits with the device.
func TestConfigLocalStoreKeepsSignedAct(t *testing.T) {
	const path = "/network/config/delta"
	local := configMovedWireReply{path: path, status: http.StatusConflict, code: "local_store"}
	wire := &configMovedWire{replies: []configMovedWireReply{local, local, local}}
	device, _ := openConfigMovedDevice(t, t.TempDir(), newFakeKeyStore(), newIdentityTestClock(), wire, true)
	act := configMovedConfirmedAct(t, device, 1)
	if pins, err := act.Run(t.Context(), nil); len(pins) != 0 || !errors.Is(err, ErrSidecarActPending) || errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("the act doesn't wait: %d entries, %v", len(pins), err)
	}
	kept := configMovedQueue(t, device)
	if err := device.PostPendingStatements(t.Context()); err == nil || len(kept) != 2 || !maps.EqualFunc(kept, configMovedQueue(t, device), bytes.Equal) {
		t.Fatalf("posted again: %d records kept, %v", len(kept), err)
	}
	// bytes that a caller keeps itself, as forwarding's setup does its Delegation's
	pendings, err := device.pendingStatements()
	if err != nil || len(pendings) != 1 {
		t.Fatalf("%d pending, %v", len(pendings), err)
	}
	if err := device.dropPendingAct(pendings[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := device.postSignedAgain(t.Context(), act.Signed()[0]); err == nil || errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("a caller's own copy: %v", err)
	}
	if len(wire.bodies) != 3 {
		t.Fatalf("%d posts", len(wire.bodies))
	}
}

func TestConfigHostedConflictStillDropsPendingAct(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		code   string
	}{
		{name: "coded_409", status: http.StatusConflict, code: "config_tip_moved"},
		{name: "bare_409", status: http.StatusConflict, code: ""},
		{name: "same_code_on_403", status: http.StatusForbidden, code: "local_store_moved"},
	} {
		func(t *testing.T) {
			wire := &configMovedWire{replies: []configMovedWireReply{
				{path: "/network/config/delta", status: test.status, code: test.code},
			}}
			device, _ := openConfigMovedDevice(t, t.TempDir(), newFakeKeyStore(), newIdentityTestClock(), wire, true)
			act := configMovedConfirmedAct(t, device, 1)
			pins, err := act.Run(t.Context(), nil)
			var apiErr *SidecarApiError
			if len(pins) != 0 || !errors.Is(err, ErrSidecarActRefused) || !errors.As(err, &apiErr) ||
				apiErr.Status != test.status || apiErr.Code != test.code || len(configMovedQueue(t, device)) != 0 {
				t.Fatalf("ordinary hosted conflict behavior changed: %v", err)
			}
			assertConfigMovedDelta(t, wire, 0, act.Signed()[0])
			if err := device.PostPendingStatements(t.Context()); err != nil || len(wire.bodies) != 1 {
				t.Fatalf("repost sent an already-refused act: %v", err)
			}
		}(t)
	}
}

func TestConfigLocalStoreMovedProjectionIsNotTipMovement(t *testing.T) {
	net := newTestConfigNet(t)
	header, rows, _ := net.baseParts(net.entries[0])
	base := &ConfigBasePublish{SignedHeader: header, Rows: rows, Genesis: net.signedGenesis}
	for _, test := range []struct {
		name   string
		status int
		code   string
		want   error
	}{
		{name: "moved_store", status: http.StatusConflict, code: "local_store_moved", want: nil},
		{name: "coded_409", status: http.StatusConflict, code: "config_tip_moved", want: ErrConfigTipMoved},
		{name: "bare_409", status: http.StatusConflict, code: "", want: ErrConfigTipMoved},
		{name: "same_code_on_403", status: http.StatusForbidden, code: "local_store_moved", want: ErrConfigRefused},
	} {
		func(t *testing.T) {
			wire := &configMovedWire{replies: []configMovedWireReply{
				{path: "/network/config/projection", status: test.status, code: test.code},
			}}
			api := newConfigMovedAPI(t, cheapKeychainSettings(), newIdentityTestClock(), wire)
			pin, err := api.PostConfigProjection(t.Context(), base)
			var apiErr *SidecarApiError
			if pin != nil || !errors.As(err, &apiErr) || apiErr.Status != test.status || apiErr.Code != test.code ||
				errors.Is(err, ErrConfigTipMoved) != (test.want == ErrConfigTipMoved) ||
				errors.Is(err, ErrConfigRefused) != (test.want == ErrConfigRefused) {
				t.Fatalf("unexpected projection conflict classification: %v", err)
			}
			var sent sidecarConfigProjectionPublishWire
			if len(wire.bodies) != 1 {
				t.Fatalf("projection request count: %d", len(wire.bodies))
			}
			if err := json.Unmarshal(wire.bodies[0], &sent); err != nil || !bytes.Equal(sent.SignedHeader, header) ||
				!bytes.Equal(sent.Rows, rows) || !bytes.Equal(sent.Genesis, base.Genesis) {
				t.Fatalf("projection did not carry the real signed base: %v", err)
			}
		}(t)
	}
}
