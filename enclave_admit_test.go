//go:build !ios_extension && !sidecar_http

// Step 7's acts (ENC-M14-09) on a sidecar with an identity whose posts the test reads, judged by a config state of the
// test's own with the enclaves feature on: the agents' and the indexer's admission shapes, accepted by a reader with
// the feature; the refusal of a device that is no config_signer; self_admit off; the auth key's kinds; the bundle that
// opens with P alone; and the auth key erased once sealed.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An admin command runner that keeps each command and answers one auth key, or an error.
type testEnclaveAdminCommands struct {
	commands []*AdminCommand
	answer   []byte
	err      error
}

func (self *testEnclaveAdminCommands) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	self.commands = append(self.commands, command)
	if self.err != nil {
		return nil, self.err
	}
	return bytes.Clone(self.answer), nil
}

// A sidecar whose posts the test reads, admitted in an enclave net as role's device of a member (the sponsor's, or an
// Owner's for the indexer) with capabilities, and its admitter over that net's state.
type testEnclaveAdmitWorld struct {
	net      *testEnclaveNet
	sidecar  *Sidecar
	delta    *testDeltaApi
	device   testConfigDevice
	commands *testEnclaveAdminCommands
	admitter *EnclaveAdmitter
}

func newTestEnclaveAdmitWorld(t *testing.T, owner bool, capabilities uint32) *testEnclaveAdmitWorld {
	t.Helper()
	net := newTestEnclaveNet(t)
	sidecar, _, delta := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	world := &testEnclaveAdmitWorld{net: net, sidecar: sidecar, delta: delta}
	if owner {
		world.device = testConfigDevice{sidecarId: identity.SidecarId, memberId: net.ownerMemberId, key: testConfigDeviceKey("admitting owner device")}
		net.admitDevice(net.owner, world.device, capabilities)
	} else {
		// admitted by the sponsor's consented device, so consented by §8.5's scoped clause
		world.device = testConfigDevice{sidecarId: identity.SidecarId, memberId: net.member, key: testConfigDeviceKey("admitting sponsor device")}
		net.admitDevice(net.sponsorDevice, world.device, capabilities)
	}
	world.commands = &testEnclaveAdminCommands{answer: []byte(`{"auth_key_id":"x","auth_key":"` + testAuthKeyBearer() + `"}`)}
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{
		Sidecar:       sidecar,
		State:         func() (*ConfigState, error) { return net.log.State(), nil },
		AdminCommands: world.commands,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.admitter = admitter
	return world
}

// B for the world's sidecar's network, made by it.
func (self *testEnclaveAdmitWorld) bootstrap(t *testing.T, role protocol.EnclaveRole, enclaveId Id) []byte {
	t.Helper()
	identity := self.sidecar.currentIdentity()
	args := testEnclaveBootstrapVectorFields()[0].args(t)
	args.EnclaveId, args.NetworkId, args.SidecarId, args.Role = enclaveId, identity.NetworkId, identity.SidecarId, role
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap
}

// The one SidecarAdmit the sidecar posted.
func (self *testEnclaveAdmitWorld) posted(t *testing.T) *protocol.SidecarAdmit {
	t.Helper()
	posts := self.delta.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		t.Fatalf("posted a %s", bridge.SignedType(signed.GetType()))
	}
	admit := &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(signed.GetBody(), admit); err != nil {
		t.Fatal(err)
	}
	return admit
}

// An agents' admission: the sponsor's member_id, tag:enclave and tag:enclave-<id> by id, bit 3 and never read_only,
// not_after the profile's expires; a reader with the feature on accepts it.
func TestEnclaveAdmitAgentsShape(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, false, 0)
	enclaveId := testConfigId("admitted agents enclave")
	incarnation := world.net.incarnation("admitted agents incarnation")
	expiresMs := world.net.timeMs + 30*24*60*60*1000
	err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
		Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, enclaveId), SidecarId: incarnation.sidecarId,
		IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: expiresMs, Origin: SidecarActConfirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	admit := world.posted(t)
	if !bytes.Equal(admit.GetMemberId(), world.net.member.Bytes()) || admit.GetCapabilities() != configCapabilityEnclave ||
		admit.GetNotAfter() != expiresMs || admit.GetEphemeral() || len(admit.GetTagIds()) != 2 ||
		!bytes.Equal(admit.GetTagIds()[0], EnclaveTagAtom().Bytes()) || !bytes.Equal(admit.GetTagIds()[1], EnclaveIdTagAtom(enclaveId).Bytes()) ||
		!bytes.Equal(admit.GetIdentityPublicKey(), incarnation.publicKey()) {
		t.Fatalf("the admission: %v", admit)
	}
	// the same statement, as the log takes it from this device in the test's network
	admit.Header, admit.NetworkId = world.net.header(), world.net.networkId.Bytes()
	world.net.mustPost(world.device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
}

// The indexer's: the two tags, no member, no capability bit, by an Owner's device.
func TestEnclaveAdmitIndexerShape(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, true, 0)
	enclaveId := testConfigId("admitted indexer enclave")
	incarnation := world.net.incarnation("admitted indexer incarnation")
	err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
		Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, enclaveId), SidecarId: incarnation.sidecarId,
		IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: world.net.timeMs + 60*60*1000, Origin: SidecarActConfirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	admit := world.posted(t)
	if len(admit.GetMemberId()) != 0 || admit.GetCapabilities() != 0 || len(admit.GetTagIds()) != 2 {
		t.Fatalf("the admission: %v", admit)
	}
	admit.Header, admit.NetworkId = world.net.header(), world.net.networkId.Bytes()
	world.net.mustPost(world.device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	if claim := world.net.log.State().EnclaveTagClaim(EnclaveIdTagAtom(enclaveId)); claim == nil || !claim.GetAdmins() {
		t.Errorf("the claim: %v", claim)
	}

	// a member who is no Owner or Admin admits no indexer
	member := newTestEnclaveAdmitWorld(t, false, 0)
	err = member.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
		Bootstrap: member.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, enclaveId), SidecarId: incarnation.sidecarId,
		IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: member.net.timeMs + 60*60*1000, Origin: SidecarActConfirmed,
	})
	if !errors.Is(err, ErrEnclaveAdmitSigner) || len(member.delta.postsSoFar()) != 0 {
		t.Errorf("a member admitted the indexer: %v", err)
	}
}

// A device that is no config_signer, read_only or suspended among them, refuses before it signs or mints anything; so
// does every device before the network turns enclaves on, naming the Owners and Admins who can.
func TestEnclaveAdmitRefusesNonSigner(t *testing.T) {
	cases := []struct {
		name   string
		world  func(t *testing.T) *testEnclaveAdmitWorld
		reason error
	}{
		{name: "read_only", reason: ErrEnclaveAdmitSigner, world: func(t *testing.T) *testEnclaveAdmitWorld {
			return newTestEnclaveAdmitWorld(t, false, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
		}},
		{name: "suspended", reason: ErrEnclaveAdmitSigner, world: func(t *testing.T) *testEnclaveAdmitWorld {
			world := newTestEnclaveAdmitWorld(t, false, 0)
			world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: world.net.header(),
				Subject: world.device.sidecarId.Bytes(), SuspendId: aclTestSuspendId("admitter suspended")})
			return world
		}},
		{name: "a tagged sidecar", reason: ErrEnclaveAdmitSigner, world: func(t *testing.T) *testEnclaveAdmitWorld {
			net := newTestEnclaveNet(t)
			sidecar, _, delta := newActTestSidecar(t)
			identity := sidecar.currentIdentity()
			server := testConfigId("admitter's tag")
			net.withTagOwner(server, net.member)
			device := testConfigDevice{sidecarId: identity.SidecarId, key: testConfigDeviceKey("tagged admitter")}
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, []Id{server}, false, net.timeMs+60*60*1000, 0))
			admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: sidecar, State: func() (*ConfigState, error) { return net.log.State(), nil }})
			if err != nil {
				t.Fatal(err)
			}
			return &testEnclaveAdmitWorld{net: net, sidecar: sidecar, delta: delta, device: device, admitter: admitter, commands: &testEnclaveAdminCommands{}}
		}},
		{name: "a bit-3 incarnation", reason: ErrEnclaveAdmitSigner, world: func(t *testing.T) *testEnclaveAdmitWorld {
			net := newTestEnclaveNet(t)
			sidecar, _, delta := newActTestSidecar(t)
			identity := sidecar.currentIdentity()
			device := testConfigDevice{sidecarId: identity.SidecarId, memberId: net.member, key: testConfigDeviceKey("enclave admitter")}
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(device, net.member, testConfigId("its own enclave")))
			admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: sidecar, State: func() (*ConfigState, error) { return net.log.State(), nil }})
			if err != nil {
				t.Fatal(err)
			}
			return &testEnclaveAdmitWorld{net: net, sidecar: sidecar, delta: delta, device: device, admitter: admitter, commands: &testEnclaveAdminCommands{}}
		}},
	}
	for _, c := range cases {
		world := c.world(t)
		incarnation := world.net.incarnation("refused incarnation " + c.name)
		bootstrap := world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("refused enclave "+c.name))
		err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{Bootstrap: bootstrap, SidecarId: incarnation.sidecarId,
			IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: world.net.timeMs + 60*60*1000, Origin: SidecarActConfirmed})
		if !errors.Is(err, c.reason) {
			t.Errorf("%s: admitted %v", c.name, err)
		}
		if _, err := world.admitter.MintAuthKey(context.Background(), bootstrap); !errors.Is(err, c.reason) {
			t.Errorf("%s: minted %v", c.name, err)
		}
		if len(world.delta.postsSoFar()) != 0 || len(world.commands.commands) != 0 {
			t.Errorf("%s: signed or minted something", c.name)
		}
	}

	// before the feature
	net := newTestConfigNet(t)
	sidecar, _, delta := newActTestSidecar(t)
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: sidecar, State: func() (*ConfigState, error) { return net.log.State(), nil }})
	if err != nil {
		t.Fatal(err)
	}
	world := &testEnclaveAdmitWorld{sidecar: sidecar}
	incarnation := net.incarnation("too early")
	err = admitter.Admit(context.Background(), &EnclaveAdmitArgs{Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("too early")),
		SidecarId: incarnation.sidecarId, IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: net.timeMs + 60*60*1000, Origin: SidecarActConfirmed})
	var off *EnclaveFeatureOffError
	if !errors.As(err, &off) || len(off.OwnerAndAdminMemberIds) != 1 || off.OwnerAndAdminMemberIds[0] != net.ownerMemberId || len(delta.postsSoFar()) != 0 {
		t.Errorf("before the feature: %v", err)
	}
}

// With self_admit off, the sponsor's admission waits for an Owner's or Admin's cosign, which is not built: nothing is
// signed.
func TestEnclaveAdmitSelfAdmitOffWaitsForCosign(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, false, 0)
	state := world.net.log.State()
	configVersion := state.Base().GetConfigVersion() + 1
	world.net.source.settings[[32]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
		SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF, AuthFeatures: uint32(AuthFeatureEnclaves),
	}
	if verdict := world.net.fold(world.net.owner, world.net.n, configVersion); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	incarnation := world.net.incarnation("waiting incarnation")
	err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
		Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("waiting enclave")), SidecarId: incarnation.sidecarId,
		IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: world.net.timeMs + 60*60*1000, Origin: SidecarActConfirmed,
	})
	if !errors.Is(err, ErrEnclaveAdmitCosign) || len(world.delta.postsSoFar()) != 0 {
		t.Fatalf("self_admit off: %v, %d posts", err, len(world.delta.postsSoFar()))
	}
}

// The agents' key is untagged and single-use, the indexer's tagged with the enclave's two tags, each for
// AuthKeyDuration; api's refusal and an answer with no key mint nothing.
func TestEnclaveAuthKeyKinds(t *testing.T) {
	type authKeyBody struct {
		DurationSeconds int64    `json:"duration_seconds"`
		MaxUses         int      `json:"max_uses"`
		Tags            []string `json:"tags"`
	}
	read := func(t *testing.T, world *testEnclaveAdmitWorld) *authKeyBody {
		t.Helper()
		if len(world.commands.commands) != 1 {
			t.Fatalf("%d commands", len(world.commands.commands))
		}
		command := world.commands.commands[0]
		if command.Method != "POST" || command.Path != "/network/auth-keys" {
			t.Fatalf("the command: %s %s", command.Method, command.Path)
		}
		body := &authKeyBody{}
		if err := json.Unmarshal(command.Body, body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	settings := DefaultEnclaveSettings()

	agents := newTestEnclaveAdmitWorld(t, false, 0)
	key, err := agents.admitter.MintAuthKey(context.Background(), agents.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("keyed agents")))
	if err != nil || key.Bearer() != testAuthKeyBearer() {
		t.Fatalf("agents' key: %v", err)
	}
	body := read(t, agents)
	if body.MaxUses != 1 || len(body.Tags) != 0 || body.DurationSeconds != int64(settings.AuthKeyDuration/time.Second) {
		t.Errorf("agents' key body: %+v", body)
	}

	indexer := newTestEnclaveAdmitWorld(t, true, 0)
	indexerId := testConfigId("keyed indexer")
	if _, err := indexer.admitter.MintAuthKey(context.Background(), indexer.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, indexerId)); err != nil {
		t.Fatal(err)
	}
	allTag, ownTag := EnclaveTagAtom(), EnclaveIdTagAtom(indexerId)
	body = read(t, indexer)
	if body.MaxUses != 1 || len(body.Tags) != 2 || body.Tags[0] != hex.EncodeToString(allTag[:]) || body.Tags[1] != hex.EncodeToString(ownTag[:]) {
		t.Errorf("the indexer's key body: %+v", body)
	}

	for name, answer := range map[string][]byte{
		"refused": []byte(`{"error":{"message":"the role holds no keys permission"}}`),
		"no key":  []byte(`{"auth_key_id":"x"}`),
		"bundled": []byte(`{"auth_key":"` + testAuthKeyBearer() + `#AAAA"}`),
	} {
		world := newTestEnclaveAdmitWorld(t, false, 0)
		world.commands.answer = answer
		if _, err := world.admitter.MintAuthKey(context.Background(), world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("unkeyed "+name))); !errors.Is(err, ErrEnclaveAuthKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The bundle SealBundle makes opens with P alone, for that enclave, incarnation and B, carrying the key, the genesis
// anchor and head this device holds, and the settings; another P, enclave, incarnation or B does not open it. The auth
// key is erased whatever the outcome.
func TestEnclaveBundleOpensOnlyWithP(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, false, 0)
	enclaveId := testConfigId("sealed enclave")
	bootstrapBytes := world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, enclaveId)
	authKey, err := world.admitter.MintAuthKey(context.Background(), bootstrapBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, provisioningKey := testEnclaveKeys(t)
	incarnationId := NewId()
	sealed, err := world.admitter.SealBundle(&EnclaveSealArgs{
		Bootstrap: bootstrapBytes, ProvisioningPublicKey: keys.ProvisioningPublicKey, SidecarId: incarnationId, AuthKey: authKey,
		EnclaveSettings: []byte(`{"version":1}`), HarnessConfig: []byte(`{"models":{}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if authKey.Bearer() != "" {
		t.Errorf("the auth key outlived its seal")
	}
	settings := DefaultEnclaveFormatSettings()
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, settings)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewEnclaveBundleBinding(bootstrap, bootstrapBytes)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := OpenEnclaveProvisionBundle(provisioningKey, sealed, binding, settings)
	if err != nil {
		t.Fatal(err)
	}
	state := world.net.log.State()
	if bundle.GetAuthKey() != testAuthKeyBearer() || !bytes.Equal(bundle.GetGenesisSha256(), state.genesisChain[:]) ||
		!proto.Equal(bundle.GetHead(), state.Pin()) || string(bundle.GetHarnessConfig()) != `{"models":{}}` ||
		!bytes.Equal(bundle.GetSidecarId(), incarnationId.Bytes()) {
		t.Fatalf("the bundle: %v", bundle)
	}

	otherKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherIncarnation := *binding
	otherIncarnation.Incarnation += 1
	otherEnclave := *binding
	otherEnclave.EnclaveId = testConfigId("another enclave")
	otherB := *binding
	otherB.BootstrapSha256 = EnclaveBootstrapSha256(world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("another enclave")))
	for name, open := range map[string]func() error{
		"another P": func() error { _, err := OpenEnclaveProvisionBundle(otherKey, sealed, binding, settings); return err },
		"another enclave": func() error {
			_, err := OpenEnclaveProvisionBundle(provisioningKey, sealed, &otherEnclave, settings)
			return err
		},
		"another incarnation": func() error {
			_, err := OpenEnclaveProvisionBundle(provisioningKey, sealed, &otherIncarnation, settings)
			return err
		},
		"another B": func() error {
			_, err := OpenEnclaveProvisionBundle(provisioningKey, sealed, &otherB, settings)
			return err
		},
	} {
		if err := open(); !errors.Is(err, ErrEnclaveBundleInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// an erased key seals nothing, and a refused seal still erases its key
	if _, err := world.admitter.SealBundle(&EnclaveSealArgs{Bootstrap: bootstrapBytes, ProvisioningPublicKey: keys.ProvisioningPublicKey, SidecarId: incarnationId, AuthKey: authKey}); !errors.Is(err, ErrEnclaveAdmitInvalid) {
		t.Errorf("an erased key sealed: %v", err)
	}
	refusedKey, err := ParseAuthKey(testAuthKeyBearer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.admitter.SealBundle(&EnclaveSealArgs{Bootstrap: bootstrapBytes, ProvisioningPublicKey: []byte("short"), SidecarId: incarnationId, AuthKey: refusedKey}); err == nil {
		t.Errorf("sealed to no key")
	}
	if refusedKey.Bearer() != "" {
		t.Errorf("a refused seal kept its key")
	}
}
