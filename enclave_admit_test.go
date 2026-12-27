//go:build !ios_extension && !sidecar_http

// Step 7's acts (ENC-M14-09) on a sidecar with an identity whose posts the test reads, judged by a config state of the
// test's own with the enclaves feature on: the agents' and the indexer's admission shapes, accepted by a reader with
// the feature; the refusal of a device that is no config_signer; self_admit off, where the admission goes as an
// enclave's proposal an Admin's cosign completes; the auth key's kinds; the bundle that opens with P alone; and the auth
// key erased once sealed.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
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
	return world.withAdmitter(t)
}

// The world with its sidecar's admitter over the net's state at each read.
func (self *testEnclaveAdmitWorld) withAdmitter(t *testing.T) *testEnclaveAdmitWorld {
	t.Helper()
	self.commands = &testEnclaveAdminCommands{answer: []byte(`{"auth_key_id":"x","auth_key":"` + testAuthKeyBearer() + `"}`)}
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{
		Sidecar:       self.sidecar,
		State:         func() (*ConfigState, error) { return self.net.log.State(), nil },
		AdminCommands: self.commands,
	})
	if err != nil {
		t.Fatal(err)
	}
	self.admitter = admitter
	return self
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
	admission, err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
		Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, enclaveId), SidecarId: incarnation.sidecarId,
		IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: expiresMs, Origin: SidecarActConfirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	// with self_admit on it went alone, so nothing waits
	if admission.ProposalId != nil || admission.Waiting != "" || !admission.NotAfter.IsZero() {
		t.Errorf("a plain admission answered %+v", admission)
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

// An admission whose answer was lost is signed and goes again, so it comes back beside the pending error and its launch
// waits to read it in the log. One that api refused comes back with nothing.
func TestEnclaveAdmitAnswerLost(t *testing.T) {
	for answer, pending := range map[string]bool{"lost": true, "refused": false} {
		world := newTestEnclaveAdmitWorld(t, false, 0)
		world.delta.answersNext(answer)
		incarnation := world.net.incarnation("unheard incarnation")
		admission, err := world.admitter.Admit(t.Context(), &EnclaveAdmitArgs{
			Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("unheard enclave")), SidecarId: incarnation.sidecarId,
			IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: world.net.timeMs + 30*24*60*60*1000, Origin: SidecarActConfirmed,
		})
		if err == nil || errors.Is(err, ErrSidecarActPending) != pending || (admission != nil) != pending {
			t.Errorf("an admission whose answer was %s gave %+v, %v", answer, admission, err)
		}
	}
}

// The indexer's: the two tags, no member, no capability bit, by an Owner's device.
func TestEnclaveAdmitIndexerShape(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, true, 0)
	enclaveId := testConfigId("admitted indexer enclave")
	incarnation := world.net.incarnation("admitted indexer incarnation")
	_, err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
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
	_, err = member.admitter.Admit(context.Background(), &EnclaveAdmitArgs{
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
		_, err := world.admitter.Admit(context.Background(), &EnclaveAdmitArgs{Bootstrap: bootstrap, SidecarId: incarnation.sidecarId,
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
	_, err = admitter.Admit(context.Background(), &EnclaveAdmitArgs{Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("too early")),
		SidecarId: incarnation.sidecarId, IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: net.timeMs + 60*60*1000, Origin: SidecarActConfirmed})
	var off *EnclaveFeatureOffError
	if !errors.As(err, &off) || len(off.OwnerAndAdminMemberIds) != 1 || off.OwnerAndAdminMemberIds[0] != net.ownerMemberId || len(delta.postsSoFar()) != 0 {
		t.Errorf("before the feature: %v", err)
	}
}

// With self_admit off, the sponsor's device files its admission inside an AuthorityProposal (QD-1533) and answers its
// proposal_id with the words that name it; the log opens it as PROPOSAL_KIND_ENCLAVE, and an Admin's cosign admits
// the incarnation. An MCP call files nothing.
func TestEnclaveAdmitSelfAdmitOffWaitsForCosign(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, false, 0)
	admin := world.net.admitAdmin("cosigning")
	state := world.net.log.State()
	configVersion := state.Base().GetConfigVersion() + 1
	world.net.source.settings[[32]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
		SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF, AuthFeatures: uint32(AuthFeatureEnclaves),
	}
	if verdict := world.net.fold(world.net.owner, world.net.n, configVersion); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	enclaveId := testConfigId("waiting enclave")
	incarnation := world.net.incarnation("waiting incarnation")
	args := &EnclaveAdmitArgs{
		Bootstrap: world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, enclaveId), SidecarId: incarnation.sidecarId,
		IdentityPublicKey: incarnation.publicKey(), ProfileExpiresMs: world.net.timeMs + 60*60*1000, Origin: SidecarActMcp,
	}
	if admission, err := world.admitter.Admit(context.Background(), args); !errors.Is(err, ErrSidecarActMode) || admission != nil || len(world.delta.postsSoFar()) != 0 {
		t.Fatalf("an MCP call: %v, %d posts", err, len(world.delta.postsSoFar()))
	}

	args.Origin = SidecarActConfirmed
	admission, err := world.admitter.Admit(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	posts := world.delta.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	proposal := &protocol.AuthorityProposal{}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL || proto.Unmarshal(signed.GetBody(), proposal) != nil ||
		bridge.SignedType(proposal.GetStatementType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		t.Fatalf("posted a %s proposing %d", bridge.SignedType(signed.GetType()), proposal.GetStatementType())
	}
	proposalId := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, signed.GetBody())
	if !bytes.Equal(admission.ProposalId, proposalId[:]) || admission.NotAfter.UnixMilli() != proposal.GetHeader().GetNotAfterMs() {
		t.Errorf("the answer names %x until %v, the post %x until %d", admission.ProposalId, admission.NotAfter, proposalId, proposal.GetHeader().GetNotAfterMs())
	}
	// the card's words name the proposal, the enclave, the incarnation and who cosigns
	for _, want := range []string{hex.EncodeToString(proposalId[:]), hex.EncodeToString(enclaveId.Bytes()), hex.EncodeToString(incarnation.sidecarId.Bytes()),
		"an Owner's, Admin's or IT admin's device", "self_admit is off"} {
		if !strings.Contains(admission.Waiting, want) {
			t.Errorf("the waiting words %q do not name %q", admission.Waiting, want)
		}
	}
	admit := &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(proposal.GetStatement(), admit); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(admit.GetMemberId(), world.net.member.Bytes()) || admit.GetCapabilities() != configCapabilityEnclave || len(admit.GetHeader().GetNonce()) == 0 ||
		len(admit.GetTagIds()) != 2 || !bytes.Equal(admit.GetTagIds()[1], EnclaveIdTagAtom(enclaveId).Bytes()) {
		t.Fatalf("the proposed admission: %v", admit)
	}

	// the same proposal, as the log takes it from this device in the test's network: open as an enclave's, then
	// admitted at the Admin's cosign
	admit.Header, admit.NetworkId = world.net.header(), world.net.networkId.Bytes()
	verdict, netProposalId := world.net.propose(world.device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	if !verdict.Accepted() || verdict.CompletedProposalId != nil {
		t.Fatalf("the proposal: %v", verdict.Refusal)
	}
	if row := testConfigProposalRow(world.net.log.State(), netProposalId); row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE {
		t.Fatalf("the open row: %v", row)
	}
	if verdict := world.net.cosign(admin, netProposalId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, netProposalId) {
		t.Fatalf("the Admin's cosign: %v", verdict.Refusal)
	}
	if row := world.net.log.State().SidecarRow(incarnation.sidecarId); row == nil || !configRowEnclave(row) || !bytes.Equal(row.GetSponsor(), world.net.member.Bytes()) {
		t.Errorf("the incarnation's row: %v", row)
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

// The provisioning device's clock at the log's time: each poll calls polled, and the attesting timeout passes once that
// answers true.
type testEnclaveAdmitClock struct {
	Clock
	now     time.Time
	poll    time.Duration
	limit   time.Duration
	polled  func() bool
	expired func()
}

// The log's time.
func (self *testEnclaveAdmitClock) Now() time.Time {
	return self.now
}

// Ends each wait of a poll at once, or has the attestation's own time pass once polled says so; any other wait is the
// clock's.
func (self *testEnclaveAdmitClock) After(timeout time.Duration) <-chan time.Time {
	if timeout != self.poll {
		return self.Clock.After(timeout)
	}
	fired := make(chan time.Time, 1)
	if self.polled() {
		self.expired()
	} else {
		fired <- self.now
	}
	return fired
}

// The wait sets its deadline before its work begins, so the work's polls find it here.
func (self *testEnclaveAdmitClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	if timeout != self.limit {
		return self.Clock.AfterFunc(timeout, function)
	}
	called := false
	self.expired = func() {
		called = true
		function()
	}
	return func() bool { return !called }
}

// The device's authority with the state its follower last verified.
type testEnclaveAdmitAuthority struct {
	*testActAuthority
	state *ConfigState
}

// The state the test verified last.
func (self *testEnclaveAdmitAuthority) configVerifiedState() *ConfigState {
	return self.state
}

// The device that provisions a room reads its admission in its own verified state, which follows api's answer: it waits
// for the entry, no longer than the attesting timeout, and refuses the row of another key. An expired proposal ends the
// wait at once.
func TestEnclaveProvisionWaitsForItsAdmission(t *testing.T) {
	for _, row := range []struct {
		name      string
		admission EnclaveAdmission
		another   bool
		lost      bool
		polls     int
		want      error
	}{
		{name: "an entry api answered", polls: 2},
		{name: "an entry that never comes", lost: true, polls: 2, want: ErrEnclaveLaunchPending},
		{name: "another key's row", another: true, polls: 2, want: ErrEnclaveAdmitSigner},
		{name: "an expired proposal", admission: EnclaveAdmission{ProposalId: []byte("proposal")}, want: ErrEnclaveAdmitSigner},
	} {
		net := newTestEnclaveNet(t)
		device, acts, _ := newActTestSidecar(t)
		authority := &testEnclaveAdmitAuthority{testActAuthority: acts, state: net.log.State()}
		t.Cleanup(device.InstallAuthority(authority))
		incarnation, enclaveId := net.incarnation("a provisioned incarnation"), testConfigId("a provisioned enclave")
		settings := DefaultEnclaveSettings()
		polls := 0
		device.clock = &testEnclaveAdmitClock{Clock: device.clock, now: time.UnixMilli(net.timeMs), poll: settings.ReadinessPollInterval,
			limit: settings.AttestingTimeout, polled: func() bool {
				polls += 1
				if polls == 2 && !row.lost {
					net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
					authority.state = net.log.State()
				}
				return polls == 2 && row.lost
			}}
		key := incarnation.publicKey()
		if row.another {
			key = net.incarnation("another incarnation").publicKey()
		}
		hash := bridge.SigningKeyHash(key)
		attempt := &enclaveAttempt{
			host:   &EnclaveProvisioner{device: device, store: &EnclaveSettingsStore{settings: settings}},
			review: EnclaveLaunchReview{NetworkId: net.log.State().NetworkId(), MemberId: net.member, Role: "agents"},
			keys:   &protocol.EnclavePublicKeys{IdentityPublicKey: hash[:]},
			target: EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: incarnation.sidecarId},
		}
		if err := attempt.awaitAdmitted(context.Background(), &row.admission); !errors.Is(err, row.want) || polls != row.polls {
			t.Errorf("%s: %v after %d polls, want %v after %d", row.name, err, polls, row.want, row.polls)
		}
	}
}
