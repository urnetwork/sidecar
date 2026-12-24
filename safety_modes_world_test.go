//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An owner's device over a signed config log, with the member's vault in an in-process EVS that serves data as their
// config: what the approvals setting is read and written on, in a browser too.
type testMemberConfigCore struct {
	core      *Sidecar
	vault     *evsTestWorld
	config    *testConfigNet
	forkEntry []byte
}

// Attaches the models component to a verified local identity, and more beside it. EVS serves signed, encrypted fixture
// bytes over its test transport.
func newTestMemberConfigCore(t *testing.T, data string, clock Clock, more ...*sidecarComputeRegistration) *testMemberConfigCore {
	t.Helper()
	net := newTestConfigNet(t)
	forkEntry := net.makeEntry(bridge.AuthEntryKindStatement,
		net.sign(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("conflicting member")))
	vault := newEvsTestWorld(t)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	state := net.log.State()
	pin := state.Pin()
	vault.signer = &evsTestSigner{sidecarId: net.owner.sidecarId, privateKey: net.owner.key}
	vault.authVersion, vault.authChain = pin.GetVersion(), pin.GetChain()
	vault.config.repo = state.Repo(vault.repoId)
	vault.config.identityKeys = map[Id][]byte{net.owner.sidecarId: state.IdentityKey(net.owner.sidecarId)}
	vault.config.writers, vault.config.readers = []Id{net.owner.sidecarId}, []Id{net.owner.sidecarId}

	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	keys := &sidecarIdentityKeys{
		identitySeed:  net.owner.key.Seed(),
		clientKeySeed: testConfigDeviceKey("approvals settings client").Seed(),
	}
	defer keys.erase()
	clientId := testConfigId("approvals settings client")
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: net.networkId, SidecarId: net.owner.sidecarId, ClientId: clientId,
		Generation: 1, IssuedAt: testAttestNow,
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
		NetworkId: net.networkId, SidecarId: net.owner.sidecarId, ClientId: clientId,
		Generation: 1, ConnectInstanceId: testConfigId("approvals settings instance"),
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	core := &Sidecar{
		ctx: ctx, cancel: cancel, instance: instance, networkId: &net.networkId, identity: identity,
		coreSecrets: secrets, settings: cheapKeychainSettings(), clock: clock, log: NewNoopLogger(),
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	core.authorities.authority = client.Authority()
	reader := vault.reader(t, net.owner.sidecarId)
	reader.client.args.NetworkId = net.networkId
	reader.client.args.Identity = core.Identity
	reader.client.args.Config = func() GkmAuthView { return client.State() }
	core.memberReplica = &MemberReplica{
		running: core, ctx: ctx, identity: *identity.clone(), evs: reader.client,
		follower: &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client},
	}

	registrations := append([]*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
	}, more...)
	core.compute.Store(newSidecarComputeComponents(core, registrations))
	vault.push(
		&evsTestChange{path: "harness", children: []string{"config.json"}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte(data)},
	)
	return &testMemberConfigCore{core: core, vault: vault, config: net, forkEntry: forkEntry}
}

// Adds the writing transport and the real local identity and signer.
func (self *testMemberConfigCore) writer(t *testing.T) *evsTestPushServer {
	t.Helper()
	server := newEvsTestPushServer(t, self.vault)
	server.know(MemberHarnessConfigPath)
	replica := self.core.MemberReplica()
	client := replica.evs
	client.args.Gkm = newEvsTestWriteGkm()
	client.args.Identity = replica.activeIdentity
	client.args.Sign = self.core.Sign
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})
	return server
}
