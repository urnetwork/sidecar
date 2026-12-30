//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestSessionSearchForMemberUsesTheSignedVault(t *testing.T) {
	world := newTestSessionMemberSearch(t)
	answer, err := world.search(world.net.ownerMemberId)
	var result SessionSearchResult
	if err != nil || json.Unmarshal([]byte(answer), &result) != nil || len(result.Runs) != 1 ||
		result.Runs[0].RunId != world.runId || result.Runs[0].WriterSidecarId != world.writer.sidecarId ||
		result.Incomplete != nil || strings.Contains(answer, "held fixture text") {
		t.Fatalf("the admitted search returned %q, %v", answer, err)
	}
	// what only looks at the replica beside it is no reason to refuse it
	world.core.memberReplicaLock.RLock()
	beside, err := world.search(world.net.ownerMemberId)
	world.core.memberReplicaLock.RUnlock()
	if err != nil || beside != answer {
		t.Fatalf("a search beside a look at the replica returned %q, %v", beside, err)
	}
	if answer, err := world.search(world.otherMemberId); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a different member's search returned %q, %v", answer, err)
	}
	if answer, err := world.core.SearchSessionsForMember(t.Context(), testConfigId("wrong sessions network"),
		world.net.ownerMemberId, world.harness, "fixture"); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a different network's search returned %q, %v", answer, err)
	}
	if answer, err := world.core.SearchSessionsForMember(t.Context(), world.net.networkId,
		world.net.ownerMemberId, &Harness{}, "fixture"); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a different Harness's search returned %q, %v", answer, err)
	}
}

func TestSessionSearchForMemberRefusesThePreviousBinding(t *testing.T) {
	world := newTestSessionMemberSearch(t)
	world.bind(2, false)
	if answer, err := world.search(world.net.ownerMemberId); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a replaced generation returned %q, %v", answer, err)
	}
	world.bind(2, true)
	if answer, err := world.search(world.otherMemberId); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a re-pair with the original admission returned %q to a different member, %v", answer, err)
	}
	if _, err := world.search(world.net.ownerMemberId); err != nil {
		t.Fatalf("the current generation cannot search its admitted member's vault: %v", err)
	}
}

func TestSessionSearchForMemberNeedsLiveAdmission(t *testing.T) {
	world := newTestSessionMemberSearch(t)
	world.core.enrollLock.Lock()
	answer, err := world.search(world.net.ownerMemberId)
	world.core.enrollLock.Unlock()
	if answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a search during pairing returned %q, %v", answer, err)
	}
	writer := world.core.records.record.writer
	auth := writer.authFunc
	writer.authFunc = nil
	if answer, err := world.search(world.net.ownerMemberId); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a search without verified admission returned %q, %v", answer, err)
	}
	writer.authFunc = auth
	world.core.instance.Lock()
	if answer, err := world.search(world.net.ownerMemberId); answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a search on a locked instance returned %q, %v", answer, err)
	}
}

// A committed native app identity and held reader caches for two vaults from a signed config fixture.
type testSessionMemberSearch struct {
	t             *testing.T
	core          *Sidecar
	net           *testConfigNet
	harness       *Harness
	vaultId       Id
	writer        testConfigDevice
	runId         Id
	otherMemberId Id
}

func newTestSessionMemberSearch(t *testing.T) *testSessionMemberSearch {
	t.Helper()
	net := newTestConfigNet(t)
	held := newTestSessionMemberVaults(t, net)
	record := held.record
	instance, secrets := newIdentityTestSecrets(t, net.networkId)
	harness := &Harness{}
	core := &Sidecar{
		ctx: t.Context(), instance: instance, networkId: &net.networkId, coreSecrets: secrets, settings: &SidecarSettings{},
		records: sidecarRecords{networkId: &net.networkId, record: record},
	}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: harnessComponentName},
		component:    &sidecarHarness{harness: harness},
	}}})
	world := &testSessionMemberSearch{
		t: t, core: core, net: net, harness: harness, vaultId: held.vaultId, writer: held.writer,
		runId: held.runId, otherMemberId: held.otherMemberId,
	}
	world.bind(1, true)
	replicaCtx, cancelReplica := context.WithCancel(t.Context())
	t.Cleanup(cancelReplica)
	followerCtx, cancelFollower := context.WithCancel(t.Context())
	t.Cleanup(cancelFollower)
	clientCtx, cancelClient := context.WithCancel(followerCtx)
	t.Cleanup(cancelClient)
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, ctx: clientCtx, cancel: cancelClient}
	config.configLog.Store(net.log)
	follower := &SidecarConfigFollower{
		sidecar: core, ctx: followerCtx, cancel: cancelFollower, client: config, state: NewMonitorValue(SidecarConfigFollowerStanding),
	}
	core.memberReplica = &MemberReplica{running: core, ctx: replicaCtx, cancel: cancelReplica, identity: *core.identity, follower: follower}
	core.configFollower.Store(follower)
	return world
}

// The record of the network's owner's device, which holds one run in the owner's vault, written on another of their
// devices, and one in another member's.
type testSessionMemberVaults struct {
	record        *SidecarRecord
	vaultId       Id
	writer        testConfigDevice
	runId         Id
	otherMemberId Id
}

// The record with both runs in it, read by the owner's device.
func newTestSessionMemberVaults(t *testing.T, net *testConfigNet) *testSessionMemberVaults {
	t.Helper()
	otherMemberId, otherDevice := net.consentedMember("other session member")
	writer := net.device("held session writer", net.ownerMemberId)
	net.admitDevice(net.owner, writer, 0)
	ownVaultId, otherVaultId := testConfigId("own session vault"), testConfigId("other session vault")
	for _, vault := range []struct {
		id     Id
		device testConfigDevice
	}{{id: ownVaultId, device: net.owner}, {id: otherVaultId, device: otherDevice}} {
		net.mustPost(vault.device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: vault.id.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
	}
	runId, otherRunId := testConfigId("own session run"), testConfigId("other session run")
	now := time.UnixMilli(net.log.State().TimeMs())
	record := &SidecarRecord{
		writer: &recordWriter{
			sidecarId: net.owner.sidecarId, identityPublicKey: net.owner.publicKey(),
			settings: defaultSidecarRecordSettings(), clock: &testRecordStillClock{now: now},
			authFunc: func() RecordAuthView { return newConfigRecordAuth(net.log.State(), now) },
		},
		reader: &RecordReader{logs: map[Id]*recordReadLog{
			ownVaultId:   testSessionMemberSearchLog(t, ownVaultId, writer.sidecarId, runId, now),
			otherVaultId: testSessionMemberSearchLog(t, otherVaultId, otherDevice.sidecarId, otherRunId, now),
		}},
	}
	return &testSessionMemberVaults{record: record, vaultId: ownVaultId, writer: writer, runId: runId, otherMemberId: otherMemberId}
}

// One held message, inserted at the verified-reader boundary.
func testSessionMemberSearchLog(t *testing.T, vaultId Id, writerId Id, runId Id, now time.Time) *recordReadLog {
	t.Helper()
	item, err := NewHarnessPiMessageEntry("12345678", "", now, NewHarnessPiUserMessage("held fixture text", nil, now.UnixMilli())).Json()
	if err != nil {
		t.Fatal(err)
	}
	itemSha256 := sessionItemSha256(item)
	chainSha256 := sessionChainSha256(nil, itemSha256[:])
	entryId := testConfigId("session entry " + runId.String())
	body, err := proto.Marshal(&protocol.SessionEntryBody{
		NodeId: entryId.Bytes(), Type: uint32(SessionNodeMessage), Item: item,
		ItemSha256: itemSha256[:], ChainSha256: chainSha256[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := &RecordReadEntry{
		LogId: vaultId, EntryId: entryId, State: RecordEntryLive, Body: body, PushTimeMillis: now.UnixMilli(),
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			EntryId: entryId.Bytes(), LogId: vaultId.Bytes(), WriterSidecarId: writerId.Bytes(), RunId: runId.Bytes(),
			Kind: uint32(RecordKindSessionEntry), Source: uint32(RecordSourceObserved), Seq: 1, TimeMillis: now.UnixMilli(),
		}},
	}
	return &recordReadLog{
		logId: vaultId, complete: true, ordered: []*RecordReadEntry{entry}, erasedEntryIds: map[Id]bool{},
	}
}

// Commits a replacement on the same network. The caller can also start its generation.
func (self *testSessionMemberSearch) bind(number int64, start bool) {
	self.t.Helper()
	core := self.core
	core.enrollLock.Lock()
	defer core.enrollLock.Unlock()
	binding := testBindingFields()
	binding.NetworkId, binding.SidecarId, binding.Generation = self.net.networkId, self.net.owner.sidecarId, number
	clientLabel := "session binding " + strconv.FormatInt(number, 10)
	binding.ClientId = testConfigId(clientLabel)
	keys := &sidecarIdentityKeys{identitySeed: self.net.owner.key.Seed(), clientKeySeed: testConfigDeviceKey(clientLabel).Seed()}
	defer keys.erase()
	signed, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		self.t.Fatal(err)
	}
	identity, err := persistSidecarIdentity(core.coreSecrets, keys, signed)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := core.instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, ClientId: identity.ClientId,
		Generation: number, ConnectInstanceId: testConfigId("session binding instance"),
	}); err != nil {
		self.t.Fatal(err)
	}
	if !start {
		return
	}
	core.stateLock.Lock()
	defer core.stateLock.Unlock()
	if core.generation != nil {
		core.generation.cancel()
	}
	ctx, cancel := context.WithCancel(self.t.Context())
	self.t.Cleanup(cancel)
	core.identity = identity
	core.generation = &sidecarGeneration{identity: identity, networkId: identity.NetworkId, generation: number, ctx: ctx, cancel: cancel}
	core.lifecycle = sidecarLifecycle{state: SidecarStateOffline, generation: number}
}

func (self *testSessionMemberSearch) search(memberId Id) (string, error) {
	return self.core.SearchSessionsForMember(self.t.Context(), self.net.networkId, memberId, self.harness, "fixture")
}
