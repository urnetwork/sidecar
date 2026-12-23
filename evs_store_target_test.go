//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Exercise the ordinary Sidecar signing and pending-act path with the test network's Owner key and actual config
// authority. Capture the outgoing Signed bytes, then sequence them through the real config verifier below. The
// capture is a wire seam, not a local store log, GKM endpoint or Store EVS transport.
func testNativeStoreDesignation(t *testing.T, net *testConfigNet, subject testConfigDevice, repoKey *EvsRepoKey) []byte {
	t.Helper()
	binding := testBindingFields()
	binding.NetworkId, binding.SidecarId = net.networkId, net.owner.sidecarId
	keys := &sidecarIdentityKeys{identitySeed: net.owner.key.Seed(), clientKeySeed: testConfigDeviceKey("Store signer client").Seed()}
	defer keys.erase()
	_, secrets := newIdentityTestSecrets(t, net.networkId)
	signedBinding, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(secrets, keys, signedBinding); err != nil {
		t.Fatal(err)
	}
	device := newSidecarBase(nil, cheapKeychainSettings())
	device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	if err := device.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	device.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	transport := &testDeltaApi{}
	api, err := newSidecarApi(device.settings, transport, device.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("test-store-designation-wire-capture")
	device.sidecarApi = api
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()}
	client.configLog.Store(net.log)
	t.Cleanup(device.InstallAuthority(client.Authority()))

	body := &protocol.IndexerSet{SidecarId: subject.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}
	services := []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_MIRROR}
	hook, err := device.newAct(SidecarActHook)
	if err != nil {
		t.Fatal(err)
	}
	if err := hook.addIndexerDesignation(body, services, repoKey); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("unconfirmed Store act: %v", err)
	}
	confirmed, err := device.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	confirmed.random = bytes.NewReader(countingBytes(0x80, 64))
	if err := confirmed.addIndexerDesignation(body, services, repoKey); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmed.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	posts := transport.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("Store signed posts = %d, want one", len(posts))
	}
	return posts[0]
}

func TestCommunityStoreSignedActSurvivesFoldWithoutSeedingAuthority(t *testing.T) {
	net := newTestConfigNet(t)
	first, later := net.device("Store candidate A", net.ownerMemberId), net.device("Store candidate B", net.ownerMemberId)
	if first.sidecarId.Cmp(later.sidecarId) < 0 {
		first, later = later, first
	}
	reader := net.device("separate Store reader", net.ownerMemberId)
	for _, device := range []testConfigDevice{first, later, reader} {
		net.admitDevice(net.owner, device, 0)
	}
	key := testConfigSealKey(3)
	before := net.log.State()
	signed := testNativeStoreDesignation(t, net, first, key)
	verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signed))
	if !verdict.Accepted() {
		t.Fatalf("signed Store designation: %v", verdict.Refusal)
	}
	firstAt := verdict.Pin.GetVersion()
	if after := net.log.State(); !proto.Equal(before.aclRows, after.aclRows) || len(before.keys) != len(after.keys) {
		t.Fatal("designation added reach or keys")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, later, key))
	checkStoreDesignationInCompiledHead(t, net)
	net.foldPast(firstAt)
	cold, rowsOnly := net.startedReaders()
	for _, log := range []*ConfigLog{net.log, cold, rowsOnly} {
		if log.keptEntry(firstAt) != nil {
			t.Fatal("an old designation entry was not folded away")
		}
		indexer, ok := log.State().communityStoreIndexerAt(net.timeMs)
		if !ok || !indexer.Store || indexer.SidecarId != first.sidecarId || indexer.Signer != net.owner.sidecarId || indexer.At != firstAt {
			t.Fatalf("Store designation = %+v, found %t", indexer, ok)
		}
		services, err := indexer.OpenServices(testConfigSealKeyAt(key))
		if err != nil || len(services) != 1 || services[0] != protocol.IndexerService_INDEXER_SERVICE_MIRROR {
			t.Fatalf("services did not survive alongside Store: %v, %v", services, err)
		}
	}
	genesis := bridge.GenesisChain(net.signedGenesis)
	anchor := &SidecarAnchor{GenesisSha256: genesis[:], Head: cold.Pin(), Source: SidecarAnchorInvite}
	identity := &SidecarIdentity{NetworkId: net.networkId, SidecarId: reader.sidecarId, IdentityPublicKey: reader.publicKey()}
	if !cold.State().OnChain(anchor.Head) {
		t.Fatal("cold reader did not retain the enrollment pin")
	}
	assertStoreTargetRefused(t, cold.State(), anchor, identity, ErrEvsStoreTargetProofUnavailable)
	assertStoreTargetRefused(t, rowsOnly.State(), anchor, identity, ErrEvsStoreTargetProofUnavailable)
	// A test ConfigRowsSource that skips head recompilation also cannot create the proof, even after whole-log replay.
	assertStoreTargetRefused(t, net.log.State(), anchor, identity, ErrEvsStoreTargetProofUnavailable)
	net.mustPost(first, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(first, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
	if indexer, ok := net.log.State().communityStoreIndexerAt(net.timeMs); !ok || indexer.SidecarId != later.sidecarId {
		t.Fatalf("designation after retirement = %+v, found %t", indexer, ok)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(later, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if _, ok := net.log.State().communityStoreIndexerAt(net.timeMs); ok {
		t.Fatal("revoked Store candidate remains standing")
	}
}

func storeIndexerStatement(net *testConfigNet, device testConfigDevice, key *EvsRepoKey) *protocol.IndexerSet {
	statement := net.sealedIndexerSet(device, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key)
	statement.Store = true
	return statement
}

// The production config-head compiler commits the Store bit to the signed projection. An altered Store bit in
// the projected rows cannot match a full reader's replay and compile from the original signed entries.
func checkStoreDesignationInCompiledHead(t *testing.T, net *testConfigNet) {
	t.Helper()
	state := net.log.State()
	records, known := net.log.foldedRecords(1, state.n)
	if !known {
		t.Fatal("Store's signed fold records are not kept before the fold")
	}
	head := testConfigHead(t, net, records)
	rows := ConfigCompileRowsOf(state)
	encoded, err := CompileProjectionRows(head, rows)
	if err != nil {
		t.Fatal(err)
	}
	check := &ConfigHeadCheck{Previous: state, Header: &bridge.ProjectionHeader{FoldedThrough: state.n}, Folded: records, FoldedKnown: true, Rows: encoded}
	if facts, err := CheckConfigBase(head, check, rows); err != nil || !facts.recompiledProjection {
		t.Fatalf("original Store projection was not proved: %v", err)
	}
	tampered := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(encoded, tampered); err != nil {
		t.Fatal(err)
	}
	if indexers := tampered.GetIndexers(); len(indexers) != 2 || !indexers[0].GetStore() || !indexers[1].GetStore() {
		t.Fatalf("compiled projection lost Store: %v", indexers)
	}
	tampered.Indexers[0].Store = false
	check.Rows = testConfigMarshal(t, tampered)
	if _, err := CheckConfigBase(head, check, rows); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Fatalf("full config check accepted an altered Store projection: %v", err)
	}
}

func TestCommunityStoreDesignationRejectsUnauthorizedSubjectsAndBitTampering(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.device("NAS", net.ownerMemberId)
	net.admitDevice(net.owner, device, 0)
	readOnly := net.device("read-only worker", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	adminMember, admin := net.consentedMember("admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminMember.Bytes()},
	})
	key := testConfigSealKey(3)
	ordinary := net.sealedIndexerSet(device, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MIRROR)
	net.mustPost(admin, bridge.SignedType_SIGNED_INDEXER_SET, ordinary)
	net.mustRefuse(admin, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, device, key), ErrConfigAuthority)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, readOnly, key), ErrConfigRule)
	wrongScope := storeIndexerStatement(net, device, key)
	wrongScope.Scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, wrongScope, ErrConfigRule)
	retire := net.indexerSet(device, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true)
	retire.Store = true
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire, ErrConfigRule)

	unmarked := net.sealedIndexerSet(device, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MIRROR)
	wire := &bridge.Signed{}
	if err := proto.Unmarshal(net.sign(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, unmarked), wire); err != nil {
		t.Fatal(err)
	}
	unmarked.Store = true
	wire.Body = testConfigMarshal(t, unmarked)
	verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, wire)))
	if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigSigner) {
		t.Fatalf("the Store bit was changed without the owner's signature: %v", verdict.Refusal)
	}
	if _, ok := net.log.State().communityStoreIndexerAt(net.timeMs); ok {
		t.Fatal("a normal indexer or refused statement selected EVS")
	}
}

func TestCommunityStoreTargetRequiresTheExactEnrollmentAnchor(t *testing.T) {
	net := newTestConfigNet(t)
	holder := net.device("Store holder", net.ownerMemberId)
	reader := net.device("Store reader", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, holder, testConfigSealKey(3)))
	genesis := bridge.GenesisChain(net.signedGenesis)
	anchor := &SidecarAnchor{GenesisSha256: genesis[:], Head: net.log.Pin(), Source: SidecarAnchorInvite}
	identity := &SidecarIdentity{NetworkId: net.networkId, SidecarId: reader.sidecarId, IdentityPublicKey: reader.publicKey()}
	net.admitDevice(net.owner, reader, 0)
	state := net.log.State()
	assertStoreTargetRefused(t, nil, anchor, identity, ErrEvsStoreTargetUnverified)
	assertStoreTargetRefused(t, state, nil, identity, ErrEvsStoreTargetUnverified)
	wrongGenesis := sha256.Sum256([]byte("a different Store's Signed Genesis"))
	assertStoreTargetRefused(t, state, &SidecarAnchor{GenesisSha256: genesis[:]}, identity, ErrEvsStoreTargetProofUnavailable)
	assertStoreTargetRefused(t, state, &SidecarAnchor{GenesisSha256: wrongGenesis[:], Head: anchor.Head}, identity, ErrSidecarAnchorMismatch)
	wrongHead := &bridge.AuthPin{Version: state.Pin().GetVersion(), Chain: wrongGenesis[:]}
	assertStoreTargetRefused(t, state, &SidecarAnchor{GenesisSha256: genesis[:], Head: wrongHead}, identity, ErrSidecarAnchorMismatch)
	wrongHead.Version = anchor.Head.GetVersion()
	assertStoreTargetRefused(t, state, &SidecarAnchor{GenesisSha256: genesis[:], Head: wrongHead}, identity, ErrSidecarAnchorMismatch)
	wrongNetwork := *identity
	wrongNetwork.NetworkId = testConfigId("a different network")
	assertStoreTargetRefused(t, state, anchor, &wrongNetwork, ErrEvsStoreTargetUnverified)
	if _, err := newSidecarBase(nil, cheapKeychainSettings()).CommunityEvsStoreTarget(); !errors.Is(err, ErrEvsStoreTargetUnverified) {
		t.Fatalf("a Sidecar without a standing follower did not fail closed: %v", err)
	}
}

// The holder proves the designation from the log it keeps itself, whether it founded the network, and so has no
// enrollment head, or was admitted to it. No other device does, nor the holder at an earlier pin, over another Genesis
// or with another key.
func TestCommunityStoreHolderProvesItsOwnDesignation(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.device("Store holder", net.ownerMemberId)
	net.admitDevice(net.owner, device, 0)
	genesis := bridge.GenesisChain(net.signedGenesis)
	firstUse := &SidecarAnchor{GenesisSha256: genesis[:], Source: SidecarAnchorFirstUse}
	invited := &SidecarAnchor{GenesisSha256: genesis[:], Head: net.log.Pin(), Source: SidecarAnchorInvite}
	identityOf := func(device testConfigDevice) *SidecarIdentity {
		return &SidecarIdentity{NetworkId: net.networkId, SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()}
	}
	founder, admitted := identityOf(net.owner), identityOf(device)
	check := func(what string, anchor *SidecarAnchor, identity *SidecarIdentity, pin *bridge.AuthPin, want error) {
		t.Helper()
		if err := heldStoreDesignationStands(net.log.State(), anchor, identity, pin, testConfigStartMs); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	check("no designation", firstUse, founder, net.log.Pin(), ErrEvsStoreNotDesignated)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, net.owner, testConfigSealKey(3)))
	earlier := net.log.Pin()
	check("the founder's store", firstUse, founder, earlier, nil)
	check("another device's store", invited, admitted, earlier, ErrEvsStoreNotDesignated)
	wrongGenesis := sha256.Sum256([]byte("a different Store's Signed Genesis"))
	check("another Genesis", &SidecarAnchor{GenesisSha256: wrongGenesis[:]}, founder, earlier, ErrSidecarAnchorMismatch)
	check("another head", &SidecarAnchor{GenesisSha256: genesis[:], Head: &bridge.AuthPin{Version: invited.Head.GetVersion(), Chain: wrongGenesis[:]}},
		founder, earlier, ErrSidecarAnchorMismatch)
	check("no pin", firstUse, founder, nil, ErrEvsStoreTargetUnverified)
	otherKey := identityOf(net.owner)
	otherKey.IdentityPublicKey = device.publicKey()
	check("another key", firstUse, otherKey, earlier, ErrEvsStoreTargetUnverified)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, device, testConfigSealKey(4)))
	check("an earlier pin", invited, admitted, earlier, ErrEvsStoreTargetUnverified)
	check("the admitted holder's store", invited, admitted, net.log.Pin(), nil)
	check("the founder, whose store it was", firstUse, founder, net.log.Pin(), ErrEvsStoreNotDesignated)
}

func assertStoreTargetRefused(t *testing.T, state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity, want error) {
	t.Helper()
	target, err := selectCommunityEvsStoreTarget(state, anchor, identity, testConfigStartMs)
	if target != (EvsStoreTarget{}) || !errors.Is(err, want) {
		t.Fatalf("selection must refuse with %v, got %+v, %v", want, target, err)
	}
}
