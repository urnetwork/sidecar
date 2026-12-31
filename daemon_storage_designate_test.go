//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// storage.designate (daemon_storage_designate.go) and the signer's store designation checks (config_indexer.go's
// CheckStoreDesignation, DesignateIndexerSidecar; D-TEAM-35; FS-129's designation clauses): a Confirm method, refused
// unconfirmed and from a hook or mcp session before any handler; and every store designation the readers would refuse,
// or the signer must, refused before anything is signed, answered {refusal: {code: STORAGE_REFUSED, message}}: Pro and
// Team, a tier not known, an app's own role, no verified state, a signer that is no Owner's device, member scope, a
// subject that is no admitted standing persistent daemon, an indexer enclave without bit 4 or one incarnation, and,
// while a store indexer stands, any subject but an Owner's own consented device. Synthetic values only.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestDaemonStorageDesignateIsAConfirmMethod(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	methods := DaemonStorageDesignateMethods(daemon)
	if len(methods) != 1 || methods[0].Name != DaemonMethodStorageDesignate || !methods[0].Confirm || !methods[0].Network {
		t.Fatalf("methods %+v", methods)
	}
	ran := 0
	method := methods[0]
	handler := method.Handler
	method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
		ran += 1
		return handler(ctx, call)
	}
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mode string
		line string
	}{
		{mode: DaemonModeControl, line: `{"jsonrpc":"2.0","id":1,"method":"storage.designate","params":{"subject":""}}`},
		{mode: DaemonModeHook, line: `{"jsonrpc":"2.0","id":2,"method":"storage.designate","params":{},"ur_confirmed":true}`},
		{mode: DaemonModeMcp, line: `{"jsonrpc":"2.0","id":3,"method":"storage.designate","params":{},"ur_confirmed":true}`},
	} {
		response := dispatchTest(daemon, c.mode, c.line)
		if response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
			t.Errorf("%s: %+v", c.mode, response)
		}
	}
	if ran != 0 {
		t.Fatalf("a refused storage.designate reached its handler %d times", ran)
	}
}

// What storage.designate answers before anything is signed, as a refusal or the rpc's error.
func TestDaemonStorageDesignateRefusesBeforeSigning(t *testing.T) {
	net := newTestConfigNet(t)
	member, memberDevice := net.consentedMember("a member")
	_ = member
	readOnly := net.device("read only daemon", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))

	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, net.owner.sidecarId)
	method := DaemonStorageDesignateMethods(newDispatchTestDaemon(t))[0]
	refusal := func(name string, params *DaemonStorageDesignateParams, message string) {
		t.Helper()
		reply, err := callDaemonStorage(t, method, sidecar, params, true)
		if err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused || reply.Refusal.Message != message || reply.Storage != nil {
			t.Errorf("%s: %+v %v", name, reply, err)
		}
	}

	// where the store is first: not known, then hosted, a compute plan's, which api names pro, and a Team's
	refusal("tier not known", &DaemonStorageDesignateParams{}, indexerStoreRefusedTierOpen)
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	refusal("compute plan", &DaemonStorageDesignateParams{}, indexerStoreRefusedTier)
	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	refusal("team", &DaemonStorageDesignateParams{}, indexerStoreRefusedTier)
	// Pro without a compute plan keeps its own storage, as Community does, so only what comes next refuses
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro", Limits: map[string]int64{storageLimitsHostedKey: 0}})
	refusal("local pro, no verified state", &DaemonStorageDesignateParams{}, indexerStoreRefusedState)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	refusal("no verified state", &DaemonStorageDesignateParams{}, indexerStoreRefusedState)

	// the act itself refuses an origin no person confirmed, whatever reached it
	if _, err := callDaemonStorage(t, method, sidecar, &DaemonStorageDesignateParams{}, false); !errors.Is(err, ErrSidecarActRefused) {
		t.Errorf("an unconfirmed designation: %v", err)
	}
	for _, params := range []string{`{"subject":"not an id"}`, `{"enclave":"not an id"}`, `{"subject":"` + readOnly.sidecarId.String() + `","enclave":"` + NewId().String() + `"}`, `{"store":true}`} {
		if _, err := method.Handler(context.Background(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: []byte(params), Sidecar: sidecar, Confirmed: true}); !errors.Is(err, errDaemonStorageParams) {
			t.Errorf("params %s: %v", params, err)
		}
	}

	// with the network's verified state: the readers' rules and the signer's, from an Owner's device alone
	authority := &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()}
	sidecar.InstallAuthority(authority)
	refusal("a read_only subject", &DaemonStorageDesignateParams{Subject: readOnly.sidecarId.String()}, indexerStoreRefusedServes)
	refusal("an unknown subject", &DaemonStorageDesignateParams{Subject: NewId().String()}, indexerStoreRefusedSubject)
	refusal("an enclave with no incarnation", &DaemonStorageDesignateParams{Enclave: NewId().String()}, indexerStoreRefusedEnclave)
	memberSidecar := newTestStorageSidecar(t, instance, memberDevice.sidecarId)
	memberSidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	memberSidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()})
	if err := memberSidecar.DesignateStoreIndexer(context.Background(), &DaemonStorageDesignateParams{}, SidecarActConfirmed); !storageRefusalIs(err, indexerStoreRefusedOwner) {
		t.Errorf("a member's device: %v", err)
	}

	// an app's or a browser's role never names itself
	err := sidecar.DesignateIndexerSidecar(context.Background(), &IndexerDesignation{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, appHost: true}, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrIndexerStoreRefused) || !strings.Contains(err.Error(), indexerStoreRefusedAppHost) {
		t.Errorf("an app host naming itself: %v", err)
	}
	// nor does any act run from MCP or a hook
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		err := sidecar.DesignateIndexerSidecar(context.Background(), &IndexerDesignation{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}, origin, nil)
		if !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %v: %v", origin, err)
		}
	}
}

// This device isn't made the network's store while it's paired with a device that has one of its own, nor while api lists
// another such device that the person wasn't shown: the refusal tells the caller which, and nothing is signed. A device
// alone is asked nothing more, nor is one of a hosted network.
func TestDaemonStorageDesignateRefusesBesideOtherStores(t *testing.T) {
	net := newTestConfigNet(t)
	paired := net.device("a paired laptop", net.ownerMemberId)
	live := NewId()
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, net.owner.sidecarId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	authority := &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()}
	sidecar.InstallAuthority(authority)
	listeners, failure := &SocketListeners{Listeners: []*SocketListenerInfo{
		// this device's own, and a device that holds no store of its own
		{SidecarId: net.owner.sidecarId, AppMode: SocketStoreAppModeIsland, Serving: true},
		{SidecarId: NewId(), AppMode: SocketStoreAppModeNetwork, Serving: true},
	}}, error(nil)
	sidecar.setStorageJoinList(func(ctx context.Context) (*SocketListeners, error) { return listeners, failure })
	// where the others' files can come along, none of them stands in the way (storage_join_page.go)
	listeners.Listeners = append(listeners.Listeners, &SocketListenerInfo{SidecarId: live, AppMode: SocketStoreAppModeIsland})
	if sidecar.StorageMigrations().bringsIslands() {
		if err := sidecar.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}, SidecarActConfirmed, nil); errors.Is(err, ErrIndexerStoreRefused) {
			t.Errorf("a live store whose files can come along: %v", err)
		}
	} else {
		t.Error("this device brings no island along")
	}
	listeners.Listeners = listeners.Listeners[:2]
	installTestStorageNoMerge(t, sidecar)
	designate := func(shown ...Id) error {
		return sidecar.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, BesideIds: shown}, SidecarActConfirmed, nil)
	}
	refused := func(when string, reason string, shown []Id, ids ...Id) {
		t.Helper()
		var elsewhere *IndexerStoreElsewhereError
		err := designate(shown...)
		if !errors.As(err, &elsewhere) || !errors.Is(err, ErrIndexerStoreRefused) || len(elsewhere.Stores) != len(ids) {
			t.Fatalf("%s: %v", when, err)
		}
		for _, id := range ids {
			if !slices.ContainsFunc(elsewhere.Stores, func(store *StoreElsewhere) bool {
				return store.SidecarId == id && store.Paired == (id == paired.sidecarId)
			}) {
				t.Errorf("%s: a device isn't named", when)
			}
			if strings.Contains(err.Error(), id.String()) {
				t.Errorf("%s: the refusal's text names an id", when)
			}
		}
		if err := sidecar.DesignateStoreIndexer(t.Context(), &DaemonStorageDesignateParams{}, SidecarActConfirmed); !storageRefusalIs(err, reason) {
			t.Errorf("%s, by storage.designate: %v", when, err)
		}
	}
	allowed := func(when string, shown ...Id) {
		t.Helper()
		var elsewhere *IndexerStoreElsewhereError
		if err := designate(shown...); errors.As(err, &elsewhere) {
			t.Errorf("%s: %v", when, err)
		}
	}

	allowed("a device alone")
	listeners.Listeners = append(listeners.Listeners, &SocketListenerInfo{SidecarId: live, AppMode: SocketStoreAppModeIsland})
	// storage.designate asked the person nothing, and says where they are asked
	refused("a live store", indexerStoreRefusedUnasked, nil, live)
	refused("a live store, and another that was shown", indexerStoreRefusedUnasked, []Id{NewId()}, live)
	allowed("a live store that was shown", live)
	net.admitDevice(net.owner, paired, configCapabilityPaired)
	authority.setState(net.log.State())
	refused("a live store and a pair", indexerStoreRefusedPaired, nil, live, paired.sidecarId)
	refused("a pair that was shown", indexerStoreRefusedPaired, []Id{live, paired.sidecarId}, paired.sidecarId)
	failure = errors.New("api doesn't answer")
	listeners = nil
	refused("a pair alone, with no list", indexerStoreRefusedPaired, nil, paired.sidecarId)

	// the pair ended here, and the other device still listens for it
	listeners, failure = &SocketListeners{Listeners: []*SocketListenerInfo{{SidecarId: paired.sidecarId, AppMode: SocketStoreAppModeIsland}}}, nil
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	authority.setState(net.log.State())
	if stores := sidecar.StoresElsewhere(t.Context()); len(stores) != 1 || stores[0].SidecarId != paired.sidecarId || stores[0].Paired {
		t.Errorf("a device that is paired no more is listed as %+v", stores)
	}
	allowed("a device that is paired no more and was shown", paired.sidecarId)

	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	if stores := sidecar.StoresElsewhere(t.Context()); len(stores) != 0 {
		t.Errorf("a hosted network's device asks about %d stores", len(stores))
	}
}

// An engine that brings what one store holds into another, in the place of sidecar's own.
func installTestStorageMerge(t *testing.T, sidecar *Sidecar) {
	t.Helper()
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store: newTestMemoryStore(),
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			return nil, ErrStorageStoreUnreachable
		},
		MergeAccess: func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationMergeAccess, error) {
			return nil, ErrStorageStoreUnreachable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	installDaemonStorageMigrateEngine(t, sidecar, engine)
}

// While nothing brings a device's files into another one's store, a device names no other one the network's store: an app
// isn't offered it, and storage.designate and the mail setup refuse it before anything is signed, with the reason. Itself
// it may name. With an engine that brings the files over, all of it goes on as before (owner decision 1473).
func TestDaemonStorageDesignateNamesNoOtherDevice(t *testing.T) {
	net := newTestConfigNet(t)
	other := net.device("the network's NAS", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, net.owner.sidecarId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	authority := &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()}
	sidecar.InstallAuthority(authority)
	sidecar.setStorageJoinList(func(ctx context.Context) (*SocketListeners, error) { return &SocketListeners{}, nil })
	installTestStorageNoMerge(t, sidecar)
	refused := func(when string, params *DaemonStorageDesignateParams, want bool) {
		t.Helper()
		if err := sidecar.DesignateStoreIndexer(t.Context(), params, SidecarActConfirmed); storageRefusalIs(err, indexerStoreRefusedElsewhere) != want {
			t.Errorf("%s: %v", when, err)
		}
	}
	nas := &DaemonStorageDesignateParams{Subject: other.sidecarId.String()}
	refused("another device", nas, true)
	refused("this device by its id", &DaemonStorageDesignateParams{Subject: net.owner.sidecarId.String()}, false)
	refused("this device", &DaemonStorageDesignateParams{}, false)
	if sidecar.CanSetUpMailStore() {
		t.Error("the mail setup is offered")
	}
	if err := sidecar.DesignateMailStoreReceiver(t.Context(), other.sidecarId, SidecarActConfirmed, nil); !errors.Is(err, ErrMailRemoteRefused) {
		t.Errorf("the mail setup's act: %v", err)
	}

	installTestStorageMerge(t, sidecar)
	refused("another device, whose store takes the files", nas, false)
	if !sidecar.CanSetUpMailStore() {
		t.Error("the mail setup isn't offered to the Owner of an island whose files can move")
	}

	// the one that holds the network's store already may be confirmed by any engine
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(other))
	authority.setState(net.log.State())
	installTestStorageNoMerge(t, sidecar)
	refused("the device that holds the store", nas, false)
}

// An engine that brings nothing from one store into another, in the place of sidecar's own.
func installTestStorageNoMerge(t *testing.T, sidecar *Sidecar) {
	t.Helper()
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store: newTestMemoryStore(),
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			return nil, ErrStorageStoreUnreachable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	installDaemonStorageMigrateEngine(t, sidecar, engine)
}

// Whether err is storage.designate's refusal with message.
func storageRefusalIs(err error, message string) bool {
	var refusal *StorageRefusalError
	return errors.As(err, &refusal) && refusal.Code == StorageRefusalRefused && refusal.Message == message
}

// The signer's checks on the test network (CheckStoreDesignation): what the readers refuse, refused before signing,
// and the move rule, the readers' first-designated-holds made the signer's: a second store indexer is a migration's.
func TestDaemonStorageDesignateSignerChecks(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("store")
	_, memberDevice := net.consentedMember("member")
	daemon := net.device("a daemon", net.ownerMemberId)
	net.admitDevice(net.owner, daemon, 0)
	other := net.device("another daemon", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	readOnly := net.device("read only", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	paired := net.admitPaired("paired daemon")
	network := protocol.IndexerScope_INDEXER_SCOPE_NETWORK

	check := func(name string, signer testConfigDevice, designation *IndexerDesignation, wantId Id, reason string) {
		t.Helper()
		subjectId, err := CheckStoreDesignation(net.log.State(), signer.sidecarId, designation, net.timeMs)
		switch {
		case reason == "" && (err != nil || subjectId != wantId):
			t.Errorf("%s: %v, %v", name, subjectId, err)
		case reason != "" && (!errors.Is(err, ErrIndexerStoreRefused) || !strings.HasSuffix(err.Error(), reason)):
			t.Errorf("%s: %v", name, err)
		}
	}
	check("a daemon", net.owner, &IndexerDesignation{SidecarId: daemon.sidecarId, Scope: network, Store: true}, daemon.sidecarId, "")
	check("the signer itself", net.owner, &IndexerDesignation{Scope: network, Store: true}, net.owner.sidecarId, "")
	check("member scope", net.owner, &IndexerDesignation{SidecarId: daemon.sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_MEMBER, Store: true}, Id{}, indexerStoreRefusedScope)
	check("an admin", admin, &IndexerDesignation{SidecarId: daemon.sidecarId, Scope: network, Store: true}, Id{}, indexerStoreRefusedOwner)
	check("a member's device", memberDevice, &IndexerDesignation{SidecarId: daemon.sidecarId, Scope: network, Store: true}, Id{}, indexerStoreRefusedOwner)
	check("an unknown subject", net.owner, &IndexerDesignation{SidecarId: NewId(), Scope: network, Store: true}, Id{}, indexerStoreRefusedSubject)
	check("read_only", net.owner, &IndexerDesignation{SidecarId: readOnly.sidecarId, Scope: network, Store: true}, Id{}, indexerStoreRefusedServes)
	pairedStore := &IndexerDesignation{SidecarId: paired.sidecarId, Scope: network, Store: true}
	check("the signer's paired daemon", net.owner, pairedStore, paired.sidecarId, "")
	check("another Owner device's paired daemon", other, pairedStore, Id{}, indexerStoreRefusedPair)
	check("a subject and an enclave", net.owner, &IndexerDesignation{SidecarId: daemon.sidecarId, EnclaveId: &daemon.sidecarId, Scope: network, Store: true}, Id{}, indexerStoreRefusedBoth)
	if _, err := CheckStoreDesignation(nil, net.owner.sidecarId, &IndexerDesignation{Scope: network, Store: true}, net.timeMs); !errors.Is(err, ErrIndexerStoreRefused) {
		t.Errorf("no state: %v", err)
	}

	// The paired daemon's store designation stands. A separate service designation is still refused.
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(paired, network, false), ErrConfigRule)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(paired))
	check("the store indexer again", net.owner, pairedStore, paired.sidecarId, "")
	check("a second store indexer", net.owner, &IndexerDesignation{SidecarId: other.sidecarId, Scope: network, Store: true}, Id{}, indexerStoreRefusedMove)
	// the paired one holds nothing until it joins, so the device that named it may keep the store itself
	check("the signer in the paired one's place", net.owner, &IndexerDesignation{Scope: network, Store: true}, net.owner.sidecarId, "")
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(readOnly), ErrConfigRule)
}

// The first store indexer takes the naming device's island over by its own hand (storage_give_island.go), which only an
// Owner's own device may. A member's device or a tagged server would leave the store waiting for good.
func TestTheFirstStoreIndexerNamedIsAnOwnersOwnDevice(t *testing.T) {
	net := newTestConfigNet(t)
	_, memberDevice := net.consentedMember("a member")
	tagId := testConfigId("tag server")
	net.withTagOwner(tagId, net.ownerMemberId)
	server := net.device("a tagged server", Id{})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(server, []Id{tagId}, false, net.timeMs+60*60*1000, 0))
	daemon := net.device("a daemon", net.ownerMemberId)
	net.admitDevice(net.owner, daemon, 0)
	designate := func(subject testConfigDevice) error {
		_, err := CheckStoreDesignation(net.log.State(), net.owner.sidecarId, &IndexerDesignation{
			SidecarId: subject.sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true,
		}, net.timeMs)
		return err
	}
	for name, subject := range map[string]testConfigDevice{"a member's device": memberDevice, "a tagged server": server} {
		if err := designate(subject); !errors.Is(err, ErrIndexerStoreRefused) || !strings.HasSuffix(err.Error(), indexerStoreRefusedTaker) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := designate(daemon); err != nil {
		t.Errorf("the Owner's own daemon: %v", err)
	}
}

// The indexer enclave as the subject: its one standing incarnation, which holds the store only with bit 4; an agents'
// enclave never.
func TestDaemonStorageDesignateEnclaveSubjects(t *testing.T) {
	net := newTestEnclaveNet(t)
	network := protocol.IndexerScope_INDEXER_SCOPE_NETWORK
	plainId, diskId := testConfigId("indexer enclave without a disk"), testConfigId("indexer enclave with a disk")
	plain := net.incarnation("plain incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(plain, plainId))
	disk := net.incarnation("disk incarnation")
	admit := net.indexerEnclaveAdmission(disk, diskId)
	admit.Capabilities = configCapabilityPersistentDisk
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	agents := net.incarnation("agents incarnation")
	agentsAdmit := net.enclaveAdmission(agents, net.member, testConfigId("agents enclave"))
	agentsAdmit.Capabilities |= configCapabilityPersistentDisk
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, agentsAdmit)

	state := net.log.State()
	if _, err := CheckStoreDesignation(state, net.owner.sidecarId, &IndexerDesignation{EnclaveId: &plainId, Scope: network, Store: true}, net.timeMs); !errors.Is(err, ErrIndexerStoreRefused) ||
		!strings.HasSuffix(err.Error(), indexerStoreRefusedDisk) {
		t.Errorf("no disk: %v", err)
	}
	if subjectId, err := CheckStoreDesignation(state, net.owner.sidecarId, &IndexerDesignation{EnclaveId: &diskId, Scope: network, Store: true}, net.timeMs); err != nil || subjectId != disk.sidecarId {
		t.Errorf("a disk: %v, %v", subjectId, err)
	}
	// the readers know such a holder, but no device signs a new one but in a move of the storage: an enclave administers no
	// folder, so it pulls none
	instance, _, _ := enrolledInstance(t)
	owner := newTestStorageSidecar(t, instance, net.owner.sidecarId)
	owner.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	owner.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: state})
	if err := owner.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{EnclaveId: &diskId, Scope: network, Store: true}, SidecarActConfirmed, nil); !errors.Is(err, ErrIndexerStoreRefused) ||
		!strings.HasSuffix(err.Error(), indexerStoreRefusedEnclaveMove) {
		t.Errorf("a disk, signed: %v", err)
	}
	if _, err := CheckStoreDesignation(state, net.owner.sidecarId, &IndexerDesignation{SidecarId: agents.sidecarId, Scope: network, Store: true}, net.timeMs); !errors.Is(err, ErrIndexerStoreRefused) ||
		!strings.HasSuffix(err.Error(), indexerStoreRefusedServes) {
		t.Errorf("an agents' enclave: %v", err)
	}
	// a second standing incarnation of the same enclave leaves none to name
	second := net.incarnation("second disk incarnation")
	secondAdmit := net.indexerEnclaveAdmission(second, diskId)
	secondAdmit.Capabilities = configCapabilityPersistentDisk
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, secondAdmit)
	if _, err := CheckStoreDesignation(net.log.State(), net.owner.sidecarId, &IndexerDesignation{EnclaveId: &diskId, Scope: network, Store: true}, net.timeMs); !errors.Is(err, ErrIndexerStoreRefused) ||
		!strings.HasSuffix(err.Error(), indexerStoreRefusedEnclave) {
		t.Errorf("two incarnations: %v", err)
	}
}

// While a device is the store indexer another may be named, only an Owner's own consented device: it takes the store
// over by its own hand. Never a member's, an unconsented one of the Owner's, or a paired one.
func TestStoreDesignationMovesToAnOwnersOwnDeviceAlone(t *testing.T) {
	net := newTestConfigNet(t)
	_, memberDevice := net.consentedMember("a member")
	holder, next := net.device("holder", net.ownerMemberId), net.device("next holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.admitDevice(net.owner, next, 0)
	otherOwner := testConfigId("another owner")
	net.admitMember(net.owner, otherOwner, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes(), otherOwner.Bytes()},
	})
	unconsented := net.device("another owner's unconsented device", otherOwner)
	net.admitDevice(net.owner, unconsented, 0)
	paired := net.admitPaired("paired daemon")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	designate := func(subject testConfigDevice) error {
		subjectId, err := CheckStoreDesignation(net.log.State(), net.owner.sidecarId, &IndexerDesignation{
			SidecarId: subject.sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true,
		}, net.timeMs)
		if err == nil && subjectId != subject.sidecarId {
			t.Errorf("the subject %v, not %v", subjectId, subject.sidecarId)
		}
		return err
	}
	if err := designate(next); err != nil {
		t.Errorf("an Owner's own device: %v", err)
	}
	if err := designate(holder); err != nil {
		t.Errorf("the holder again: %v", err)
	}
	for name, refused := range map[string]struct {
		subject testConfigDevice
		reason  string
	}{
		"a member's device":     {subject: memberDevice, reason: indexerStoreRefusedMover},
		"an unconsented device": {subject: unconsented, reason: indexerStoreRefusedMover},
		"a paired device":       {subject: paired, reason: indexerStoreRefusedMove},
	} {
		if err := designate(refused.subject); !errors.Is(err, ErrIndexerStoreRefused) || !strings.HasSuffix(err.Error(), refused.reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An Owner's device of a network whose store holder holds, and what hears its statements.
func newStoreDesignationTest(t *testing.T) (*Sidecar, *testDeltaApi, testConfigDevice, testConfigDevice) {
	t.Helper()
	log := newStoreDesignationLogTest(t)
	return log.sidecar, log.deltaApi, log.holder, log.next
}

// A network's log, which each test moves on by hand, and the device under test that names holders in it.
type storeDesignationLogTest struct {
	net                  *testConfigNet
	sidecar              *Sidecar
	deltaApi             *testDeltaApi
	authority            *storageJoinTestAuthority
	signer, holder, next testConfigDevice
}

// newStoreDesignationTest with the network's log.
func newStoreDesignationLogTest(t *testing.T) *storeDesignationLogTest {
	t.Helper()
	return newStoreDesignationLogTestAfter(t, nil)
}

// newStoreDesignationLogTest whose log takes what before posts ahead of the holder's designation, nil for nothing: no
// device pairs once a store designation stands.
func newStoreDesignationLogTestAfter(t *testing.T, before func(net *testConfigNet)) *storeDesignationLogTest {
	t.Helper()
	sidecar, actAuthority, deltaApi := newActTestSidecar(t)
	t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(1)}))
	// the store in use stays api's, which hears the statements here
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	sidecar.RefreshCurrentStore()
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	net := newTestConfigNet(t)
	signer := net.device("the person's desktop", net.ownerMemberId)
	signer.sidecarId = sidecar.currentIdentity().SidecarId
	holder, next := net.device("holder", net.ownerMemberId), net.device("next holder", net.ownerMemberId)
	for _, device := range []testConfigDevice{signer, holder, next} {
		net.admitDevice(net.owner, device, 0)
	}
	if before != nil {
		before(net)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	authority := &storageJoinTestAuthority{testActAuthority: actAuthority, state: net.log.State()}
	t.Cleanup(sidecar.InstallAuthority(authority))
	return &storeDesignationLogTest{
		net: net, sidecar: sidecar, deltaApi: deltaApi, authority: authority, signer: signer, holder: holder, next: next,
	}
}

// Gives the device under test the engine that brings one store's files into another, as every program that moves storage has
// it: with no store standing, as while the holder is suspended, a program without it names no device but itself
// (DesignateStoreHolder).
func (self *storeDesignationLogTest) bringsFiles(t *testing.T) {
	t.Helper()
	networkId := self.sidecar.currentIdentity().NetworkId
	self.sidecar.instance, _ = newIdentityTestSecrets(t, networkId)
	func() {
		self.sidecar.stateLock.Lock()
		defer self.sidecar.stateLock.Unlock()
		self.sidecar.networkId = &networkId
	}()
	installTestStorageMerge(t, self.sidecar)
}

// Has the device under test see the log as it stands now, and sign at that position.
func (self *storeDesignationLogTest) follow() {
	state := self.net.log.State()
	self.authority.setState(state)
	signs := self.authority.testActAuthority
	signs.stateLock.Lock()
	defer signs.stateLock.Unlock()
	signs.pin = state.Pin()
}

// The store indexer the log names now, after the designation the device under test filed as its post at index lands.
func (self *storeDesignationLogTest) land(t *testing.T, index int) (*protocol.IndexerSet, Id) {
	t.Helper()
	signed, set := &bridge.Signed{}, &protocol.IndexerSet{}
	if err := errors.Join(proto.Unmarshal(self.deltaApi.postsSoFar()[index], signed), proto.Unmarshal(signed.GetBody(), set)); err != nil {
		t.Fatal(err)
	}
	set.Header = self.net.header()
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	indexer, _ := self.net.log.State().StoreIndexer()
	return set, indexer.SidecarId
}

// Two of the person's devices that each named a holder at once leave two store designations, of which the earliest holds,
// and a holder that was suspended as another was named leaves its own. The next naming ends every one of them, in an order
// that has none of them hold the store on the way: left standing, an older word would hold the store once those before it
// end, at a device that never had it.
func TestStoreDesignationEndsEveryOtherOne(t *testing.T) {
	for _, again := range []bool{false, true} {
		log := newStoreDesignationLogTest(t)
		net := log.net
		last := net.device("last holder", net.ownerMemberId)
		net.admitDevice(net.owner, last, 0)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(log.next))
		log.follow()
		subject := last
		if again {
			subject = log.holder
		}
		if err := log.sidecar.DesignateStoreHolder(t.Context(), &subject.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		posts := len(log.deltaApi.postsSoFar())
		for index := range posts {
			set, holds := log.land(t, index)
			if holds == log.next.sidecarId || index+1 < posts && holds != log.holder.sidecarId || index+1 == posts && holds != subject.sidecarId {
				t.Errorf("the holder again %t: after %+v the store is %s's", again, set, holds)
			}
		}
		if others := net.log.State().otherStoreDesignations(subject.sidecarId); len(others) != 0 {
			t.Errorf("the holder again %t: %d other store designations stand", again, len(others))
		}
	}

	// the holder suspended as another is named does not hold the store again once the suspension ends
	log := newStoreDesignationLogTest(t)
	// with no holder that stands, a device names another one only where what the devices saved is brought over
	log.bringsFiles(t)
	net := log.net
	suspendId := aclTestSuspendId("the holder")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: log.holder.sidecarId.Bytes(), SuspendId: suspendId})
	log.follow()
	if err := log.sidecar.DesignateStoreHolder(t.Context(), &log.next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	for index := range log.deltaApi.postsSoFar() {
		log.land(t, index)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: log.holder.sidecarId.Bytes(), SuspendId: suspendId})
	if indexer, _ := net.log.State().StoreIndexer(); indexer.SidecarId != log.next.sidecarId {
		t.Errorf("once the suspension ended the store is %s's", indexer.SidecarId)
	}
}

// The holder's designation for its services is refused while another store designation stands: signed again it would be
// the newer of the two, and the store the other's.
func TestStoreHoldersServicesWaitForOneHolder(t *testing.T) {
	log := newStoreDesignationLogTest(t)
	net := log.net
	network, mail := protocol.IndexerScope_INDEXER_SCOPE_NETWORK, protocol.IndexerService_INDEXER_SERVICE_MAIL
	add := func() error {
		return log.sidecar.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{
			SidecarId: log.holder.sidecarId, Scope: network, Services: []protocol.IndexerService{mail},
		}, SidecarActConfirmed, nil)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(log.next))
	log.follow()
	if err := add(); !errors.Is(err, ErrIndexerStoreRefused) || !strings.HasSuffix(err.Error(), indexerStoreRefusedSeveral) || len(log.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("beside another store designation: %v after %d posts", err, len(log.deltaApi.postsSoFar()))
	}
	retire := net.storeIndexerSet(log.next)
	retire.Store, retire.Retire = false, true
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire)
	log.follow()
	if err := add(); err != nil || len(log.deltaApi.postsSoFar()) != 1 {
		t.Errorf("alone: %v after %d posts", err, len(log.deltaApi.postsSoFar()))
	}
}

// The end of the older holder's designation, left over by a stop or a lost answer, ends no newer naming of that device: it
// would leave the network no store, also where that device is suspended as the end is posted, once it serves again. With no
// newer naming it goes to the log as signed.
func TestStoreDesignationsLateEndEndsNoNewerNaming(t *testing.T) {
	for _, each := range []struct{ newer, suspended bool }{{}, {newer: true}, {newer: true, suspended: true}} {
		newer := each.newer
		log := newStoreDesignationLogTest(t)
		log.follow()
		log.deltaApi.answersNext("ok", "lost")
		if err := log.sidecar.DesignateStoreHolder(t.Context(), &log.next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		if _, holds := log.land(t, 0); holds != log.holder.sidecarId {
			t.Fatalf("between the two the store is %s's", holds)
		}
		if newer {
			// from another device of the person's, which ends the naming it saw
			retire := log.net.storeIndexerSet(log.next)
			retire.Store, retire.Retire = false, true
			log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire)
			log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.net.storeIndexerSet(log.holder))
		}
		if each.suspended {
			log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
				Header: log.net.header(), Subject: log.holder.sidecarId.Bytes(), SuspendId: aclTestSuspendId("the holder"),
			})
		}
		log.follow()
		if err := log.sidecar.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		posts, want := len(log.deltaApi.postsSoFar()), 3
		if newer {
			want = 2
		}
		if pendings, err := log.sidecar.pendingStatements(); err != nil || len(pendings) != 0 || posts != want {
			t.Errorf("%+v: %d posts, not %d, and %d wait, %v", each, posts, want, len(pendings), err)
		}
	}
}

// Has the network take set, signed by the Owner's first device, and the device under test follow it.
func (self *storeDesignationLogTest) take(set *protocol.IndexerSet) {
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	self.follow()
}

// The end of device's store designation.
func (self *storeDesignationLogTest) endOf(device testConfigDevice) *protocol.IndexerSet {
	set := self.net.storeIndexerSet(device)
	set.Store, set.Retire = false, true
	return set
}

// storageJoinTestAuthority whose log took this device's own statement at an entry.
type storeNamingLandedAuthority struct {
	*storageJoinTestAuthority
	landedAt uint64
}

// Where the statement landed, false for one that did not.
func (self *storeNamingLandedAuthority) StatementPosition([]byte) (uint64, bool) {
	return self.landedAt, self.landedAt != 0
}

// Remembers every statement.
func (self *storeNamingLandedAuthority) RemembersStatementsSince(time.Time) bool {
	return true
}

// A naming whose answer was lost landed all the same, and its time ended with the end of the holder's own designation
// unsent: the storage stays with the holder, which the person reads. Where that end landed too, the naming took effect.
func TestStoreDesignationThatLandedAloneIsToldToHaveMovedNothing(t *testing.T) {
	for _, ended := range []bool{false, true} {
		log := newStoreDesignationLogTest(t)
		log.follow()
		log.deltaApi.answersNext("lost")
		if err := log.sidecar.DesignateStoreHolder(t.Context(), &log.next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		log.sidecar.clock.(*identityTestClock).advance(log.sidecar.settings.StatementTimeout + time.Hour)
		if err := log.sidecar.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		if pendings, err := log.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
			t.Fatalf("%d statements wait past their time: %v", len(pendings), err)
		}
		log.take(log.net.storeIndexerSet(log.next))
		landedAt := log.net.n
		if ended {
			log.take(log.endOf(log.holder))
		}
		log.sidecar.settleOwnProposals(&storeNamingLandedAuthority{storageJoinTestAuthority: log.authority, landedAt: landedAt}, nil, true)
		item, standing := ownProposalStanding(t, log.sidecar)
		outcome, text := SidecarProposalLapsed, "before the network took all of it. The storage stays where the network has it."
		if ended {
			outcome, text = SidecarProposalEffective, "took effect"
		}
		if standing.Outcome != outcome || !strings.Contains(standing.Text, text) || item.SidecarId == nil || *item.SidecarId != log.next.sidecarId {
			t.Errorf("the holder's end landed %t: %+v %+v", ended, item, standing)
		}
	}
}

// The naming landed, and the end of the holder's designation, which its act signed after it, was refused at a later post:
// the storage stays with the holder, and the person who was told of no error is told. Not where the holder's designation
// ended by another signature.
func TestStoreDesignationWhoseSecondHalfIsRefusedIsTold(t *testing.T) {
	for _, ended := range []bool{false, true} {
		log := newStoreDesignationLogTest(t)
		log.follow()
		log.deltaApi.answersNext("ok", "lost", "refused")
		if err := log.sidecar.DesignateStoreHolder(t.Context(), &log.next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		log.take(log.net.storeIndexerSet(log.next))
		if ended {
			log.take(log.endOf(log.holder))
		}
		if err := log.sidecar.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		if posts := log.deltaApi.postsSoFar(); len(posts) != 3 {
			t.Fatalf("%d posts", len(posts))
		}
		if ended {
			if items := testPendingOfKind(t, log.sidecar, SidecarApprovalProposal); len(items) != 0 {
				t.Errorf("told of a storage that moved: %+v", items[0].Proposal)
			}
			continue
		}
		item, standing := ownProposalStanding(t, log.sidecar)
		if standing.Outcome != SidecarProposalRefused || item.SidecarId == nil || *item.SidecarId != log.holder.sidecarId ||
			!strings.Contains(standing.Text, "The move of the network's storage away from") || !strings.Contains(standing.Text, "The storage stays there.") {
			t.Errorf("the second half refused is told as %+v %+v", item, standing)
		}
		// another device ends the holder's designation after all
		log.take(log.endOf(log.holder))
		if _, standing := ownProposalStanding(t, log.sidecar); !strings.Contains(standing.Text, "It was done all the same") {
			t.Errorf("once the storage moved: %q", standing.Text)
		}
	}
}

// A naming of the store that waits for the log goes there before a removal names this device: while it cannot, the
// removal signs none of its own and is tried again, for the one that waits may be a person's newer word, or its own.
func TestStoreRemovalSendsTheNamingThatWaitsFirst(t *testing.T) {
	sidecar, deltaApi, _, next := newStoreDesignationTest(t)
	deltaApi.answersNext("lost", "lost")
	if err := sidecar.DesignateStoreHolder(t.Context(), &next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	selfId := sidecar.currentIdentity().SidecarId
	keeps := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &selfId}
	_, err := sidecar.nameStoreRemoval(t.Context(), keeps, StorageRemovalNaming{}, func([]byte) error {
		t.Error("the removal signs a naming while another waits")
		return nil
	})
	posts := deltaApi.postsSoFar()
	if !errors.Is(err, errStorageMigrateRetryPending) || len(posts) != 2 || !bytes.Equal(posts[0], posts[1]) {
		t.Fatalf("a removal behind a naming that waits: %v after %d posts", err, len(posts))
	}
}

// A naming that the log refuses takes along what its act signed after it, the end of the holder's designation: alone, that
// one would leave the network no store. A later refusal, of a naming its act said would go again, is told to the person.
func TestStoreDesignationThatIsRefusedLeavesTheStoreWhereItIs(t *testing.T) {
	for _, later := range []bool{false, true} {
		sidecar, deltaApi, _, next := newStoreDesignationTest(t)
		answers := []string{"refused"}
		if later {
			answers = []string{"lost", "refused"}
		}
		deltaApi.answersNext(answers...)
		refused := sidecar.DesignateStoreHolder(t.Context(), &next.sidecarId, nil, SidecarActConfirmed, nil)
		if (refused == nil) != later {
			t.Fatalf("a naming, its refusal later %t: %v", later, refused)
		}
		if !later {
			// in words of the person's own, on every surface: not as a fault, nor in the log's
			reply := daemonStorageRefusal(refused)
			if !errors.Is(refused, ErrSidecarActRefused) || reply == nil || reply.Refusal.Code != StorageRefusalRefused || reply.Refusal.Message != storageRefusedNaming {
				t.Errorf("a naming the log refuses is answered as %v", refused)
			}
		}
		for range 2 {
			if err := sidecar.PostPendingStatements(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		pendings, err := sidecar.pendingStatements()
		if posts := deltaApi.postsSoFar(); err != nil || len(pendings) != 0 || len(posts) != len(answers) {
			t.Errorf("refused later %t: %d statements posted, not %d, and %d wait, %v", later, len(posts), len(answers), len(pendings), err)
		}
		if !later {
			if items := testPendingOfKind(t, sidecar, SidecarApprovalProposal); len(items) != 0 {
				t.Errorf("a refusal the act itself answered is told again: %+v", items)
			}
			continue
		}
		item, standing := ownProposalStanding(t, sidecar)
		if standing.Outcome != SidecarProposalRefused || item.SidecarId == nil || *item.SidecarId != next.sidecarId ||
			!strings.Contains(standing.Text, "as the holder of the network's storage") || !strings.Contains(standing.Text, "stays where") {
			t.Errorf("a naming refused later is told as %+v %+v", item, standing)
		}
	}
}

// A naming that finds the store's holder off is not kept waiting for it. The person is told that the device does not answer,
// and not that it took no change.
func TestStoreDesignationWithTheHolderOffSaysSo(t *testing.T) {
	sidecar, deltaApi, _, next := newStoreDesignationTest(t)
	deltaApi.answersNext("away")
	refused := sidecar.DesignateStoreHolder(t.Context(), &next.sidecarId, nil, SidecarActConfirmed, nil)
	reply := daemonStorageRefusal(refused)
	if _, away := EvsHolderOfflineOf(refused); !away || !errors.Is(refused, ErrSidecarActRefused) || reply == nil ||
		reply.Refusal.Code != StorageRefusalRefused || reply.Refusal.Message != storageRemovalRefusedAway {
		t.Errorf("a naming that finds the holder off is answered as %v", refused)
	}
	if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 || len(deltaApi.postsSoFar()) != 1 {
		t.Errorf("%d statements posted, not 1, and %d wait, %v", len(deltaApi.postsSoFar()), len(pendings), err)
	}
}

// A person's newer naming of a store indexer is the last one the log hears: an older one that waits for the log, with the
// rest of its act, goes unsent. A removal's own naming, whose nonce its record takes before any post, drops none.
func TestStoreDesignationIsTheLastTheLogHears(t *testing.T) {
	for _, removal := range []bool{false, true} {
		sidecar, deltaApi, holder, next := newStoreDesignationTest(t)
		waiting := func(want int) {
			t.Helper()
			if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != want {
				t.Fatalf("%d statements wait, not %d, %v", len(pendings), want, err)
			}
		}

		deltaApi.answersNext("lost")
		if err := sidecar.DesignateStoreHolder(t.Context(), &next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
			t.Fatalf("a naming the log did not answer is no error, for it is signed: %v", err)
		}
		waiting(2)

		var signed []byte
		newer := &IndexerDesignation{SidecarId: holder.sidecarId}
		if removal {
			refused := errors.New("the record is not kept")
			newer.signs = func([]byte) error { return refused }
			if err := sidecar.designateStoreHolder(t.Context(), newer, nil); !errors.Is(err, refused) || len(deltaApi.postsSoFar()) != 1 {
				t.Fatalf("a naming whose nonce is not kept: %v after %d posts", err, len(deltaApi.postsSoFar()))
			}
			newer.signs = func(nonce []byte) error {
				signed = nonce
				return nil
			}
		}
		if err := sidecar.designateStoreHolder(t.Context(), newer, nil); err != nil {
			t.Fatal(err)
		}
		posts := deltaApi.postsSoFar()
		last, set := &bridge.Signed{}, &protocol.IndexerSet{}
		if err := errors.Join(proto.Unmarshal(posts[len(posts)-1], last), proto.Unmarshal(last.GetBody(), set)); err != nil ||
			len(posts) != 2 || !set.GetStore() || !bytes.Equal(set.GetSidecarId(), holder.sidecarId.Bytes()) {
			t.Fatalf("the newer naming is post %d, %+v, %v", len(posts), set, err)
		}
		if removal {
			waiting(2)
			if len(signed) != configNonceByteCount || !bytes.Equal(signed, set.GetHeader().GetNonce()) {
				t.Errorf("the removal keeps the nonce %x of %x", signed, set.GetHeader().GetNonce())
			}
			continue
		}
		waiting(0)
		if err := sidecar.PostPendingStatements(t.Context()); err != nil || len(deltaApi.postsSoFar()) != 2 {
			t.Errorf("the older naming follows the newer: %d posts, %v", len(deltaApi.postsSoFar()), err)
		}
	}
}

// Naming the next store indexer ends the standing one's store in the same confirmed act, after the new one is named:
// a holder that ran services keeps them, sealed anew, and one that ran none is retired.
func TestStoreDesignationEndsTheOldHoldersStore(t *testing.T) {
	network, mail := protocol.IndexerScope_INDEXER_SCOPE_NETWORK, protocol.IndexerService_INDEXER_SERVICE_MAIL
	for name, services := range map[string][]protocol.IndexerService{"a store alone": nil, "a store and mail": {mail}} {
		func() {
			defer nameTestCase(t, name)()
			sidecar, actAuthority, deltaApi := newActTestSidecar(t)
			key := testConfigSealKey(1)
			t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: key}))
			// the store in use stays api's, which hears the statements here
			sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
			sidecar.RefreshCurrentStore()
			sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
			net := newTestConfigNet(t)
			signer := net.device("the person's desktop", net.ownerMemberId)
			signer.sidecarId = sidecar.currentIdentity().SidecarId
			holder, next := net.device("holder", net.ownerMemberId), net.device("next holder", net.ownerMemberId)
			for _, device := range []testConfigDevice{signer, holder, next} {
				net.admitDevice(net.owner, device, 0)
			}
			held := net.storeIndexerSet(holder)
			if 0 < len(services) {
				held = net.sealedIndexerSet(holder, network, key, services...)
				held.Store = true
			}
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, held)
			t.Cleanup(sidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: actAuthority, state: net.log.State()}))
			if err := sidecar.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{SidecarId: next.sidecarId, Scope: network, Store: true}, SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
			filed := []*protocol.IndexerSet{}
			for _, post := range deltaApi.postsSoFar() {
				signed, indexerSet := &bridge.Signed{}, &protocol.IndexerSet{}
				if err := proto.Unmarshal(post, signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_INDEXER_SET ||
					proto.Unmarshal(signed.GetBody(), indexerSet) != nil {
					t.Fatalf("a statement that is no designation: %v", err)
				}
				filed = append(filed, indexerSet)
			}
			if len(filed) != 2 || filed[0].GetScope() != network || filed[1].GetScope() != network {
				t.Fatalf("filed %+v", filed)
			}
			if !bytes.Equal(filed[0].GetSidecarId(), next.sidecarId.Bytes()) || !filed[0].GetStore() || filed[0].GetRetire() || len(filed[0].GetSealedServices()) != 0 {
				t.Errorf("the new store indexer's: %+v", filed[0])
			}
			if !bytes.Equal(filed[1].GetSidecarId(), holder.sidecarId.Bytes()) || filed[1].GetStore() || filed[1].GetRetire() != (len(services) == 0) {
				t.Errorf("the old one's: %+v", filed[1])
			}
			if 0 < len(services) {
				kept := ConfigIndexer{SidecarId: holder.sidecarId, Scope: network, SealedServices: filed[1].GetSealedServices(), Nonce: filed[1].GetHeader().GetNonce()}
				kept.NetworkId, _ = IdFromBytes(filed[1].GetHeader().GetNetworkId())
				if opened, err := kept.OpenServices(testConfigSealKeyAt(key)); err != nil || !slices.Equal(opened, services) {
					t.Errorf("the old holder's services: %v, %v", opened, err)
				}
			}
		}()
	}
}
