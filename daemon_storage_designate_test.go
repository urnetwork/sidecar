//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// storage.designate (daemon_storage_designate.go) and the signer's store designation checks (config_indexer.go's
// CheckStoreDesignation, DesignateIndexerSidecar; D-TEAM-35; FS-129's designation clauses): a Confirm method, refused
// unconfirmed and from a hook or mcp session before any handler; and every store designation the readers would refuse,
// or the signer must, refused before anything is signed, answered {refusal: {code: STORAGE_REFUSED, message}}: Pro and
// Team, a tier not known, an app's own role, no verified state, a signer that is no Owner's device, member scope, a
// subject that is no admitted standing persistent daemon, an indexer enclave without bit 4 or one incarnation, and a
// store indexer already standing. Synthetic values only.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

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

// An engine that brings what one store holds into another, in the place of sidecar's own, which can't yet.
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

// The engine that every Sidecar makes itself, in the place of the one that a test installed.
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
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(readOnly), ErrConfigRule)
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
