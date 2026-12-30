//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// The network store's whole move between two devices (storage_migrate_whole_across.go): who proposes it and when the
// proposal is taken back, which device the holder's log is released to, where the store arrives, and what the old
// holder is afterwards. Synthetic values only.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network whose store indexer is holder until the log names next, both an Owner's own devices.
type storageAcrossTestNet struct {
	net          *testConfigNet
	holder, next testConfigDevice
}

// That network, holder designated its store's indexer.
func newStorageAcrossTestNet(t *testing.T) *storageAcrossTestNet {
	t.Helper()
	net := newStorageJoinTestNet(t, "moving network", "designating device")
	across := &storageAcrossTestNet{net: net, holder: net.device("holder", net.ownerMemberId), next: net.device("next holder", net.ownerMemberId)}
	net.admitDevice(net.owner, across.holder, 0)
	net.admitDevice(net.owner, across.next, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(across.holder))
	return across
}

// Files what the person's one act does: device's designation with store, then from's without.
func (self *storageAcrossTestNet) designate(device testConfigDevice, from testConfigDevice) {
	self.net.t.Helper()
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, self.net.storeIndexerSet(device))
	left := self.net.storeIndexerSet(from)
	left.Store, left.Retire = false, true
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, left)
}

// The network's store at device.
func (self *storageAcrossTestNet) store(device testConfigDevice) StorageStoreRef {
	holderId := device.sidecarId
	return StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: storageJoinTestGenesis(self.net)}
}

// The device that takes the network's store over listens for the others as the store's log becomes its own. Each pass since
// the empty store opened found no log that names this device, so the next is as far off as HolderRetryInterval by then, and
// no other device finds the store before it. No clock moves here: the pass that listens comes of the wake alone.
func TestTheStoresNextHolderListensAsItsLogArrives(t *testing.T) {
	ctx := t.Context()
	net := newStorageJoinTestNet(t, "moving network", "designating device")
	signer := newTestSocketSigner("listener")
	across := &storageAcrossTestNet{
		net: net, holder: net.device("holder", net.ownerMemberId),
		next: testConfigDevice{sidecarId: signer.sidecarId, memberId: net.ownerMemberId, key: signer.privateKey},
	}
	net.admitDevice(net.owner, across.holder, 0)
	net.admitDevice(net.owner, across.next, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(across.holder))
	across.designate(across.next, across.holder)

	device := newStorageJoinTestDevice(t, net.networkId, across.next)
	sidecar := device.sidecar
	socket := newTestListenFixtureIn(t, net.networkId)
	sidecar.setIdentity(nil, socket.generation.identity)
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component, socket.component}}
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &across.next.sidecarId, "", true })
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId})
	service := component.Service()
	if service == nil {
		t.Fatal("the network service did not open")
	}
	gate := &storageAuthTestStates{}
	gate.install(t, net.log.State())
	var source AclContractStateSource = gate
	service.states.source.Store(&source)

	join, wait := sidecar.storageJoin(), time.Duration(0)
	for range 6 {
		wait = sidecar.storageJoinPass(ctx)
		if join.networkListener != nil {
			t.Fatal("a store with no log listens")
		}
	}
	if wait != 30*time.Second {
		t.Fatalf("the passes that found no log are %v apart by now", wait)
	}
	select {
	case <-join.wake:
	default:
	}
	sequencer := service.ConfigSequencer()
	run, err := verifyConfigAdoptRun(sequencer.settings.Verifier, net.signedGenesis, net.entries, maps.Clone(net.source.rows))
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	whole := &storageWholeDown{sidecar: sidecar, service: service, source: across.store(across.holder)}
	if err := whole.writeReleased(ctx, run); err != nil {
		t.Fatal(err)
	}
	select {
	case <-join.wake:
	default:
		t.Fatalf("the log's arrival did not wake the join, which listens for the other devices %v later", wait)
	}
	sidecar.storageJoinPass(ctx)
	if join.networkListener == nil {
		t.Fatalf("the pass the log's arrival woke does not listen: %s", join.listenReason)
	}
	page := testSocketAwait(t, socket.service.pages, "the store's registration")
	if len(page.Registrations) != 1 || page.Registrations[0].Name != SocketStoreName ||
		!bytes.Equal(page.Registrations[0].StoreGenesis, storageJoinTestGenesis(net)) {
		t.Fatalf("the registered store: %+v", page.Registrations)
	}
}

// A store whose log went to our servers goes on listening for the network's other devices, which read there what has yet to
// move: also once it has read on in the log there, whose entries it keeps as a copy that is marked as an arriving log is. It
// is hidden while its log comes home to it.
func TestAStoreWhoseLogWentToOurServersStillListens(t *testing.T) {
	ctx := t.Context()
	net := newStorageJoinTestNet(t, "network that moves up", "designating device")
	signer := newTestSocketSigner("listener")
	holder := testConfigDevice{sidecarId: signer.sidecarId, memberId: net.ownerMemberId, key: signer.privateKey}
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(holder, false))

	device := newStorageJoinTestDevice(t, net.networkId, holder)
	sidecar := device.sidecar
	socket := newTestListenFixtureIn(t, net.networkId)
	sidecar.setIdentity(nil, socket.generation.identity)
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component, socket.component}}
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holder.sidecarId, "", true })
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId})
	service := component.Service()
	if service == nil {
		t.Fatal("the network service did not open")
	}
	gate := &storageAuthTestStates{}
	gate.install(t, net.log.State())
	var source AclContractStateSource = gate
	service.states.source.Store(&source)
	sequencer := service.ConfigSequencer()
	readLog := func() *ConfigAdoptedRun {
		t.Helper()
		run, err := verifyConfigAdoptRun(sequencer.settings.Verifier, net.signedGenesis, net.entries, maps.Clone(net.source.rows))
		if err != nil {
			t.Fatal(err)
		}
		run.descended = true
		return run
	}
	if err := service.TakeRunBack(ctx, readLog(), Id{}); err != nil {
		t.Fatal(err)
	}
	join := sidecar.storageJoin()
	listens := func(when string, want bool) {
		t.Helper()
		settings, deviceSettings := sidecar.storageJoinSettings()
		join.passLock.Lock()
		defer join.passLock.Unlock()
		if err := sidecar.storageJoinListen(ctx, settings, deviceSettings.JoinReadTimeout); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if have := join.networkListener != nil; have != want {
			t.Fatalf("%s the store listens: %t", when, have)
		}
	}
	listens("before its move", true)

	if err := service.StopLogForHosted(ctx, holder.sidecarId, NewId(), net.log.State().Pin()); err != nil {
		t.Fatal(err)
	}
	listens("as its log went", true)
	net.admitDevice(net.owner, net.device("a device let in since", net.ownerMemberId), 0)
	gate.install(t, net.log.State())
	if err := sequencer.writeRun(ctx, net.networkId, readLog(), configAdoptArriving, nil); err != nil {
		t.Fatal(err)
	}
	if arriving, err := sequencer.Arriving(ctx, net.networkId); err != nil || !arriving {
		t.Fatalf("the copy of the log there is marked as arriving: %t, %v", arriving, err)
	}
	listens("with an entry of the log there", true)

	home := storageStateStoreRef(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder.sidecarId, GenesisSha256: storageJoinTestGenesis(net)})
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreHome = &home }); err != nil {
		t.Fatal(err)
	}
	listens("while its log comes home", false)
}

// The device the log names begins the store's whole move to itself, once, on the Owner's word in the log alone; the
// holder, a device not named and one with no store open to it propose nothing, and a log that names the old holder again
// takes the move back with what it had fetched, unless a person began it on this device.
func TestStoreMoveIsProposedByTheDeviceTheLogNames(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	held := across.store(across.holder)
	if proposal := storageMoveTakeProposal(across.next.sidecarId, held, true, across.net.log.State()); proposal != nil {
		t.Fatalf("a device not named takes the store: %+v", proposal)
	}
	across.designate(across.next, across.holder)
	state := across.net.log.State()
	proposal := storageMoveTakeProposal(across.next.sidecarId, held, true, state)
	if proposal == nil || proposal.Reason != SidecarMigrationStoreMoved || !storageMoveSameRef(proposal.Source, held) ||
		len(proposal.Destinations) != 1 || !storageMoveSameRef(proposal.Destinations[0], across.store(across.next)) {
		t.Fatalf("the proposal: %+v", proposal)
	}
	for name, refused := range map[string]*StorageMigrationProposal{
		"the old holder":        storageMoveTakeProposal(across.holder.sidecarId, held, true, state),
		"the store's holder":    storageMoveTakeProposal(across.next.sidecarId, across.store(across.next), true, state),
		"a store not in use":    storageMoveTakeProposal(across.next.sidecarId, held, false, state),
		"no verified state":     storageMoveTakeProposal(across.next.sidecarId, held, true, nil),
		"an island":             storageMoveTakeProposal(across.next.sidecarId, StorageStoreRef{Mode: StorageModeIsland, HolderId: held.HolderId, GenesisSha256: held.GenesisSha256}, true, state),
		"another network's log": storageMoveTakeProposal(across.next.sidecarId, StorageStoreRef{Mode: StorageModeNetwork, HolderId: held.HolderId, GenesisSha256: bytes.Repeat([]byte{9}, sha256.Size)}, true, state),
	} {
		if refused != nil {
			t.Errorf("%s: %+v", name, refused)
		}
	}

	device := newStorageJoinTestDevice(t, across.net.networkId, across.next)
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	engine := newStorageMigrateDriverTestEngine(t)
	propose := func() *SidecarMigration {
		t.Helper()
		migration, err := device.sidecar.proposeStoreTake(t.Context(), engine, device.sidecar.currentIdentity(), held, true, across.net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return migration
	}
	// the Owner's word in the log is the yes, so the move is begun as it is recorded (3552ca3a7a)
	first := propose()
	if first == nil || !first.Whole || first.State != SidecarMigrationRunning || first.Reason != SidecarMigrationStoreMoved ||
		first.Home == nil || !first.Home.Named || !first.HomeCancels() {
		t.Fatalf("the move recorded: %+v", first)
	}
	if again := propose(); again == nil || again.MigrationId != first.MigrationId {
		t.Fatalf("recorded twice: %+v", again)
	}
	// a start that hasn't read the store in use yet gives up nothing that is under way
	if _, err := device.sidecar.proposeStoreTake(t.Context(), engine, device.sidecar.currentIdentity(), StorageStoreRef{}, false, across.net.log.State()); err != nil {
		t.Fatal(err)
	}
	if left, err := engine.List(); err != nil || len(left) != 1 || left[0].MigrationId != first.MigrationId {
		t.Fatalf("a device that can't judge the log now is left with %+v, %v", left, err)
	}
	mirrors, err := device.sidecar.LocalStore().Directory(evsComponentName, evsComponentName)
	if err != nil {
		t.Fatal(err)
	}
	fetched, err := evsMigrationMirrorStore(mirrors, first.Repos[0].RepoId, first.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := fetched.store.Create("fetched")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("a part")); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(writer.Commit(), writer.Close()); err != nil {
		t.Fatal(err)
	}
	across.designate(across.holder, across.next)
	// while its run holds the record, the run ends it
	release, err := engine.claimRun(first.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	if migration := propose(); migration != nil {
		t.Fatalf("a move the log no longer names: %+v", migration)
	}
	release()
	if migration := propose(); migration != nil {
		t.Fatalf("a move the log no longer names: %+v", migration)
	}
	if left, err := engine.List(); err != nil || len(left) != 0 {
		t.Fatalf("the proposal was not taken back: %+v, %v", left, err)
	}
	if left, err := fetched.store.List(""); err != nil || len(left) != 0 {
		t.Fatalf("what it had fetched stays: %+v, %v", left, err)
	}

	// a move that the person began on this device ends with its reason, and they put it away
	across.designate(across.next, across.holder)
	own := propose()
	if own == nil {
		t.Fatal("the device named again records no move")
	}
	if _, err := engine.updateRecord(own.MigrationId, func(migration *SidecarMigration) { migration.Home.ByLog = false }); err != nil {
		t.Fatal(err)
	}
	across.designate(across.holder, across.next)
	propose()
	if left, err := engine.List(); err != nil || len(left) != 1 || left[0].MigrationId != own.MigrationId {
		t.Fatalf("a person's own move went: %+v, %v", left, err)
	}
}

// The repos a device lists for a whole move: the vault another device of its member's made is one it joins by itself, a
// repo of the network's is never taken for its own, and another member's vault is one its log lets it join in no way.
func TestStoreMoveJoinsItsOwnMembersReposAlone(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	net := across.net
	// a vault takes a consented device, as the device a whole move runs on is
	for _, device := range []testConfigDevice{across.holder, across.next} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(device))
	}
	_, stranger := net.consentedMember("another member")
	vaultId, strangeVaultId := NewId(), NewId()
	for _, made := range []struct {
		device testConfigDevice
		repoId Id
	}{{device: across.holder, repoId: vaultId}, {device: stranger, repoId: strangeVaultId}} {
		net.mustPost(made.device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: made.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
	}
	generalId := net.createGeneralRepo("photos")
	listed := func(repoId Id) *SidecarMigrationRepo {
		t.Helper()
		repos, err := storageMigrationWholeReposFrom(net.log.State(), across.next.sidecarId, time.UnixMilli(net.timeMs))
		if err != nil {
			t.Fatal(err)
		}
		for _, repo := range repos {
			if repo.RepoId == repoId {
				return repo
			}
		}
		t.Fatalf("no repo %s in %+v", repoId, repos)
		return nil
	}
	if repo := listed(vaultId); repo.Admin || !repo.Joins || !repo.Own || repo.Kind != protocol.RepoKind_REPO_KIND_VAULT || repo.AdminDeviceId == nil ||
		*repo.AdminDeviceId != across.holder.sidecarId {
		t.Fatalf("the member's vault: %+v", repo)
	}
	if repo := listed(strangeVaultId); repo.Admin || repo.Joins || repo.Own {
		t.Fatalf("another member's vault: %+v", repo)
	}
	if repo := listed(generalId); repo.Own || !repo.Admin && !repo.Joins {
		t.Fatalf("a repo of the network's: %+v", repo)
	}
	// brought home from our servers after the plan's end: their log takes that statement as long as it can go home
	instance, _, _ := enrolledInstance(t)
	home := newTestStorageSidecar(t, instance, across.next.sidecarId)
	tracker := home.storeTracker()
	tracker.initialized, tracker.inUse = true, StorageStoreRef{Mode: StorageModeHosted}
	for _, open := range []bool{false, true} {
		home.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity, StorageHomeOpen: open})
		repos, err := home.storageWholeReposOf(net.log.State(), across.next.sidecarId)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(repos, func(repo *SidecarMigrationRepo) bool { return repo.RepoId == vaultId })
		if index < 0 || repos[index].JoinsAdmins() != open {
			t.Fatalf("the vault of another of the person's devices, the log can go home %t: %+v", open, repos)
		}
	}
	net.mustPost(across.next, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.header(), RepoId: vaultId.Bytes(), SidecarId: across.next.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	if repo := listed(vaultId); !repo.Admin || repo.Joins || repo.Own || repo.AdminDeviceId != nil {
		t.Fatalf("the vault once joined: %+v", repo)
	}
}

// A repo made as the holder's log was about to stop sends the move back to its list: the log goes on, so the config repo
// opens again at once, and a policy or a device's name is not refused for as long as the new repo waits for its answer.
func TestStoreMoveOpensTheConfigRepoAgainWhereTheReposChanged(t *testing.T) {
	world, config := newTestHandbackWorld(t), newTestConfigClientWorld(t)
	net := config.net
	next := net.device("next holder", net.ownerMemberId)
	net.admitDevice(net.owner, next, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(next))
	world.sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: net.networkId, SidecarId: next.sidecarId, IdentityPublicKey: next.publicKey()})
	listed, err := storageMigrationWholeReposFrom(net.log.State(), next.sidecarId, time.UnixMilli(net.timeMs))
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range listed {
		repo.Admin = true
	}
	moving := &storageMigrationRun{migration: &SidecarMigration{Whole: true, Repos: listed}}
	net.createGeneralRepo("made as the log stopped")
	config.publish()
	client := config.client(nil)
	config.caughtUp(client)
	world.sidecar.configFollower.Store(&SidecarConfigFollower{
		sidecar: world.sidecar, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding),
	})
	t.Cleanup(func() { world.sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })
	if err := world.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMoveOpen = true }); err != nil {
		t.Fatal(err)
	}
	holderId := next.sidecarId
	whole := &storageWholeAcross{storageWholeDown: storageWholeDown{
		sidecar: world.sidecar, from: world.evs, destination: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId},
	}}
	migrationId := NewId()
	err = whole.stopRun(t.Context(), migrationId, world.repoId, &ConfigAdoptedRun{state: net.log.State()}, moving.checkWholeRepos)
	if !errors.Is(err, errStorageWholeReposChanged) || errors.Is(err, ErrStorageMigrationHandoverRefused) || storageWholeRunRefused(err) {
		t.Fatalf("repos that changed as the log stopped: %v", err)
	}
	if !slices.Equal(world.asked, []string{protocol.EvsRepoState_EVS_REPO_ACTIVE.String()}) || !slices.Equal(world.claims, []Id{migrationId}) {
		t.Fatalf("the config repo stays cut: asked %v under %v", world.asked, world.claims)
	}
	if record, err := world.sidecar.storageStateRecord(); err != nil || record.StoreMoveOpen {
		t.Fatalf("the move stays open: %+v, %v", record, err)
	}
}

// The holder's log is released over the stream of the one device it names, an Owner's own, and to no other caller: not
// the old holder's process, another device of the Owner's, one presenting another key, nor before the log names it.
func TestConfigReleaseAnswersTheDeviceTheLogNamesAlone(t *testing.T) {
	ctx := t.Context()
	across := newStorageAcrossTestNet(t)
	net := across.net
	other := net.device("another of the owner's", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	device := newStorageJoinTestDevice(t, net.networkId, across.holder)
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	device.sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &across.holder.sidecarId, "", true })
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId})
	service := component.Service()
	if service == nil {
		t.Fatal("the network service did not open")
	}
	sequencer, written := service.ConfigSequencer(), 0
	put := func(key string, body []byte) {
		t.Helper()
		if err := sequencer.putImmutable(ctx, net.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	write := func() {
		t.Helper()
		for digest, rows := range net.source.rows {
			put(ConfigRowsKey(net.networkId, digest[:]), rows)
		}
		for ; written < len(net.entries); written++ {
			put(ConfigEntryKey(net.networkId, uint64(written)+1), net.entries[written])
		}
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	write()
	release := func(peer *StoragePeer) (int, string) {
		t.Helper()
		pin := net.log.Pin()
		client := NewStorageLogClient(StorageServiceUrl, &evsTestTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			service.logRoutes.ServeHTTP(w, req.WithContext(WithStoragePeer(req.Context(), peer)))
		})}, nil)
		tip, err := client.PostConfigRelease(ctx, pin)
		if err == nil {
			if !equalConfigAdoptionPin(tip, pin) {
				t.Fatalf("released at %v, not %v", tip, pin)
			}
			return http.StatusOK, ""
		}
		var refused *SidecarApiError
		if errors.As(err, &refused) {
			return refused.Status, refused.Code
		}
		return http.StatusForbidden, err.Error()
	}
	peer := func(device testConfigDevice) *StoragePeer {
		return &StoragePeer{
			NetworkId: net.networkId, ClientId: NewId(), SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey(), Class: StoragePeerAdmitted,
		}
	}
	if status, code := release(peer(across.next)); status == http.StatusOK {
		t.Fatalf("a log that names its holder was released: %s", code)
	}
	across.designate(across.next, across.holder)
	write()
	wrongKey, inProcess := peer(across.next), peer(across.next)
	wrongKey.IdentityPublicKey = other.publicKey()
	inProcess.InProcess = true
	for name, refused := range map[string]*StoragePeer{
		"another of the Owner's devices": peer(other),
		"the old holder":                 peer(across.holder),
		"another key":                    wrongKey,
		"the holder's own process":       inProcess,
	} {
		if status, code := release(refused); status == http.StatusOK {
			t.Errorf("released to %s: %s", name, code)
		}
	}
	if moved, err := sequencer.MovedTo(ctx, net.networkId); err != nil || moved != nil {
		t.Fatalf("a refused release stopped the log: %+v, %v", moved, err)
	}
	// the old holder's own clients follow the store at the join's next pass, which is minutes away unless the release wakes it
	join := device.sidecar.storageJoin()
	select {
	case <-join.wake:
	default:
	}
	if status, code := release(peer(across.next)); status != http.StatusOK {
		t.Fatalf("the device the log names: %d %s", status, code)
	}
	select {
	case <-join.wake:
	default:
		t.Fatal("the release did not wake the old holder's join, and its own clients stay in the store that it gave")
	}
	if moved, err := sequencer.MovedTo(ctx, net.networkId); err != nil || moved == nil || moved.HolderId != across.next.sidecarId {
		t.Fatalf("the stop: %+v, %v", moved, err)
	}
	if status, code := release(peer(across.next)); status != http.StatusOK {
		t.Fatalf("the same release again: %d %s", status, code)
	}
}

// The store arrives in a directory of its own, beside the island its new holder founded, and stays there; until its
// move begins the device it is named for opens nothing, and the old holder keeps its store open past the move.
func TestStoreMovedHereOpensBesideTheIsland(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	component := func(device testConfigDevice, inUse StorageStoreRef, named testConfigDevice) *storageComponent {
		t.Helper()
		joining := newStorageJoinTestDevice(t, across.net.networkId, device)
		component := newTestStorageComponent(t, joining.sidecar, false)
		setTestStorageMode(t, joining.sidecar, StorageModeNetwork, named.sidecarId)
		joining.sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &named.sidecarId, "", true })
		kept := storageStateStoreRef(inUse.clone())
		if err := joining.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreInUse = &kept }); err != nil {
			t.Fatal(err)
		}
		return component
	}
	holds := func(component *storageComponent, want bool) {
		t.Helper()
		if hold, network, err := component.holds(); err != nil || hold != want || network != want {
			t.Fatalf("holds %t, network %t, %v; want %t", hold, network, err, want)
		}
	}
	update := func(component *storageComponent, change func(record *StorageStateRecord)) *StorageStateRecord {
		t.Helper()
		if err := component.sidecar.updateStorageStateRecord(change); err != nil {
			t.Fatal(err)
		}
		record, err := component.sidecar.storageStateRecord()
		if err != nil {
			t.Fatal(err)
		}
		return record
	}

	held, moved := across.store(across.holder), across.store(across.next)
	next := component(across.next, held, across.next)
	holds(next, false)
	arriving := storageStateStoreRef(moved.clone())
	update(next, func(record *StorageStateRecord) {
		record.StoreArriving, record.StoresBeside = &arriving, [][]byte{bytes.Clone(moved.GenesisSha256)}
	})
	holds(next, true)
	record := update(next, func(record *StorageStateRecord) {
		inUse := storageStateStoreRef(moved.clone())
		record.StoreArriving, record.StoreInUse = nil, &inUse
	})
	holds(next, true)
	if directory := record.storeDirectoryGenesis(moved.GenesisSha256); !bytes.Equal(directory, moved.GenesisSha256) {
		t.Fatalf("the store's directory after its move: %x", directory)
	}
	if directory := record.storeDirectoryGenesis(bytes.Repeat([]byte{5}, sha256.Size)); directory != nil {
		t.Fatalf("this device's own island moved to %x", directory)
	}
	kept := newTestMemoryStore()
	record.StoresBeside = [][]byte{{1}}
	if err := writeStorageStateRecord(kept, record); err != nil {
		t.Fatal(err)
	}
	if read, err := readStorageStateRecord(kept); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a directory of no Genesis reads as %+v, %v", read, err)
	}

	// the old holder: named or not it holds the store in use, and past the move the one it left
	old := component(across.holder, held, across.next)
	holds(old, true)
	update(old, func(record *StorageStateRecord) {
		inUse := storageStateStoreRef(moved.clone())
		record.StoreInUse, record.StoreLeft = &inUse, true
	})
	holds(old, true)
	update(old, func(record *StorageStateRecord) { record.StoreLeft = false })
	holds(old, false)
}

// Until its log is released the old holder is still found and followed though the log names the next one: it lists its
// store, and a device that uses it goes on. One that holds no store is never listed for the holder.
func TestTheHoldersStoreServesUntilItsLogIsReleased(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	across.designate(across.next, across.holder)
	state, now := across.net.log.State(), time.UnixMilli(across.net.timeMs)
	identity := func(device testConfigDevice) *SidecarIdentity {
		return &SidecarIdentity{NetworkId: across.net.networkId, SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()}
	}
	genesis := storageJoinTestGenesis(across.net)
	for name, listing := range map[string]struct {
		device testConfigDevice
		giving bool
		want   []byte
	}{
		"the device the log names":     {device: across.next, want: genesis},
		"the holder until its release": {device: across.holder, giving: true, want: genesis},
		"a device with no store":       {device: across.holder},
	} {
		if got := storageJoinListenGenesis(state, identity(listing.device), now, listing.giving); !bytes.Equal(got, listing.want) {
			t.Errorf("%s lists %x", name, got)
		}
	}
	device := newStorageJoinTestDevice(t, across.net.networkId, across.holder)
	if device.sidecar.givesHeldStore() {
		t.Fatal("a device with an island gives a network store")
	}
	if err := device.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = true }); err != nil {
		t.Fatal(err)
	}
	if !device.sidecar.givesHeldStore() {
		t.Fatal("the store this device left is not given")
	}
}

// A device that uses another's store begins the move at the pass that reads the log naming it, with no limits answer
// between, and takes it back at the pass that reads the old holder named again.
func TestANamedDeviceOffersTheStoresMoveAsItReadsTheLog(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	next := log.device("next holder", log.ownerMemberId)
	log.admitDevice(log.owner, next, 0)
	world.store.publish(log)
	device := newStorageJoinTestDevice(t, log.networkId, next)
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	offered := func() []*SidecarMigration {
		t.Helper()
		migrations, err := device.sidecar.StorageMigrations().List()
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(migrations, func(migration *SidecarMigration) bool { return migration.Reason != SidecarMigrationStoreMoved })
	}
	designate := func(named testConfigDevice, from testConfigDevice) {
		t.Helper()
		log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(named))
		left := log.storeIndexerSet(from)
		left.Store, left.Retire = false, true
		log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, left)
		world.store.publish(log)
		// what the device's follower reads next
		device.ownIsland(log)
	}
	if moves := offered(); len(moves) != 0 {
		t.Fatalf("a device the log does not name offers %+v", moves[0])
	}
	designate(next, world.holder)
	device.pass()
	moves := offered()
	if len(moves) != 1 || moves[0].State != SidecarMigrationRunning || storageMigrateHolder(moves[0].Destinations[0]) != next.sidecarId {
		t.Fatalf("the device the log names offers %+v", moves)
	}
	if status := device.sidecar.StorageStatus(); status.HolderThis || status.HolderId == nil || *status.HolderId != world.holder.sidecarId {
		t.Fatalf("a store named to this device and not moved yet reads as held by %v, this device %t", status.HolderId, status.HolderThis)
	}
	designate(world.holder, next)
	device.pass()
	if moves := offered(); len(moves) != 0 {
		t.Fatalf("the move stands with the old holder named again: %+v", moves[0])
	}
}

// A device that joined the store goes on using the holder it joined at once the log names the next one, since that one
// takes the store over by its own hand; the holder's revocation ends it.
func TestAJoinedDeviceKeepsAHolderTheLogStillAdmits(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	next := log.device("next holder", log.ownerMemberId)
	log.admitDevice(log.owner, next, 0)
	world.store.publish(log)
	device := newStorageJoinTestDevice(t, log.networkId, log.owner)
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	joined := device.sidecar.CurrentStore()
	anchor, err := device.sidecar.joinedStorageAnchor(joined.Ref())
	if err != nil || anchor == nil {
		t.Fatalf("the join's anchor: %v, %v", anchor, err)
	}
	checked := func() error {
		_, err := checkStorageJoinFollower(device.sidecar, anchor, log.log.State(), joined.selection)
		return err
	}
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(next))
	left := log.storeIndexerSet(world.holder)
	left.Store, left.Retire = false, true
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, left)
	if err := checked(); err != nil {
		t.Fatalf("a named successor took the store from its holder before the move: %v", err)
	}
	log.mustPost(log.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, log.revocation(world.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if err := checked(); err == nil {
		t.Fatal("a revoked holder still holds the store")
	}
}

// The place is the first call a whole move makes of the hosted store once api adopted the log, and api's gate may hold
// none of the network's state yet, which its exchange answers 503. The place rides that out as it does a state that
// lacks the repo; past the wait the move is to be tried again where it stands, and a refusal for good ends it at once.
func TestWholePlaceRidesOutAGateThatHoldsNoStateYet(t *testing.T) {
	repoId, migrationId := evsTestId("moved repo"), evsTestId("whole move")
	unavailable, revoked := "temporarily_unavailable", "invalid_grant"
	for _, c := range []struct {
		name      string
		answers   []*evsTestExchangeAnswer
		placed    bool
		retryable bool
		exchanges int
	}{
		{name: "loads late", placed: true, exchanges: 3, answers: []*evsTestExchangeAnswer{
			evsTestExchangeRefusal(http.StatusServiceUnavailable, unavailable), evsTestExchangeRefusal(http.StatusServiceUnavailable, unavailable),
		}},
		{name: "never loads", retryable: true, exchanges: 6, answers: []*evsTestExchangeAnswer{
			evsTestExchangeRefusedForGood(http.StatusServiceUnavailable, unavailable),
		}},
		{name: "refused for good", exchanges: 1, answers: []*evsTestExchangeAnswer{
			evsTestExchangeRefusedForGood(http.StatusBadRequest, revoked),
		}},
	} {
		placeCount := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			placeCount += 1
			writer.WriteHeader(http.StatusOK)
		}), newEvsTestStore(t))
		exchange := newEvsTestExchange(t, test.client, evsRepoScope(repoId, evsScopeAdmin), c.answers...)
		// the test clock's waits end at once and leave its time alone, so each exchange first passes those before it
		exchangeToken, waitsPassed := test.client.http.serviceToken, 0
		test.client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			for _, wait := range test.clock.waited()[waitsPassed:] {
				test.clock.advance(wait)
				waitsPassed += 1
			}
			return exchangeToken(ctx, resource, scopes)
		}
		err := test.client.Repo(repoId).PlaceWholeMigration(t.Context(), migrationId)
		if (err == nil) != c.placed || (placeCount == 1) != c.placed || exchange.count() != c.exchanges {
			t.Errorf("%s: the place ended %v after %d exchanges and %d calls", c.name, err, exchange.count(), placeCount)
		}
		if err != nil && storageMigrateWholeRetryable(err) != c.retryable {
			t.Errorf("%s: a move it stops is to be tried again: %v, want %v: %v", c.name, !c.retryable, c.retryable, err)
		}
	}
}
