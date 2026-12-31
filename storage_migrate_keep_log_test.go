//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

// The last step of a store's removal against a naming of the same device in the log.

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Answers what the store's log says to a naming at the moment the store says that it is taken back.
type storeRemovalTestLog struct {
	Logger
	said func()
}

// Tells the test as the store takes the removal back.
func (self *storeRemovalTestLog) Infof(format string, args ...any) {
	if strings.Contains(format, "taken back here") && self.said != nil {
		self.said()
	}
}

// While a removal's last step reads the log and ends the store on what it read, the log takes no naming of a store
// indexer: the person who names a device then is refused at once, instead of being told that it holds a store that is
// gone. Every other statement lands, a naming the log holds already answers as before, and a step that ends, done or
// not, leaves the log open to namings again.
func TestStoreRemovalsLastStepTakesNoNaming(t *testing.T) {
	net := newTestConfigNet(t)
	keeper, other := net.device("keeper", net.ownerMemberId), net.device("other", net.ownerMemberId)
	net.admitDevice(net.owner, keeper, 0)
	net.admitDevice(net.owner, other, 0)
	landed := net.sign(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(keeper))
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, landed)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	disk, err := NewStorageOsFs(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	log := &storeRemovalTestLog{Logger: NewNoopLogger()}
	service, err := OpenStorageService(&StorageServiceArgs{NetworkId: net.networkId, Fs: disk, Engines: storageServiceSupportTestEngines, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	cluster, err := service.Backend().BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, body []byte) {
		t.Helper()
		if _, err := PutImmutable(t.Context(), cluster, key, body, nil); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	for rowsSha256, rows := range net.source.rows {
		put(ConfigRowsKey(net.networkId, rowsSha256[:]), rows)
	}
	for i, entry := range net.entries {
		put(ConfigEntryKey(net.networkId, uint64(i+1)), entry)
	}
	// what the store's log answers a device's post; it checks no statement twice, so none lands here
	check := func(statement proto.Message, signedType bridge.SignedType) error {
		t.Helper()
		signed := net.sign(net.owner, signedType, statement)
		return service.sequencer.hooks.CheckStatement(t.Context(), net.networkId, net.log.State(), signed, ConfigVerdict{}, net.timeMs)
	}
	naming := func() error { return check(net.storeIndexerSet(other), bridge.SignedType_SIGNED_INDEXER_SET) }
	if err := naming(); err != nil {
		t.Fatalf("with no removal at its end: %v", err)
	}

	// no authority is installed: its entries start the storage join, which would read the leg while it is set here
	sidecar, _, _ := newIdentityTestSidecar(t)
	component := newTestStorageComponent(t, sidecar, false)
	component.service = service
	t.Cleanup(func() {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		component.service = nil
	})
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	held := 0
	log.said = func() {
		log.said = nil
		held += 1
		if err := naming(); !errors.Is(err, ErrConfigRule) {
			t.Errorf("a naming beside the removal's last step: %v", err)
		}
		// as the log's holder takes a device's post, at the newest entry
		if _, err := service.sequencer.appendStatement(t.Context(), net.networkId, landed, func(*ConfigState) error { return nil }); err != nil {
			t.Errorf("a naming the log holds already: %v", err)
		}
		retire := net.storeIndexerSet(keeper)
		retire.Store, retire.Retire = false, true
		if err := check(retire, bridge.SignedType_SIGNED_INDEXER_SET); err != nil {
			t.Errorf("the end of a designation: %v", err)
		}
		if err := check(&protocol.RepoCreate{RepoId: NewId().Bytes()}, bridge.SignedType_SIGNED_REPO_CREATE); err != nil {
			t.Errorf("a repo: %v", err)
		}
	}
	keeps := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &keeper.sidecarId}
	if err := sidecar.keepStoreRemoval(t.Context(), keeps, StorageRemovalNaming{NamedAt: 1}); err == nil || held != 1 {
		t.Fatalf("the last step held the log %d times and ended %v", held, err)
	}
	if err := naming(); err != nil {
		t.Errorf("after a last step that did not end: %v", err)
	}
}

// A naming and the end of the designation before it are two statements: from the first on the removal is given up, though
// the device it kept the store at still is the store indexer.
func TestStoreRemovalIsGivenUpAtANamingsFirstHalf(t *testing.T) {
	net := newTestConfigNet(t)
	before, keeper, other := net.device("before", net.ownerMemberId), net.device("keeper", net.ownerMemberId), net.device("other", net.ownerMemberId)
	for _, device := range []testConfigDevice{before, keeper, other} {
		net.admitDevice(net.owner, device, 0)
	}
	name := func(device testConfigDevice) uint64 {
		return net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(device)).Pin.GetVersion()
	}
	name(before)
	namedAt := name(keeper)
	retire := net.storeIndexerSet(before)
	retire.Store, retire.Retire = false, true
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire)
	namedSince := func(naming StorageRemovalNaming) bool { return naming.namedSince(net.log.State()) }
	if namedSince(StorageRemovalNaming{NamedAt: namedAt}) {
		t.Fatal("the removal's own naming gives it up")
	}
	name(other)
	if indexer, ok := net.log.State().StoreIndexer(); !ok || indexer.SidecarId != keeper.sidecarId || indexer.At != namedAt {
		t.Fatalf("the store indexer between the two is %+v", indexer)
	}
	if !namedSince(StorageRemovalNaming{NamedAt: namedAt}) {
		t.Error("the removal goes on past a naming of another device")
	}

	// a second designation that stood as the removal was asked for is no word since, or no removal would ever end
	through := net.log.State().Pin().GetVersion()
	asked := StorageRemovalNaming{ProposedAt: namedAt, ProposedThrough: through, NamedAt: namedAt}
	if namedSince(asked) {
		t.Error("a naming from before the removal was asked for gives it up")
	}
	asked.NamedAt = 0
	if at, err := asked.at(net.log.State(), before.sidecarId); at != 0 || err != nil {
		t.Errorf("a removal to a third device, asked for since: named at %d, %v", at, err)
	}
	name(before)
	if !namedSince(asked) {
		t.Error("the removal goes on past a naming since it was asked for")
	}
	if at, err := asked.at(net.log.State(), testConfigId("a fourth device")); at != 0 || !errors.Is(err, errStorageWholeNotNamed) {
		t.Errorf("a removal signs its own naming over the first half of a person's: %d, %v", at, err)
	}
	// that person may have named the very device the removal keeps the store at: only the nonce tells it from the removal's
	if at, err := asked.at(net.log.State(), before.sidecarId); at != 0 || !errors.Is(err, errStorageWholeNotNamed) {
		t.Errorf("a removal signs its own naming over a person's of the same device: %d, %v", at, err)
	}
	for _, indexer := range net.log.State().Indexers() {
		if indexer.SidecarId == before.sidecarId {
			asked.Nonce = indexer.Nonce
		}
	}
	if at, err := asked.at(net.log.State(), before.sidecarId); len(asked.Nonce) == 0 || at != 0 || err != nil {
		t.Errorf("the first half of the removal's own naming: %d, %v", at, err)
	}
}

// A removal that brings the store from another device names this one itself, as its first step (DESIGN 11.13.1's start
// row). Its runner waits for no naming ahead of that: nobody else signs one, so the person's one device would wait for
// another admin for good. Any other move whose naming the log doesn't hold yet does wait for it, and a removal given up
// for another device says that one was named.
func TestARemovalsRunnerLeavesTheNamingToItsRun(t *testing.T) {
	log := newStoreDesignationLogTest(t)
	log.bringsFiles(t)
	engine := log.sidecar.StorageMigrations()
	if engine == nil {
		t.Fatal("the device has no engine")
	}
	errStop := errors.New("the test ends the run here")
	namings := 0
	var namingErr error
	engine.args.Removal = &StorageMigrationRemoval{
		Name: func(context.Context, StorageStoreRef, StorageRemovalNaming, func(nonce []byte) error) (uint64, error) {
			namings += 1
			return 9, namingErr
		},
	}
	engine.args.WholeAccess = func(context.Context, StorageStoreRef, StorageStoreRef, bool) (*StorageMigrationWholeAccess, error) {
		return nil, errStop
	}
	mover := &storageHomeMover{sidecar: log.sidecar}
	goesOn := func(name string, change func(migration *SidecarMigration)) (*SidecarMigration, error) {
		t.Helper()
		migration := newStorageRemovalTest(log.holder.sidecarId, log.signer.sidecarId)
		migration.MigrationId, migration.State, migration.StoreNamedAt = testConfigId(name), SidecarMigrationRunning, 0
		genesis := bytes.Repeat([]byte{3}, 32)
		migration.Source.GenesisSha256, migration.Destination.GenesisSha256, migration.Destinations[0].GenesisSha256 = genesis, genesis, genesis
		migration.beginHome()
		change(migration)
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
		err := mover.GoOn(t.Context(), migration.MigrationId)
		after, getErr := engine.Get(migration.MigrationId)
		if getErr != nil {
			t.Fatal(getErr)
		}
		return after, err
	}

	removal, err := goesOn("removal", func(*SidecarMigration) {})
	if errors.Is(err, ErrStorageMoveApproval) || namings != 1 {
		t.Fatalf("the removal's run was asked for its naming %d times: %v", namings, err)
	}
	if removal.StoreNamedAt != 9 || !removal.Home.Named {
		t.Errorf("the removal keeps its naming as %d, %v", removal.StoreNamedAt, removal.Home.Named)
	}

	_, err = goesOn("move", func(migration *SidecarMigration) { migration.Reason = SidecarMigrationStoreMoved })
	if !errors.Is(err, ErrStorageMoveApproval) || namings != 1 {
		t.Errorf("a move whose naming is on its way ended %v, after %d namings of its own", err, namings-1)
	}

	namingErr = errStorageRemovalGivenUp
	given, _ := goesOn("given up", func(*SidecarMigration) {})
	if given.removesStore() || !given.Home.Named {
		t.Fatalf("a removal given up is %+v", given)
	}
	if err := mover.GoOn(t.Context(), given.MigrationId); !errors.Is(err, ErrStorageMoveUnnamed) {
		t.Errorf("a removal given up for another device goes on as %v", err)
	}
}

// A device that goes down with the store on its way back to it goes on by itself once it is up. It takes the move up before
// it follows the network's log again, and waits for that as for a store that doesn't answer: the move doesn't end over an
// act of the person's that nobody lacks. So does a move of the other kinds, whose stores open after the same look.
func TestARemovalThatARestartCutOffWaitsForTheLog(t *testing.T) {
	log := newStoreDesignationLogTest(t)
	log.bringsFiles(t)
	engine := log.sidecar.StorageMigrations()
	if engine == nil {
		t.Fatal("the device has no engine")
	}
	engine.args.Removal = storageMigrationRemovalOf(func() (*Sidecar, error) { return log.sidecar, nil })
	engine.args.WholeAccess = func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error) {
		return openStorageWholeAccess(ctx, log.sidecar, source, destination, sourceNeeded)
	}
	follow := func(state SidecarConfigFollowerState) {
		log.sidecar.configFollower.Store(&SidecarConfigFollower{sidecar: log.sidecar, state: NewMonitorValue(state)})
	}
	t.Cleanup(func() { log.sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })
	genesis := bytes.Repeat([]byte{3}, 32)
	removal := newStorageRemovalTest(log.holder.sidecarId, log.signer.sidecarId)
	removal.State, removal.StoreNamedAt = SidecarMigrationRunning, 0
	removal.Source.GenesisSha256, removal.Destination.GenesisSha256, removal.Destinations[0].GenesisSha256 = genesis, genesis, genesis
	removal.beginHome()
	if err := engine.save(removal); err != nil {
		t.Fatal(err)
	}
	mover := &storageHomeMover{sidecar: log.sidecar}
	waits := func(when string) {
		t.Helper()
		err := mover.GoOn(t.Context(), removal.MigrationId)
		after, getErr := engine.Get(removal.MigrationId)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if !errors.Is(err, errStorageHomeAgain) || after.State != SidecarMigrationRunning || after.Error != "" {
			t.Fatalf("%s the move back is %s, %q: %v", when, after.State, after.Error, err)
		}
	}
	log.sidecar.configFollower.Store((*SidecarConfigFollower)(nil))
	waits("before the log is asked for")
	follow(SidecarConfigFollowerCatchingUp)
	waits("while the device reads the log")

	component := newTestStorageComponent(t, log.sidecar, false)
	leg := log.sidecar.leg
	log.sidecar.leg = &sidecarConnectLeg{sidecar: log.sidecar, components: []SidecarComponent{component}}
	for name, source := range map[string]StorageStoreRef{
		"from another device": removal.Source.clone(), "from our servers": {Mode: StorageModeHosted, GenesisSha256: genesis},
	} {
		_, err := openStorageWholeAccess(t.Context(), log.sidecar, source, removal.Destination.clone(), true)
		if !storageMigrateWholeRetryable(err) || errors.Is(err, ErrStorageRefused) {
			t.Errorf("%s, a store that opens while the device reads the log: %v", name, err)
		}
	}
	log.sidecar.leg = leg

	// the log stands, and its naming is the next step of the same run
	namings := 0
	errStop := errors.New("the test ends the run here")
	engine.args.Removal = &StorageMigrationRemoval{
		Name: func(context.Context, StorageStoreRef, StorageRemovalNaming, func(nonce []byte) error) (uint64, error) {
			namings += 1
			return 9, nil
		},
	}
	engine.args.WholeAccess = func(context.Context, StorageStoreRef, StorageStoreRef, bool) (*StorageMigrationWholeAccess, error) {
		return nil, errStop
	}
	if err := mover.GoOn(t.Context(), removal.MigrationId); !errors.Is(err, errStop) || namings != 1 {
		t.Fatalf("once the device follows the log the move back names it %d times: %v", namings, err)
	}
}
