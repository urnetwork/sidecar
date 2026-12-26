//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// An export merged into the store in use (storage_restore_merge.go).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §11.13.1's export read into the store in use, up to the words that open it: a phone on another device's store takes
// the export beside it, the words go to the imported store alone and leave no trace in what this device keeps for the
// store it uses, the window over they are wanted again, and at no step does the store in use change.
func TestAnExportComesInBesideTheNetworksStore(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	nasId := NewId()
	phone := newStorageRestoreTestPhoneAt(t, loss, &nasId)
	inUse := phone.inUse()
	if inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != nasId {
		t.Fatalf("the phone uses %+v", inUse)
	}
	unchanged := func(step string) {
		t.Helper()
		if now := phone.inUse(); !storageMoveSameRef(now, inUse) || !bytes.Equal(now.GenesisSha256, inUse.GenesisSha256) || phone.component.Service() != nil {
			t.Fatalf("%s: the store in use is %+v, want %+v", step, now, inUse)
		}
		if record, err := loadSidecarRecoveryRecord(phone.sidecar.currentCoreSecrets()); err != nil || record != nil {
			t.Fatalf("%s: the store in use keeps a recovery %+v, %v", step, record, err)
		}
	}

	// another move first: one held store at a time is a move's source
	engine := phone.sidecar.StorageMigrations()
	other, err := engine.Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, Destinations: []StorageStoreRef{inUse}, Repos: []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
		Source: StorageStoreRef{Mode: StorageModeIsland, HolderId: &phone.device.sidecarId, GenesisSha256: bytes.Repeat([]byte{7}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := phone.importExport(t.Context(), loss.folder); !errors.Is(err, ErrStorageRestoreMoving) {
		t.Fatalf("an import beside a move not done: %v", err)
	}
	phone.expectRestored("refused", "")
	if err := engine.withdrawMigration(other); err != nil {
		t.Fatal(err)
	}

	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("imported", StorageRestoredWords)
	unchanged("imported")
	restored, _ := phone.component.restoredService()
	record, err := phone.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	source := storageImportedRef(phone.device.sidecarId, record.StoreRestored)
	if restored == nil || phone.component.sourceService(*source) != restored || phone.component.sourceService(inUse) != nil {
		t.Fatal("the imported store does not open as its move's source")
	}
	for key, content := range loss.objects {
		if read, ok := storageRestoreTestObject(t, restored, key); !ok || !bytes.Equal(read, content) {
			t.Fatalf("%s did not come back as it was", key)
		}
	}

	if result, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, recoverTestWords(t, 0x41)), SidecarActConfirmed); !errors.Is(err, ErrSidecarRecoveryUnbound) {
		t.Fatalf("another person's words: %+v, %v", result, err)
	}
	filed, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, loss.words), SidecarActConfirmed)
	if err != nil || filed.Entry == nil || filed.Phase != SidecarRecoveryPending ||
		filed.ActivatesAfter.Before(phone.clock.Now().Add(DefaultConfigRecoverySettings().Window)) {
		t.Fatalf("filed: %+v, %v", filed, err)
	}
	phone.expectRestored("filed", StorageRestoredWindow)
	phone.pass()
	unchanged("inside the window")

	phone.reopen()
	phone.expectRestored("opened again inside the window", StorageRestoredWindow)
	phone.clock.advance(DefaultConfigRecoverySettings().Window + time.Minute)
	restored, _ = phone.component.restoredService()
	if err := restored.logTicks.activate(t.Context(), filed.StatementId); err != nil {
		t.Fatal(err)
	}
	phone.pass()
	phone.expectRestored("admitted", StorageRestoredWords)
	unchanged("admitted")

	// given up, nothing of it stays but the export
	records := phone.sidecar.storageMigrationSecrets(phone.networkId, storageMigrationScopeDigest(*source))
	if kept, err := loadSidecarRecoveryRecord(records); err != nil || kept == nil {
		t.Fatalf("the import keeps its recovery as %+v, %v", kept, err)
	}
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("given up", "")
	if names, err := records.List(""); err != nil || len(names) != 0 {
		t.Fatalf("given up, the import's keychain names stay: %d, %v", len(names), err)
	}
	for _, entry := range phone.restoredNames(loss) {
		if entry.Name != storageLockName {
			t.Errorf("%s stayed behind", entry.Name)
		}
	}
	unchanged("given up")
}

// A phone that has just started has not read the store it uses yet: an export comes in beside the network's store all the
// same, which storage.state keeps from before the start.
func TestAnExportComesInRightAfterARestart(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	nasId := NewId()
	phone := newStorageRestoreTestPhoneAt(t, loss, &nasId)
	phone.reopen()
	if inUse, initialized := phone.sidecar.storageJoinInUse(); initialized {
		t.Fatalf("the start read the store in use: %+v", inUse)
	}
	if !phone.sidecar.storageImportsIntoUse() {
		t.Fatal("before the first read of the store in use an export does not come in beside it")
	}
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("imported", StorageRestoredWords)
	if inUse := phone.inUse(); inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != nasId {
		t.Fatalf("the phone uses %+v", inUse)
	}
}

// The authority of a config follower that stands as its verified state is first asked for, its own first read of the
// store in use (SidecarConfigFollower.anchor) just before that.
type storageRestoreTestFollower struct {
	*storageJoinTestAuthority
	sidecar *Sidecar
	stood   atomic.Bool
}

func (self *storageRestoreTestFollower) configVerifiedState() *ConfigState {
	if self.stood.CompareAndSwap(false, true) {
		self.sidecar.RefreshCurrentStore()
	}
	return self.storageJoinTestAuthority.configVerifiedState()
}

// Words typed right after a restart open the import beside the start of this device's config follower, which reads the
// store in use for the first time, and stands, between any two of their steps. The import's repos go to the network's
// store all the same, and not to a ref that names no holder, which is the hosted store.
func TestAnImportGoesToTheStoreInUseAsTheFollowerStands(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	nasId := NewId()
	phone := newStorageRestoreTestPhoneAt(t, loss, &nasId)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.reopen()
	follower := &storageRestoreTestFollower{
		storageJoinTestAuthority: &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: phone.own.log.State()},
		sidecar:                  phone.sidecar,
	}
	phone.sidecar.setAuthority(follower)
	if inUse, initialized := phone.sidecar.storageJoinInUse(); initialized || follower.stood.Load() {
		t.Fatalf("the start read the store in use: %+v", inUse)
	}
	destination, err := phone.sidecar.importDestination()
	if err != nil {
		t.Fatal(err)
	}
	if _, initialized := phone.sidecar.storageJoinInUse(); !initialized || !follower.stood.Load() {
		t.Fatal("the follower did not stand beside the words")
	}
	want := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nasId, GenesisSha256: storageJoinTestGenesis(phone.own)}
	if !storageMoveSameRef(destination, want) {
		t.Fatalf("the import's repos go to %+v, want %+v", destination, want)
	}
}

// Once the import is recorded as a move, its store is that move's source and no longer one that waits for words: at
// the next reconcile, as after a kill right behind the record, and after a restart. The same export brings nothing in
// a second time. The device that holds the network's store keeps it open beside.
func TestAnImportedStoreBecomesItsMovesSource(t *testing.T) {
	for _, holds := range []bool{false, true} {
		func() {
			defer nameTestCase(t, fmt.Sprintf("holder=%t", holds))()
			testImportedStoreIsItsMovesSource(t, holds)
		}()
	}
}

// One way of the move above: holds says whether the device holds a store of its own, and not another device.
func testImportedStoreIsItsMovesSource(t *testing.T, holds bool) {
	loss := newStorageRestoreTestLoss(t)
	holderId := NewId()
	if holds {
		holderId = Id{}
	}
	phone := newStorageRestoreTestPhoneAt(t, loss, &holderId)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	record, err := phone.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	source := storageImportedRef(phone.device.sidecarId, record.StoreRestored)
	if _, err := phone.sidecar.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationImport, Source: *source, Destinations: []StorageStoreRef{phone.inUse()},
		Repos: []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}}, SourceExportMillis: record.StoreRestored.ExportTimeMs,
	}); err != nil {
		t.Fatal(err)
	}
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); !errors.Is(err, ErrStorageRestoreInUse) {
		t.Fatalf("giving up a store right behind its move's record: %v", err)
	}

	expect := func(step string) {
		t.Helper()
		phone.expectRestored(step, "")
		if current := phone.component.Service(); (current != nil) != holds || holds && current.Directory() == StorageStoreDirectoryName(phone.networkId, storageJoinTestGenesis(loss.net)) {
			t.Fatalf("%s: a store in use is open: %t", step, current != nil)
		}
		service := phone.component.sourceService(*source)
		if beside, _ := phone.component.restoredService(); beside != nil || service == nil ||
			service.Directory() != StorageStoreDirectoryName(phone.networkId, storageJoinTestGenesis(loss.net)) {
			t.Fatalf("%s: the move's source is open: %t, a restored store: %t", step, service != nil, beside != nil)
		}
		for key, content := range loss.objects {
			if read, ok := storageRestoreTestObject(t, service, key); !ok || !bytes.Equal(read, content) {
				t.Fatalf("%s: %s is not in the move's source", step, key)
			}
		}
	}
	phone.component.reconcile()
	expect("recorded")
	phone.reopen()
	expect("opened again")
	if err := phone.importExport(t.Context(), loss.folder); !errors.Is(err, ErrStorageRestoreHere) {
		t.Fatalf("the export a second time: %v", err)
	}
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); !errors.Is(err, ErrStorageRestoreAbsent) {
		t.Fatalf("giving up a move's source: %v", err)
	}
}

// A device on the hosted store takes no export of another log, and keeps nothing of it.
func TestTheHostedStoreTakesNoExportOfAnotherLog(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	nasId := NewId()
	phone := newStorageRestoreTestPhoneAt(t, loss, &nasId)
	tracker := phone.sidecar.storeTracker()
	tracker.stateLock.Lock()
	// read, as after a run's first read of the store in use: until then storage.state's record of it answers
	tracker.initialized, tracker.inUse = true, StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: storageJoinTestGenesis(phone.own)}
	tracker.stateLock.Unlock()
	offer, err := phone.sidecar.StorageImport(t.Context(), loss.folder, SidecarActConfirmed)
	if err == nil {
		err = phone.sidecar.StorageRestoreExport(t.Context(), offer, SidecarActConfirmed)
		offer.Reader.Close()
	}
	// the check already holds the export to the log in use, of which it is no copy
	if !errors.Is(err, ErrStorageRestoreElsewhere) && !errors.Is(err, ErrStorageExportInvalid) {
		t.Errorf("an import on the hosted store: %v", err)
	}
	phone.expectRestored("on the hosted store", "")
}

// A device the export's log admits already files nothing there: the words are held to its member's binding, and the
// store opens with keys this device still has of it, or not at all.
func TestAnExportOfAStoreThisDeviceUsedFilesNothing(t *testing.T) {
	loss := newStorageRestoreTestLoss(t, "new phone")
	nasId := NewId()
	phone := newStorageRestoreTestPhoneAt(t, loss, &nasId)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	record, err := phone.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	store := &storageJoinRecoveryStore{sidecar: phone.sidecar, entry: storageRestoredEntry(phone.device.sidecarId, record.StoreRestored)}
	if err := store.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	tip := store.Pin().GetVersion()
	if result, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, recoverTestWords(t, 0x41)), SidecarActConfirmed); !errors.Is(err, ErrSidecarRecoveryUnbound) {
		t.Fatalf("another person's words: %+v, %v", result, err)
	}
	// this phone never held that store's keys
	if result, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, loss.words), SidecarActConfirmed); err == nil || errors.Is(err, ErrSidecarRecoveryAdmitted) {
		t.Fatalf("a store without its keys: %+v, %v", result, err)
	}
	if err := store.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	if now := store.Pin().GetVersion(); now != tip {
		t.Errorf("the words took the export's log from %d to %d", tip, now)
	}
	if _, waiting := phone.component.restoredService(); waiting == nil {
		t.Error("words that opened nothing ended the restore's wait for other devices' later entries")
	}
	phone.expectRestored("still closed", StorageRestoredWords)
	if migrations, err := phone.sidecar.StorageMigrations().List(); err != nil || len(migrations) != 0 {
		t.Errorf("a closed store's move is recorded: %d, %v", len(migrations), err)
	}
}

// A device the export's log admits already files nothing with the words, so nothing of theirs ends the restore's wait
// for other devices' later entries, during which that log takes no entry. The wait ends as the device makes itself an
// admin there, the first entry of its own, and stays ended.
func TestADeviceAnImportAdmitsBecomesItsReposAdmin(t *testing.T) {
	repoId := Id{}
	loss := newStorageRestoreTestLossWith(t, func(net *testConfigNet) { repoId = net.createRepo("notes") }, "new phone")
	nasId := NewId()
	phone := newStorageRestoreTestPhoneAt(t, loss, &nasId)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	record, err := phone.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	clients := phone.importClients(loss, storageImportedRef(phone.device.sidecarId, record.StoreRestored))

	admin := &protocol.RepoAdmin{
		RepoId: repoId.Bytes(), SidecarId: phone.device.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	}
	refused := &SidecarApiError{}
	if err := clients.file(t.Context(), bridge.SignedType_SIGNED_REPO_ADMIN, admin); !errors.As(err, &refused) || refused.Code != SidecarApiCodeRestoreRequired {
		t.Fatalf("an entry while the restore waits: %v", err)
	}
	repos, err := phone.sidecar.administerImported(t.Context(), clients, phone.device.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(repos, func(repo *SidecarMigrationRepo) bool { return repo.RepoId == repoId && repo.Admin }) {
		t.Errorf("the device is no admin of the export's repo: %+v", repos)
	}
	phone.reopen()
	if service, waiting := phone.component.restoredService(); service == nil || waiting != nil {
		t.Errorf("opened again, the imported store is open: %t, and waits: %t", service != nil, waiting != nil)
	}
}

// The clients of the imported store source on a phone its log admits, as the words leave them open: over that store's
// own log, with the phone's identity key in its keychain. The heads are the lost network's, whose repos the export of a
// test holds no files of.
func (self *storageRestoreTestPhone) importClients(loss *storageRestoreTestLoss, source *StorageStoreRef) *StorageMigrationStoreClients {
	self.t.Helper()
	func() {
		self.sidecar.stateLock.Lock()
		defer self.sidecar.stateLock.Unlock()
		self.sidecar.lifecycle.state = SidecarStateOffline
	}()
	_, clientSeed := testBindingSeeds()
	keys := &sidecarIdentityKeys{identitySeed: self.device.key.Seed(), clientKeySeed: clientSeed}
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: self.networkId, SidecarId: self.device.sidecarId, ClientId: NewId(), Generation: 1, IssuedAt: self.clock.Now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(self.sidecar.currentCoreSecrets(), keys, binding); err != nil {
		self.t.Fatal(err)
	}
	log, err := self.sidecar.StoreHandle(*source).LogClient()
	if err != nil {
		self.t.Fatal(err)
	}
	projection := &storageMigrationProjection{reader: log, genesis: bridge.GenesisChain(loss.net.signedGenesis)}
	settings := DefaultConfigClientSettings()
	settings.LogSettings = testConfigLogSettings()
	settings.Log = NewNoopLogger()
	config, err := NewConfigClient(self.t.Context(), &ConfigClientArgs{
		NetworkId: self.networkId, GenesisChain: projection.genesis, Projection: projection.withSigningKeys(),
		Heads: newTestConfigHeadReader(loss.net), Store: newTestConfigClientStore(), Gkm: &testConfigGkm{},
		Clock: self.clock, Settings: settings,
		beforeWork: func(ctx context.Context) (func(), error) {
			// each refresh follows the log itself, as in production
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(config.Close)
	return &StorageMigrationStoreClients{
		Config: config, Log: log, projection: projection,
		driver: storageMigrationDriver{ctx: self.t.Context(), sidecar: self.sidecar, expected: self.sidecar.currentIdentity()},
	}
}
