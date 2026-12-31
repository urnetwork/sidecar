//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The island a device left, open as its move's source (storage_component_source.go; §11.13.1's moves and verify rows;
// D-EVS-77), and the keys its clients start from (storage_migrate_source_keys.go). On this system's disk under the
// test's temporary directory. Synthetic values only.

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Records sidecar's mode and holder, as a join or a removal leaves them.
func setTestStorageMode(t *testing.T, sidecar *Sidecar, mode StorageMode, holderId Id) {
	t.Helper()
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(mode), &holderId
	}); err != nil {
		t.Fatal(err)
	}
}

// Joining the network's store closes the island as the store in use, and a migration that names it opens it again as a
// source, for its own ref alone; a lock closes it, the next open opens it again, a finished move still does, and the
// island taken back as the store in use closes the source first.
func TestStorageComponentKeepsTheIslandItLeftAsTheMovesSource(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, holderId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	island := component.Service()
	if island == nil {
		t.Fatal("the island did not open")
	}
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	if component.sourceService(source) != nil {
		t.Fatal("a source beside the island in use")
	}

	// joined with nothing to move: the island closes
	setTestStorageMode(t, sidecar, StorageModeNetwork, holderId)
	component.reconcile()
	if component.Service() != nil || component.sourceService(source) != nil {
		t.Fatal("the island stayed open with no move")
	}
	migration, err := sidecar.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: source,
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	component.reconcile()
	opened := component.sourceService(source)
	if opened == nil || opened.Directory() != island.Directory() || component.Service() != nil {
		t.Fatal("the move's source did not open as a source alone")
	}
	other := source.clone()
	other.GenesisSha256 = bytes.Repeat([]byte{3}, 32)
	if component.sourceService(other) != nil {
		t.Fatal("another store's ref reaches the source")
	}
	component.reconcile()
	if component.sourceService(source) != opened {
		t.Fatal("a reconcile opened the source again")
	}

	component.Locked()
	if component.sourceService(source) != nil {
		t.Fatal("the source stayed open past the lock")
	}
	// the move ended, its freed objects may still wait for the store's jobs
	migration.State = SidecarMigrationDone
	if err := sidecar.StorageMigrations().save(migration); err != nil {
		t.Fatal(err)
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.sourceService(source) == nil {
		t.Fatal("the finished move's source did not open")
	}

	// the island is the store in use again: the same directory, so the source closes first
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
	component.reconcile()
	if component.Service() == nil || component.sourceService(source) != nil {
		t.Fatal("the island did not take its directory back from the source")
	}
	component.Close()
	if component.Service() != nil || component.sourceService(source) != nil {
		t.Fatal("Close left a store open")
	}
}

// A device that joined another's store keeps the island it left open as its move's source, also once the move is done. A
// sign-out reads that island and leaves it open: while the move goes on it names the move, and then it reads the island as
// it did while that was in use, and says that nobody else has what it holds.
func TestASignOutReadsTheIslandThatAMoveKeepsOpen(t *testing.T) {
	// an island that holds nothing of the person's isn't asked about at all
	loss := newStorageRestoreTestLossWith(t, func(net *testConfigNet) { net.createRepo("notes") })
	networkId, thisId, holderId := loss.net.networkId, loss.net.owner.sidecarId, NewId()
	genesisChain := bridge.GenesisChain(loss.net.signedGenesis)
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: genesisChain[:]}
	joined := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}
	open := func(sidecar *Sidecar) *storageComponent {
		component := newTestStorageComponent(t, sidecar, false)
		component.fs = &testListedStore{StorageFs: loss.disk, t: t, name: func() string { return storePlaceName(networkId, component.storePlaceId(networkId)) }}
		component.Opened(&SidecarStoreEnv{NetworkId: networkId, Log: sidecar.log})
		return component
	}
	component := open(loss.lost.sidecar)
	if component.Service() == nil {
		t.Fatal("the island did not open")
	}
	inUse, err := component.logoutStorage(t.Context(), networkId)
	if err != nil || inUse.State != SidecarLogoutStorageOwn || inUse.FolderCount != 1 {
		t.Fatalf("the island in use: %+v, %v", inUse, err)
	}
	component.Close()
	// what a join leaves on the device
	setTestStorageMode(t, loss.lost.sidecar, StorageModeNetwork, holderId)
	if err := loss.lost.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		used := storageStateStoreRef(joined)
		record.StoreInUse = &used
	}); err != nil {
		t.Fatal(err)
	}
	sidecar := loss.lost.restart()
	sidecar.clock = &identityTestClock{current: time.UnixMilli(loss.net.timeMs)}
	migration, err := sidecar.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: source, Destinations: []StorageStoreRef{joined},
		Repos: []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []SidecarMigrationState{migration.State, SidecarMigrationDone} {
		migration.State = state
		if err := sidecar.StorageMigrations().save(migration); err != nil {
			t.Fatal(err)
		}
		component := open(sidecar)
		opened := component.sourceService(source)
		if opened == nil || component.Service() != nil {
			t.Fatalf("a move %s: the island is open as its source %t, as the store in use %t", state, opened != nil, component.Service() != nil)
		}
		left, err := component.logoutStorage(t.Context(), networkId)
		if err != nil {
			t.Fatalf("a move %s: a sign-out can't read the island: %v", state, err)
		}
		if state == SidecarMigrationDone {
			if left.State != SidecarLogoutStorageOwn || left.FolderCount != inUse.FolderCount || left.MailboxCount != inUse.MailboxCount ||
				left.VaultCount != inUse.VaultCount || left.Moving {
				t.Fatalf("a move %s: a sign-out reads %+v, and in use it read %+v", state, left, inUse)
			}
			if err := left.refusal(&SidecarLogoutArgs{}); !errors.Is(err, ErrSidecarLogoutStorageOwn) {
				t.Errorf("a move %s: without the person's yes to the loss: %v", state, err)
			}
		} else {
			// a yes to the loss would delete what is still to move
			if left.State != SidecarLogoutStorageUnknown || !left.Moving {
				t.Fatalf("a move %s: a sign-out reads %+v and doesn't name the move", state, left)
			}
			if err := left.refusal(testLogoutDeletes); !errors.Is(err, ErrSidecarLogoutStorageUnknown) {
				t.Errorf("a move %s: with the person's yes to the loss: %v", state, err)
			}
		}
		if component.sourceService(source) != opened || opened.Context().Err() != nil {
			t.Fatalf("a move %s: the reading closed its source", state)
		}
		component.Close()
	}
}

// The key client of a device asks its own moves about a repo: one it is still bringing, or was told to leave out, it names,
// and one that is over there or that no move names it doesn't. The newest move that names a repo answers.
func TestAKeyClientKnowsWhatItsOwnMovesBring(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, holderId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	args, err := sidecar.GkmGroupClientArgs(nil)
	if err != nil {
		t.Fatal(err)
	}
	moving, left, freed, waiting, stranger := NewId(), NewId(), NewId(), NewId(), NewId()
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	destination := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}
	names := func(when string, want ...Id) {
		t.Helper()
		for name, repoId := range map[string]Id{"moving": moving, "left out": left, "freed": freed, "waiting": waiting, "of no move": stranger} {
			if got := args.OwnMove(repoId); got != slices.Contains(want, repoId) {
				t.Errorf("%s, the repo %s: its own move names it %t", when, name, got)
			}
		}
	}
	record := func(state SidecarMigrationState, repos ...*SidecarMigrationRepo) {
		t.Helper()
		if err := sidecar.StorageMigrations().save(&SidecarMigration{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated, State: state,
			Source: source, Destinations: []StorageStoreRef{destination}, Destination: &destination, Repos: repos,
		}); err != nil {
			t.Fatal(err)
		}
	}
	names("with no move")
	record(SidecarMigrationClashed,
		&SidecarMigrationRepo{RepoId: moving, Admin: true, Step: SidecarMigrationStepPlaced},
		&SidecarMigrationRepo{RepoId: left, Admin: true, Step: SidecarMigrationStepSkipped},
		&SidecarMigrationRepo{RepoId: freed, Admin: true, Step: SidecarMigrationStepFreed},
		&SidecarMigrationRepo{RepoId: waiting, Admin: true})
	names("with the store full", moving, left, waiting)
	record(SidecarMigrationDone, &SidecarMigrationRepo{RepoId: left, Admin: true, Step: SidecarMigrationStepFreed})
	names("once a later move brought the one left out", moving, waiting)
}

// The device that held the network's store until another took it, and that the log then let go, opens the store it gave
// again as a source beside its own island, now and after a restart, since that store's jobs free what went. A device
// that never held the store opens none.
func TestAStoreThatLeftItsHolderStaysOpenToFreeWhatWent(t *testing.T) {
	keeperId, gone := NewId(), storageCurrentTestGenesis("the store that went")
	state := &ConfigState{}
	copy(state.genesisChain[:], gone)
	for _, held := range []bool{true, false} {
		instance, _, _ := enrolledInstance(t)
		thisId := NewId()
		sidecar := newTestStorageSidecar(t, instance, thisId)
		inUse := storageStateStoreRef(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &keeperId, GenesisSha256: gone})
		if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.LastMode, record.LastHolderId, record.StoreInUse = string(StorageModeNetwork), &keeperId, &inUse
			if held {
				record.StoreLeft, record.StoresBeside = true, [][]byte{gone}
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := sidecar.selectNewIsland(thisId, state); err != nil {
			t.Fatal(err)
		}
		own := sidecar.SetCurrentStoreGenesis(storageCurrentTestGenesis("its own island"))
		setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
		left := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: gone}
		for range 2 {
			component := newTestStorageComponent(t, sidecar, false)
			component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
			island, source := component.Service(), component.sourceService(left)
			if island == nil || (source != nil) != held {
				t.Fatalf("held %t: its own island %+v open %t, the store it gave %t", held, own, island != nil, source != nil)
			}
			if held && source.Directory() == island.Directory() {
				t.Fatalf("both stores at %s", island.Directory())
			}
			component.Close()
		}
	}
}

// A store whose move to the hosted store freed everything is removed by that move: from its record of the directory on, the
// store that stood open as the move's source closes, and neither the finished move nor a restart opens it again.
func TestAStoreThatItsMoveRemovesIsNoSourceAnyMore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, holderId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	setTestStorageMode(t, sidecar, StorageModeNetwork, holderId)
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	source := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	migration, err := sidecar.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: source,
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	component.reconcile()
	opened := component.sourceService(source)
	if opened == nil || !component.sourceStandsAt(opened.Directory()) {
		t.Fatal("the move's source did not open")
	}
	migration.Upgrade = &SidecarMigrationToHosted{LogMoveId: NewId(), LeftStore: opened.Directory()}
	for _, state := range []SidecarMigrationState{SidecarMigrationRunning, SidecarMigrationDone} {
		migration.State = state
		if err := sidecar.StorageMigrations().save(migration); err != nil {
			t.Fatal(err)
		}
		component.reconcile()
		if component.sourceService(source) != nil || component.sourceStandsAt(opened.Directory()) {
			t.Errorf("the store stands open while its move removes it, the move %s", state)
		}
	}
	component.Locked()
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.sourceStandsAt(opened.Directory()) {
		t.Error("a restart opened the store that is gone")
	}
	component.Close()
}

// A source this device holds starts from the device's own keys: its pin, each generation as held,
// and a later generation of the same group as the device takes it; the copy stays at the source's group once the
// device's own pin moves to the destination's, and another store's clients get nothing.
func TestStorageMigrationSourceStartsFromTheDevicesKeys(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	signer := newGkmTestSigner("the source's keys")
	keys, generations := gkmTestLadder(t, signer)
	if len(generations) < 2 {
		t.Fatal("the ladder has one generation")
	}
	repoId, groupId := keys[0].RepoId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, signer.sidecarId)
	identity := &SidecarIdentity{SidecarId: signer.sidecarId, NetworkId: testNetworkId}
	held := instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace)
	scoped := instance.secrets(testNetworkId, "gkm/migrate/source")
	hold := func(count int, group Id) {
		t.Helper()
		for i := range count {
			value, err := (&gkmHeldGeneration{generation: generations[i], key: keys[i]}).encode()
			if err != nil {
				t.Fatal(err)
			}
			if err := held.Put(gkmGenerationRecordName(repoId, uint64(i+1)), value); err != nil {
				t.Fatal(err)
			}
		}
		pins := &gkmRepoPins{
			groupId: group, generation: uint64(count),
			commitment: generations[count-1].Rotate.GetCommitment(),
		}
		if err := held.Put(gkmRepoRecordName(repoId, "pins"), pins.encode()); err != nil {
			t.Fatal(err)
		}
	}
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &signer.sidecarId}
	elsewhere := NewId()
	if other, err := sidecar.storageMigrationSourceKeys(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &elsewhere}, identity, scoped); other != nil || err != nil {
		t.Fatalf("another holder's store: %v, %v", other, err)
	}
	if _, err := sidecar.storageMigrationSourceKeys(source, identity, held); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a copy into the device's own namespace: %v", err)
	}
	copies, err := sidecar.storageMigrationSourceKeys(source, identity, scoped)
	if err != nil {
		t.Fatal(err)
	}
	take := func() *gkmRepoPins {
		t.Helper()
		if err := copies.copyRepos(t.Context(), []Id{repoId, NewId()}); err != nil {
			t.Fatal(err)
		}
		pins, err := storageMigrationHeldPins(scoped, repoId)
		if err != nil {
			t.Fatal(err)
		}
		return pins
	}
	if pins := take(); pins != nil {
		t.Fatalf("a pin of a repo the device has no key of: %+v", pins)
	}
	hold(1, groupId)
	pins := take()
	if pins == nil || pins.groupId != groupId || pins.generation != 1 {
		t.Fatalf("the copied pin: %+v", pins)
	}
	hold(2, groupId)
	if pins := take(); pins.generation != 2 {
		t.Fatalf("the device's later generation was not taken: %+v", pins)
	}
	for i := range 2 {
		copied, err := storageMigrationHeldGeneration(scoped, repoId, uint64(i+1))
		if err != nil || copied == nil || copied.key == nil ||
			!bytes.Equal(copied.generation.Rotate.GetCommitment(), generations[i].Rotate.GetCommitment()) {
			t.Fatalf("generation %d of the copy: %+v, %v", i+1, copied, err)
		}
	}
	// the clients took the device's own next generation from the store, which holds no wrap of it to them
	hold(3, groupId)
	keyless, err := (&gkmHeldGeneration{generation: generations[2]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := scoped.Put(gkmGenerationRecordName(repoId, 3), keyless); err != nil {
		t.Fatal(err)
	}
	ahead := &gkmRepoPins{groupId: groupId, generation: 3, commitment: generations[2].Rotate.GetCommitment()}
	if err := scoped.Put(gkmRepoRecordName(repoId, "pins"), ahead.encode()); err != nil {
		t.Fatal(err)
	}
	if pins := take(); pins.generation != 3 {
		t.Fatalf("the copy's own pin: %+v", pins)
	}
	if copied, err := storageMigrationHeldGeneration(scoped, repoId, 3); err != nil || copied == nil || copied.key == nil {
		t.Fatalf("the newest generation's key was not taken: %+v, %v", copied, err)
	}
	// the device took the destination's group for the repo
	hold(3, NewId())
	if pins := take(); pins.groupId != groupId || pins.generation != 3 {
		t.Fatalf("the copy followed the device into another group: %+v", pins)
	}
}

// A merge's destination that is the store this device uses starts from the device's own keys of its config repo, which
// a device recovered by its words may be the only one to hold; any other store's clients, and one before the store in
// use is known, take none of them.
func TestStorageMigrationDestinationInUseStartsFromTheDevicesConfigKeys(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	signer := newGkmTestSigner("the config repo's keys")
	keys, generations := gkmTestLadder(t, signer)
	repoId, groupId := keys[0].RepoId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, signer.sidecarId)
	identity := &SidecarIdentity{SidecarId: signer.sidecarId, NetworkId: testNetworkId}
	held := instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace)
	scoped := instance.secrets(testNetworkId, "gkm/migrate/destination")
	value, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := held.Put(gkmGenerationRecordName(repoId, 1), value); err != nil {
		t.Fatal(err)
	}
	pins := &gkmRepoPins{groupId: groupId, generation: 1, commitment: generations[0].Rotate.GetCommitment()}
	if err := held.Put(gkmRepoRecordName(repoId, "pins"), pins.encode()); err != nil {
		t.Fatal(err)
	}

	used := StorageStoreRef{Mode: StorageModeIsland, HolderId: &signer.sidecarId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	other := used.clone()
	other.GenesisSha256 = bytes.Repeat([]byte{2}, 32)
	if copies, err := sidecar.storageMigrationConfigKeys(used, identity, scoped); copies != nil || err != nil {
		t.Fatalf("before the store in use is known: %v, %v", copies, err)
	}
	tracker := sidecar.storeTracker()
	func() {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.initialized, tracker.inUse = true, used.clone()
	}()
	if copies, err := sidecar.storageMigrationConfigKeys(other, identity, scoped); copies != nil || err != nil {
		t.Fatalf("a store the device does not use: %v, %v", copies, err)
	}
	copies, err := sidecar.storageMigrationConfigKeys(used, identity, scoped)
	if err != nil {
		t.Fatal(err)
	}
	if err := copies.copyRepos(t.Context(), []Id{repoId}); err != nil {
		t.Fatal(err)
	}
	copied, err := storageMigrationHeldGeneration(scoped, repoId, 1)
	if err != nil || copied == nil || copied.key == nil {
		t.Fatalf("the copied generation: %+v, %v", copied, err)
	}
	if pins, err := storageMigrationHeldPins(scoped, repoId); err != nil || pins == nil || pins.groupId != groupId {
		t.Fatalf("the copied pin: %+v, %v", pins, err)
	}
}
