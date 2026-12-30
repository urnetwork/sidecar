//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The storage's way into an enclave and out of one as a person meets it: which places the page names, the move's record as
// it is begun and gone on with, and the second leg to our servers.
package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a person's page would name while holder has the storage: enclaves as "enclave", our servers as "servers", this
// device as "this", and any other as "device".
func testHomePlaces(log *storeDesignationLogTest, holder testConfigDevice) []string {
	state := log.net.log.State()
	mover, names := &storageHomeMover{sidecar: log.sidecar}, []string{}
	for _, place := range mover.places(context.Background(), &storageHomeStanding{
		identity: log.sidecar.currentIdentity(), state: state, inUse: storageHomeRef(state, holder.sidecarId),
	}) {
		switch {
		case place.Enclave:
			names = append(names, "enclave")
		case place.Servers:
			names = append(names, "servers")
		case place.This:
			names = append(names, "this")
		default:
			names = append(names, "device")
		}
	}
	return names
}

// While the holder's storage goes to our servers, and until its store is cleaned up, the log says so, and no device of the
// network that still uses that store moves it to another one, or home from our servers, where it isn't alone yet. A yes to
// what was shown before that names nobody.
func TestAStorageOnItsWayToOurServersGoesNowhereElse(t *testing.T) {
	log := newStoreDesignationLogTest(t)
	log.bringsFiles(t)
	log.sidecar.leg = &sidecarConnectLeg{sidecar: log.sidecar, components: []SidecarComponent{newTestStorageComponent(t, log.sidecar, false)}}
	refuses := evsRefusingHandler(t, http.StatusNotFound, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}, nil)
	client := newEvsTestClient(t, refuses, newEvsTestStore(t)).client
	log.sidecar.StorageMigrations().args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) { return client, nil }
	tracker := log.sidecar.storeTracker()
	func() {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.inUse, tracker.initialized = storageHomeRef(log.net.log.State(), log.holder.sidecarId), true
	}()
	mover := &storageHomeMover{sidecar: log.sidecar}
	before, err := mover.Look(t.Context(), StorageHomeToDevice)
	if err != nil || before == nil || before.Blocked != "" || len(before.Places) == 0 {
		t.Fatalf("before the move: %+v, %v", before, err)
	}
	log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.net.hostedIndexerSet(log.holder, false))
	log.follow()
	posts := len(log.deltaApi.postsSoFar())
	for _, direction := range []StorageHomeDirection{StorageHomeToDevice, StorageHomeToEnclave, StorageHomeFromServers} {
		if look, err := mover.Look(t.Context(), direction); err != nil || look == nil || look.Blocked != StorageMoveBlockedBusy {
			t.Errorf("on its way to our servers it is offered the way %s: %+v, %v", direction, look, err)
		}
	}
	if _, err := mover.Agree(t.Context(), before, before.Places[0], SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationUnknown) || len(log.deltaApi.postsSoFar()) != posts {
		t.Errorf("a yes from before the move: %v, and %d statements signed", err, len(log.deltaApi.postsSoFar())-posts)
	}
}

func TestThePageNamesAnEnclaveWhereItsMoveCanBeMade(t *testing.T) {
	var enclave testConfigDevice
	log := newStoreDesignationLogTestAfter(t, func(net *testConfigNet) {
		enclaves := newTestEnclaveNetOn(t, net)
		enclave = admitTestStoreEnclave(enclaves, "an enclave")
		// one without a disk that lasts is no place
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, enclaves.indexerEnclaveAdmission(enclaves.incarnation("no disk"), testConfigId("no disk")))
	})
	endOf := EnclaveStoreEndOf
	t.Cleanup(func() { EnclaveStoreEndOf = endOf })
	ends := func(end *EnclaveStoreEnd) {
		EnclaveStoreEndOf = func(_ context.Context, _ *Sidecar, sidecarId Id) (*EnclaveStoreEnd, error) {
			if sidecarId != enclave.sidecarId {
				return nil, nil
			}
			return end, nil
		}
	}
	stack := func(held bool) {
		if held {
			ends(&EnclaveStoreEnd{Renews: true})
		} else {
			ends(nil)
		}
	}
	require := func(name string, holder testConfigDevice, want ...string) {
		t.Helper()
		// the owner's own device of the fixture is a device of the person's too
		if places := testHomePlaces(log, holder); !slices.Equal(places, want) {
			t.Fatalf("%s: %v, not %v", name, places, want)
		}
	}
	stack(true)
	require("on a device that has the enclave's cloud", log.holder, "this", "device", "device", "enclave")
	stack(false)
	require("on a device that doesn't", log.holder, "this", "device", "device")
	now := log.sidecar.clock.Now()
	ends(&EnclaveStoreEnd{AtMs: now.Add(-time.Hour).UnixMilli()})
	require("one whose last day has passed", log.holder, "this", "device", "device")
	ends(&EnclaveStoreEnd{})
	require("one whose last day nobody knows", log.holder, "this", "device", "device")
	ends(&EnclaveStoreEnd{AtMs: now.Add(time.Hour).UnixMilli()})
	require("one that has a last day", log.holder, "this", "device", "device", "enclave")
	stack(true)
	open := &QuotaLimits{Tier: storageTierCommunity, StorageMoveOpen: true}
	log.sidecar.setStorageLimits(open)
	require("our servers, while no enclave has it", log.holder, "this", "device", "device", "enclave")

	// out of the enclave: to every device, by way of this one to our servers where they take it, and into no other enclave
	log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.net.storeIndexerSet(enclave))
	retire := log.net.storeIndexerSet(log.holder)
	retire.Store, retire.Retire = false, true
	log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire)
	admitTestStoreEnclave(&testEnclaveNet{testConfigNet: log.net}, "another enclave")
	require("while an enclave has it", enclave, "this", "servers", "device", "device", "device")
	log.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	require("while our servers take none", enclave, "this", "device", "device", "device")

	// an enclave's disk opens for no Team's
	team := newStoreDesignationLogTestAfter(t, func(net *testConfigNet) {
		admitTestStoreEnclave(newTestEnclaveNetOn(t, net), "an enclave")
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId("the directory").Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
		})
	})
	if places := testHomePlaces(team, team.holder); slices.Contains(places, "enclave") {
		t.Fatalf("a Team's storage: %v", places)
	}
}

// The move is recorded once, whoever asks. An enclave that began again before the log was held for it is met at its next
// start, one that stopped goes on by a person's yes alone, and one that was allowed to open is never sent another way.
func TestAMoveIntoAnEnclaveGoesOnByItsRecord(t *testing.T) {
	log := newStoreDesignationLogTest(t)
	// as every enrolled device, it has a disk for the move's record
	networkId := log.sidecar.currentIdentity().NetworkId
	log.sidecar.instance, _ = newIdentityTestSecrets(t, networkId)
	log.sidecar.networkId = &networkId
	installTestStorageNoMerge(t, log.sidecar)
	engine, state, ctx := log.sidecar.StorageMigrations(), log.net.log.State(), t.Context()
	inUse, tagId, firstId, nextId := storageHomeRef(state, log.signer.sidecarId), NewId(), NewId(), NewId()
	repos := []*SidecarMigrationRepo{{RepoId: testConfigId("a folder"), Admin: true}}
	begin := func(startId Id, repos []*SidecarMigrationRepo) *SidecarMigration {
		t.Helper()
		if _, err := log.sidecar.beginStorePush(ctx, engine, state, inUse, startId, tagId, repos); err != nil {
			t.Fatal(err)
		}
		migrations, err := engine.List()
		if err != nil || len(migrations) != 1 {
			t.Fatalf("%d moves stand, %v", len(migrations), err)
		}
		return migrations[0]
	}
	change := func(migrationId Id, change func(migration *SidecarMigration)) {
		t.Helper()
		if _, err := engine.updateRecord(migrationId, change); err != nil {
			t.Fatal(err)
		}
	}
	goesTo := func(migration *SidecarMigration, startId Id) {
		t.Helper()
		if enclave := migration.pushedInto(); enclave == nil || enclave.TagId != tagId || enclave.FirstId != startId ||
			storageMigrateHolder(*migration.Destination) != startId || migration.Home.Direction != StorageHomeToEnclave {
			t.Fatalf("the move goes to %+v, not %v", migration.Home, startId)
		}
	}
	migration := begin(firstId, repos)
	goesTo(migration, firstId)
	if again := begin(firstId, nil); again.MigrationId != migration.MigrationId || again.State != SidecarMigrationRunning {
		t.Fatalf("a pass began another move: %+v", again)
	}
	goesTo(begin(nextId, nil), nextId)

	// stopped, it waits for the person
	change(migration.MigrationId, func(migration *SidecarMigration) {
		migration.State, migration.Error = SidecarMigrationFailed, ErrStorageEnclaveUnconfirmed.Error()
	})
	if stopped := begin(nextId, nil); stopped.State != SidecarMigrationFailed || StorageEnclaveStopped(stopped) != StorageRefusalEnclaveUnconfirmed {
		t.Fatalf("a pass went on with a move that had stopped: %+v", stopped)
	}
	if yes := begin(nextId, repos); yes.State != SidecarMigrationRunning || yes.Error != "" || StorageEnclaveStopped(yes) != "" {
		t.Fatalf("the person's yes: %+v", yes)
	}

	// held and allowed to open: the next start is the proof, and never another destination
	change(migration.MigrationId, func(migration *SidecarMigration) {
		migration.Home.Enclave.Ready, migration.Home.Enclave.HeldAtMs, migration.Home.Enclave.Allowed = true, 1, true
	})
	goesTo(begin(firstId, nil), nextId)
	if open, err := engine.Get(migration.MigrationId); err != nil || open.HomeCancels() || !open.EnclaveRestarts() {
		t.Fatalf("a move whose enclave may open is taken back: %+v, %v", open, err)
	}
}

// A person's yes to our servers, out of an enclave, is one yes to two legs: the second begins by itself once the storage is
// on this device. Whatever it would have to ask of the person it leaves to the page, and it is tried again only while our
// servers don't answer.
func TestTheWayToOurServersGoesOnByItself(t *testing.T) {
	for name, c := range map[string]struct {
		change     func(mover *testStorageMover)
		begins     bool
		triedAgain bool
	}{
		"to servers that take it":      {change: func(mover *testStorageMover) { mover.look = &StorageTeamLook{} }, begins: true},
		"with a device to let in":      {change: func(mover *testStorageMover) { mover.look = &StorageTeamLook{LetIn: []StorageTeamDevice{{}}} }},
		"with a second yes to ask for": {change: func(mover *testStorageMover) { mover.look = &StorageTeamLook{NeedsSecond: true} }},
		"without a plan":               {change: func(mover *testStorageMover) { mover.look = &StorageTeamLook{Blocked: StorageMoveBlockedOwner} }},
		"with nothing left to move":    {change: func(mover *testStorageMover) {}},
		"while our servers are away":   {change: func(mover *testStorageMover) { mover.look = &StorageTeamLook{Blocked: StorageMoveBlockedServer} }, triedAgain: true},
		"while the connection is away": {change: func(mover *testStorageMover) { mover.look = &StorageTeamLook{Blocked: StorageMoveBlockedConnection} }, triedAgain: true},
		"while the look has no answer": {change: func(mover *testStorageMover) { mover.lookErr = ErrStorageMoveAway }, triedAgain: true},
		"with a rule in the way":       {change: func(mover *testStorageMover) { mover.lookErr = errors.New("a rule in the way") }},
	} {
		moves, _, up := newTestStorageHomes(t, nil)
		home := testStorageHome(StorageHomeToDevice)
		home.State, home.Home.ThenUp = SidecarMigrationDone, true
		if err := up.engine.save(home); err != nil {
			t.Fatal(err)
		}
		up.set(func() { c.change(up) })
		begun, _ := moves.upNext(t.Context())
		if (begun != nil) != c.begins || (len(up.agreed) == 1) != c.begins {
			t.Errorf("%s: %+v, agreed to %d", name, begun, len(up.agreed))
		}
		kept, err := up.engine.Get(home.MigrationId)
		if err != nil || kept.Home.ThenUp != c.triedAgain {
			t.Errorf("%s: the second leg is still wanted %t, %v", name, kept.Home.ThenUp, err)
		}
		if again, _ := moves.upNext(t.Context()); again != nil {
			t.Errorf("%s: the second leg began twice", name)
		}
	}
	// a move that only came home begins none
	moves, _, up := newTestStorageHomes(t, nil)
	home := testStorageHome(StorageHomeToDevice)
	home.State = SidecarMigrationDone
	if err := up.engine.save(home); err != nil {
		t.Fatal(err)
	}
	up.set(func() { up.look = &StorageTeamLook{} })
	if begun, err := moves.upNext(t.Context()); begun != nil || err != nil {
		t.Fatalf("a move home went on to our servers: %+v, %v", begun, err)
	}
}
