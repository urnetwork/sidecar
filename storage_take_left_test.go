//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The device that had the network's storage goes on with it once its new place is lost (storage_take_left.go): only by an
// Owner's yes with the lost one signed out first, with every folder open that a move had closed, and to the same end
// wherever it is cut off.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// storageTakeTestCopy's network and silent holder, on the device whose own store the storage was in before: its log was
// stopped for that holder at copiedThrough, and its folders stand as a move left them in the middle.
type storageTakeTestLeft struct {
	*storageTakeTestCopy
	service *StorageService
	moveId  Id
	closed  Id
	open    Id
	freed   Id
	merged  Id
}

// The device under its own store, connected: our servers say that they have no log of the network's. Until they said it, a
// store's first entry waits for them, for a minute after it opened (ConfigSequencer.askHosted).
type storageTakeTestHost struct {
	storageHeldHost
}

// See StorageHeldHost: no log, and no reservation of one.
func (self storageTakeTestHost) HostedLog(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error) {
	return ConfigHostedLog{State: ConfigHostedLogNone}, nil
}

func newStorageTakeTestLeft(t *testing.T, readsPastStop bool) *storageTakeTestLeft {
	t.Helper()
	take := &storageTakeTestLeft{
		storageTakeTestCopy: newStorageTakeTestCopy(t, readsPastStop), moveId: NewId(), closed: NewId(), open: NewId(), freed: NewId(), merged: NewId(),
	}
	sidecar, networkId := take.device.sidecar, take.world.net.networkId
	component := sidecar.storageComponent()
	held, err := component.keeper().OpenHeld(t.Context(), &StorageHeldArgs{
		NetworkId: networkId, GenesisSha256: storageJoinTestGenesis(take.world.net), Settings: sidecar.storageSettings(), Network: true,
		Host: storageTakeTestHost{storageHeldHost: storageHeldHost{sidecar: sidecar}},
	})
	if err != nil {
		t.Fatal(err)
	}
	take.service = held.(*StorageService)
	cluster := take.cluster()
	for key, content := range take.source().contents {
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, []byte(content), nil); err != nil {
			t.Fatal(err)
		}
	}
	for repoId, state := range map[Id]protocol.EvsRepoState{
		take.closed: protocol.EvsRepoState_EVS_REPO_MOVING, take.open: protocol.EvsRepoState_EVS_REPO_ACTIVE,
		take.freed: protocol.EvsRepoState_EVS_REPO_MOVED, take.merged: protocol.EvsRepoState_EVS_REPO_MOVING,
	} {
		object := evsTestRepoObject(state, "")
		object.RepoId, object.NetworkId, object.StateMs = repoId.Bytes(), networkId.Bytes(), 5
		if state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
			object.MigrationId = take.moveId.Bytes()
		}
		if state == protocol.EvsRepoState_EVS_REPO_MOVED {
			object.MovedTo = protocol.EvsStoreMode_EVS_STORE_NETWORK
		}
		if repoId == take.merged {
			object.MigrationSourceCut = NewId().Bytes()
		}
		content, err := MarshalEvsRepoObject(object)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.PutIfNoneMatch(t.Context(), EvsRepoObjectKey(repoId), content, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := take.service.ConfigSequencer().StopMoved(t.Context(), networkId, take.world.holder.sidecarId); err != nil {
		t.Fatal(err)
	}
	component.stateLock.Lock()
	component.service, component.network = take.service, true
	component.stateLock.Unlock()
	if err := errors.Join(
		sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = true }),
		sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error { record.Own = nil; return nil }),
	); err != nil {
		t.Fatal(err)
	}
	sidecar.storageCopies().setOwn(nil)
	take.designate()
	return take
}

func (self *storageTakeTestLeft) cluster() BlobCluster {
	self.t.Helper()
	cluster, err := self.service.backend.BlobStore().FirstCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	return cluster
}

func (self *storageTakeTestLeft) object(repoId Id) *protocol.EvsRepoObject {
	self.t.Helper()
	object, _, err := ReadEvsRepoObject(self.t.Context(), self.cluster(), repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	return object
}

func (self *storageTakeTestLeft) moved() *ConfigSequencerMoved {
	self.t.Helper()
	moved, err := self.service.ConfigSequencer().MovedTo(self.t.Context(), self.world.net.networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	return moved
}

// A yes to what this device has now.
func (self *storageTakeTestLeft) askLeft() *storageTakeAsk {
	self.t.Helper()
	answer, _, err := self.device.sidecar.readStorageLeft(self.t.Context())
	if err != nil || answer == nil {
		self.t.Fatalf("this device has nothing of the storage: %v", err)
	}
	self.answer = answer
	ask := self.ask()
	ask.Left, ask.HolderEnded = true, true
	return ask
}

// What the device says of the storage from before the move: each folder that is whole, closed or not, but none that was freed
// or that a merge closed, as of when the first one closed. A page's mark holds until one of them changes.
func TestTheOldDeviceSaysWhatItStillHas(t *testing.T) {
	take := newStorageTakeTestLeft(t, false)
	sidecar := take.device.sidecar
	answer, left, err := sidecar.readStorageLeft(t.Context())
	if err != nil || answer == nil {
		t.Fatalf("nothing: %v", err)
	}
	held := []Id{take.closed, take.open}
	slices.SortFunc(held, Id.Cmp)
	if answer.State != StorageCopyLeft || !answer.ReposNamed || !bytes.Equal(answer.RepoIds, append(held[0].Bytes(), held[1].Bytes()...)) || answer.CurrentAtMs != 5 {
		t.Fatalf("the answer: %+v", answer)
	}
	if left.HolderId != take.world.holder.sidecarId {
		t.Fatalf("the log is stopped for %s", left.HolderId)
	}
	mark := storageCopyMissingMark(answer, nil)
	later := *answer
	later.CurrentAtMs += 1
	if storageCopyMissingMark(&later, nil) != mark {
		t.Error("the mark changes with the time alone")
	}
	if _, err := openStorageFormerFolders(t.Context(), take.cluster(), time.UnixMilli(9), nil); err != nil {
		t.Fatal(err)
	}
	if changed, _, err := sidecar.readStorageLeft(t.Context()); err != nil || storageCopyMissingMark(changed, nil) == mark {
		t.Errorf("a folder that changed leaves the mark as it was: %v", err)
	}
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = false }); err != nil {
		t.Fatal(err)
	}
	if answer, _, err := sidecar.readStorageLeft(t.Context()); err != nil || answer != nil {
		t.Errorf("a device that gave no storage away has %+v, %v", answer, err)
	}
}

// The storage that this device gave whole to another one is nobody's here once its last folder went there, which the store
// itself says: a sign-out asks nothing about it then, and the page before it names nothing. Until then, and while it is on
// its way back, both hold on to it, though the move's record ended as this device's clients went over.
func TestASignOutAsksNothingOfAStorageThatWentToAnotherDevice(t *testing.T) {
	take := newStorageTakeTestLeft(t, false)
	ctx, sidecar, networkId := t.Context(), take.device.sidecar, take.world.net.networkId
	component, thisId, holderId := sidecar.storageComponent(), sidecar.currentIdentity().SidecarId, take.world.holder.sidecarId
	here := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: storageJoinTestGenesis(take.world.net)}
	there := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: here.GenesisSha256}
	save := func(migration *SidecarMigration) {
		t.Helper()
		if err := sidecar.StorageMigrations().save(migration); err != nil {
			t.Fatal(err)
		}
	}
	save(&SidecarMigration{
		MigrationId: take.moveId, Whole: true, State: SidecarMigrationDone, Source: here, Destination: &there,
		Home: &SidecarMigrationHome{Direction: StorageHomeToDevice, Stage: StorageHomeStageClear, Committed: true, Elsewhere: true},
		Repos: []*SidecarMigrationRepo{
			{RepoId: take.closed, Kind: protocol.RepoKind_REPO_KIND_GENERAL}, {RepoId: take.open, Kind: protocol.RepoKind_REPO_KIND_GENERAL},
		},
	})
	goes := func(repoId Id) {
		t.Helper()
		object, etag, err := ReadEvsRepoObject(ctx, take.cluster(), repoId)
		if err != nil {
			t.Fatal(err)
		}
		object.State, object.MigrationId = protocol.EvsRepoState_EVS_REPO_MOVED, take.moveId.Bytes()
		object.MovedTo = protocol.EvsStoreMode_EVS_STORE_NETWORK
		content, err := MarshalEvsRepoObject(object)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := take.cluster().PutIfMatch(ctx, EvsRepoObjectKey(repoId), etag, content, nil); err != nil {
			t.Fatal(err)
		}
	}
	reads := func(when string, want SidecarLogoutStorageState, wantNamed int) {
		t.Helper()
		if held, err := component.readHeldStore(ctx, networkId); err != nil || held.State != want {
			t.Errorf("%s a sign-out reads %+v, %v", when, held, err)
		}
		migrations, err := sidecar.logoutMigrations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if named := logoutOnlyCopies(thisId, &SidecarStorageState{}, nil, migrations, func(Id) bool { return false }); len(named) != wantNamed {
			t.Errorf("%s the page names %d folders that are only here, not %d", when, len(named), wantNamed)
		}
	}
	reads("with two folders on their way", SidecarLogoutStorageShared, 2)
	goes(take.open)
	reads("with one folder on its way", SidecarLogoutStorageShared, 2)
	goes(take.closed)
	reads("once every folder went", SidecarLogoutStorageNone, 0)
	save(&SidecarMigration{
		MigrationId: NewId(), Whole: true, State: SidecarMigrationRunning, Source: there, Destination: &here,
		Home: &SidecarMigrationHome{Direction: StorageHomeToDevice, Stage: StorageHomeStageArrive, Committed: true},
	})
	reads("on its way back", SidecarLogoutStorageShared, 2)
}

// Every folder that the move had closed opens again, once, and nothing else changes.
func TestTheFoldersThatAMoveClosedOpenAgain(t *testing.T) {
	take := newStorageTakeTestLeft(t, false)
	before := map[Id]*protocol.EvsRepoObject{}
	for _, repoId := range []Id{take.open, take.freed, take.merged} {
		before[repoId] = take.object(repoId)
	}
	for _, want := range []int{1, 0} {
		if openedCount, err := openStorageFormerFolders(t.Context(), take.cluster(), time.UnixMilli(9), nil); err != nil || openedCount != want {
			t.Fatalf("%d opened, not %d: %v", openedCount, want, err)
		}
	}
	if object := take.object(take.closed); object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(object.GetMigrationId()) != 0 || object.GetStateMs() != 9 {
		t.Errorf("the closed folder is %v", object)
	}
	for repoId, object := range before {
		if !proto.Equal(take.object(repoId), object) {
			t.Errorf("%v became %v", object, take.object(repoId))
		}
	}
}

// The old device goes on: its log takes what it read since and names it, its folders open, and its record says that the store
// is its own. Cut off after any step, the next run ends the same.
func TestTheOldDeviceGoesOnWithTheStorageAcrossKills(t *testing.T) {
	for _, readsPastStop := range []bool{false, true} {
		take := newStorageTakeTestLeft(t, readsPastStop)
		sidecar, log := take.device.sidecar, take.world.net
		ask := take.askLeft()
		unsigned := *ask
		unsigned.HolderEnded = false
		if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, &unsigned); err != nil || take.record().Take != nil || take.moved() == nil {
			t.Fatalf("with the lost device signed in this one only says that it could: %+v, %v", take.record().Take, err)
		}
		stale := *ask
		stale.ContentSha256 = storageJoinTestGenesis(log)
		if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, &stale); !errors.Is(err, errStorageTakeChanged) {
			t.Fatalf("a yes to something else: %v", err)
		}
		if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, ask); err != nil {
			t.Fatal(err)
		}
		if take.object(take.closed).GetState() != protocol.EvsRepoState_EVS_REPO_MOVING || take.moved() == nil {
			t.Fatal("the yes alone changed the store")
		}
		head := (*storageStatePin)(nil)
		for _, killed := range []bool{true, false} {
			if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
				t.Fatalf("killed %t: %v", killed, err)
			}
			kept := take.record().Take
			if kept.Stage != storageTakeSwitch || kept.Head == nil || take.moved() != nil {
				t.Fatalf("the log doesn't go on: %+v", kept)
			}
			if head != nil && !bytes.Equal(kept.Head.Chain, head.Chain) {
				t.Fatalf("a second run ends at %+v in place of %+v", kept.Head, head)
			}
			if head = kept.Head; killed {
				if err := sidecar.changeStorageTake(kept, func(record *storageCopiesRecord) { record.Take.Stage, record.Take.Head = storageTakeLog, nil }); err != nil {
					t.Fatal(err)
				}
			}
		}
		state, err := take.service.ConfigSequencer().State(t.Context(), log.networkId)
		if err != nil {
			t.Fatal(err)
		}
		if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != take.keeper.sidecarId || !state.OnChain(log.log.Pin()) {
			t.Fatalf("the log names %+v", indexer)
		}
		for _, killed := range []bool{true, false} {
			if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
				t.Fatal(err)
			}
			if !take.record().Take.Placed || take.object(take.closed).GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
				t.Fatalf("the store isn't in place: %+v", take.record().Take)
			}
			if !slices.Equal(take.service.gates.InboundMigrations(), []Id{ask.TakeOverId}) {
				t.Fatal("the folders opened with no gate for what the devices still bring")
			}
			if killed {
				if err := sidecar.changeStorageTake(take.record().Take, func(record *storageCopiesRecord) { record.Take.Placed = false }); err != nil {
					t.Fatal(err)
				}
			}
		}
		stored, err := sidecar.storageStateRecord()
		if err != nil {
			t.Fatal(err)
		}
		if takeOverId, err := sidecar.storageTakeOverAt(stored, stored.storeDirectoryGenesis(ask.GenesisSha256)); err != nil || takeOverId != ask.TakeOverId {
			t.Fatalf("opened again, the store has its gate on for %s, %v", takeOverId, err)
		}
	}
}

// Cut off between two folders, the store opens again with its gate on: one of the open ones may list a drop whose cancel a
// device still brings.
func TestTheGateIsOnAcrossAKillBetweenTwoFolders(t *testing.T) {
	take := newStorageTakeTestLeft(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	component := sidecar.storageComponent()
	ask := take.askLeft()
	if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, ask); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	// the last folder by its key doesn't read, so the step ends after the first one opened
	last := Id(bytes.Repeat([]byte{0xff}, len(Id{})))
	if _, err := take.cluster().PutIfNoneMatch(t.Context(), EvsRepoObjectKey(last), []byte("no folder"), nil); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.placeStorageLeft(t.Context(), take.record().Take); err == nil {
		t.Fatal("a folder that doesn't read was opened")
	}
	if take.object(take.closed).GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || take.record().Take.Placed {
		t.Fatalf("the step wasn't cut off between two folders: %+v", take.record().Take)
	}

	if err := take.service.Close(); err != nil {
		t.Fatal(err)
	}
	stored, err := sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	takeOverId, err := sidecar.storageTakeOverAt(stored, stored.storeDirectoryGenesis(ask.GenesisSha256))
	if err != nil {
		t.Fatal(err)
	}
	held, err := component.keeper().OpenHeld(t.Context(), &StorageHeldArgs{
		NetworkId: log.networkId, GenesisSha256: storageJoinTestGenesis(log), Settings: sidecar.storageSettings(), Network: true,
		TakeOverId: takeOverId, Host: storageTakeTestHost{storageHeldHost: storageHeldHost{sidecar: sidecar}},
	})
	if err != nil {
		t.Fatal(err)
	}
	take.service = held.(*StorageService)
	component.stateLock.Lock()
	component.service = take.service
	component.stateLock.Unlock()
	if !take.service.gates.Reseed() || !slices.Equal(take.service.gates.InboundMigrations(), []Id{ask.TakeOverId}) {
		t.Fatalf("the store opened with its gate on for %v", take.service.gates.InboundMigrations())
	}
	if until, err := take.service.Backend().RawUntil(t.Context()); err != nil || until.UnixMilli() != storageRawGoing {
		t.Fatalf("what the devices bring would be judged by its date: raw until %s, %v", until, err)
	}

	if err := take.cluster().Delete(t.Context(), EvsRepoObjectKey(last)); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil || !take.record().Take.Placed {
		t.Fatalf("the next run: %+v, %v", take.record().Take, err)
	}
}

// A yes that the log here doesn't take leaves the log stopped for the lost device, and the folders closed.
func TestARefusedYesStopsTheOldDevicesLogAgain(t *testing.T) {
	take := newStorageTakeTestLeft(t, true)
	sidecar, log := take.device.sidecar, take.world.net
	before := take.moved()
	ask := take.askLeft()
	stranger := log.device("another person's device", testConfigId("a member who is no Owner"))
	log.admitMember(log.owner, testConfigId("a member who is no Owner"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	log.admitDevice(log.owner, stranger, 0)
	ask.Statements = take.statements(log.owner)
	step := func(ask *storageTakeAsk) *storageTake {
		t.Helper()
		if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, ask); err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
			t.Fatal(err)
		}
		return take.record().Take
	}
	if kept := step(ask); kept.Stage != storageTakeRefused || kept.RefusalMessage != errStorageTakeShort.Message {
		t.Fatalf("a log short of the signer's: %+v", kept)
	}
	if moved := take.moved(); moved == nil || moved.HolderId != before.HolderId || !equalConfigAdoptionPin(moved.Tip, before.Tip) {
		t.Fatalf("the log is stopped at %+v, not at %+v", moved, before)
	}

	// it went on for a moment, and nobody but the lost one may have it after a refusal
	sequencer := take.service.ConfigSequencer()
	if err := sequencer.ContinueMoved(t.Context(), log.networkId); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sequencer.stopAgain(t.Context(), log.networkId, &storageTakeLeft{HolderId: before.HolderId, MigrationId: take.moveId}); err != nil {
			t.Fatal(err)
		}
	}
	if moved := take.moved(); moved == nil || moved.HolderId != before.HolderId || moved.MigrationId != take.moveId {
		t.Fatalf("stopped again for %+v", moved)
	}
	if take.object(take.closed).GetState() != protocol.EvsRepoState_EVS_REPO_MOVING {
		t.Fatal("a refused yes opened a folder")
	}
}

// Our servers end the lost holder's sign-in before a yes goes to any device, and the yes stays nowhere where they don't. An
// enclave is lost only once somebody said that it is gone.
func TestAYesNeedsTheLostHolderGivenUp(t *testing.T) {
	take := newStorageTakeTestLeft(t, false)
	sidecar := take.device.sidecar
	copies, state := sidecar.storageCopies(), take.world.net.log.State()
	ended := []Id{}
	copies.endSignIns = func(ctx context.Context, signInIds []Id, _ *storageSuccession) error {
		ended = append(ended, signInIds...)
		return errEnclaveClientStands
	}
	endIds, _, err := sidecar.signStorageHolderEnd(t.Context(), state, take.world.holder.sidecarId, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask := take.askLeft()
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Drive = &storageTakeDrive{CopyId: take.keeper.sidecarId, Ask: ask, Stage: storageDriveEnds, AtMs: 1, EndIds: endIds}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.endStorageHolder(t.Context()); !errors.Is(err, errStorageHolderSignedIn) || take.record().Drive != nil {
		t.Fatalf("still signed in: %+v, %v", take.record().Drive, err)
	}
	if !slices.Equal(ended, []Id{take.world.holder.sidecarId}) {
		t.Fatalf("signed out: %v", ended)
	}
	if !sidecar.storageHolderGivenUp(t.Context(), &storageCopiesRecord{}, state, take.world.holder.sidecarId) {
		t.Error("a silent device isn't the person's to give up")
	}

	world := newTestReopenWorld(t)
	enclaves, tagId, holderId := world.net.log.State(), EnclaveIdTagAtom(world.enclaveId), world.holder.sidecarId
	if sidecar.storageHolderGivenUp(t.Context(), &storageCopiesRecord{}, enclaves, holderId) {
		t.Error("a locked enclave is taken for lost")
	}
	if !sidecar.storageHolderGivenUp(t.Context(), &storageCopiesRecord{GoneTagIds: []Id{NewId(), tagId}}, enclaves, holderId) {
		t.Error("an enclave that is gone isn't lost")
	}
	if signIns := storageHolderSignIns(enclaves, holderId); !slices.Equal(signIns, []Id{holderId}) {
		t.Errorf("the enclave's sign-ins: %v", signIns)
	}
	// after a restart the storage is the later start's, and the earlier one, whose removal isn't written yet, comes after it
	net, next := world.net, world.next
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(next))
	if signIns := storageHolderSignIns(net.log.State(), next.sidecarId); !slices.Equal(signIns, []Id{next.sidecarId, holderId}) {
		t.Errorf("the sign-ins of an enclave that restarted: %v", signIns)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if signIns := storageHolderSignIns(net.log.State(), next.sidecarId); !slices.Equal(signIns, []Id{next.sidecarId}) {
		t.Errorf("the sign-ins of an enclave whose earlier start was removed: %v", signIns)
	}
	if err := errors.Join(sidecar.noteEnclaveGone(tagId), sidecar.noteEnclaveGone(tagId)); err != nil {
		t.Fatal(err)
	}
	if record := take.record(); !slices.Equal(record.GoneTagIds, []Id{tagId}) {
		t.Errorf("the enclaves that are gone: %v", record.GoneTagIds)
	}
}

// An enclave whose admission is over can still open by another start: on a newer image where its cloud brings it there, or
// on the same one where that is allowed for longer. It is given up only where this device knows that neither can be.
func TestAnEnclavePastItsAdmissionMayStillBeLocked(t *testing.T) {
	take, world := newStorageTakeTestLeft(t, false), newTestReopenWorld(t)
	sidecar, state, holderId := take.device.sidecar, world.net.log.State(), world.holder.sidecarId
	ends := time.UnixMilli(state.SidecarRow(holderId).GetNotAfter())
	saved := EnclaveStoreEndOf
	t.Cleanup(func() { EnclaveStoreEndOf = saved })
	for _, one := range []struct {
		name  string
		past  time.Duration
		end   *EnclaveStoreEnd
		err   error
		given bool
	}{
		{name: "at Google", past: time.Hour, end: &EnclaveStoreEnd{AtMs: ends.UnixMilli(), Renews: true, imageEndsMs: ends.UnixMilli()}, err: nil, given: false},
		{name: "at Amazon", past: time.Hour, end: &EnclaveStoreEnd{AtMs: ends.UnixMilli(), imageEndsMs: ends.UnixMilli()}, err: nil, given: true},
		{name: "at Amazon, within the hour", past: time.Hour - time.Minute, end: &EnclaveStoreEnd{AtMs: ends.UnixMilli(), imageEndsMs: ends.UnixMilli()}, err: nil, given: false},
		{name: "at Amazon, with an image that is allowed for longer", past: time.Hour, end: &EnclaveStoreEnd{AtMs: ends.UnixMilli(), imageEndsMs: ends.Add(24 * time.Hour).UnixMilli()}, err: nil, given: false},
		{name: "at Amazon, with an image whose end isn't known", past: time.Hour, end: &EnclaveStoreEnd{AtMs: ends.UnixMilli()}, err: nil, given: false},
		{name: "a computer that isn't known here", past: time.Hour, end: nil, err: nil, given: false},
		{name: "a computer that doesn't read", past: time.Hour, end: nil, err: errors.New("away"), given: false},
	} {
		sidecar.clock = &testCloudEnclaveClock{now: ends.Add(one.past + time.Second)}
		EnclaveStoreEndOf = func(ctx context.Context, sidecar *Sidecar, sidecarId Id) (*EnclaveStoreEnd, error) {
			if sidecarId != holderId {
				t.Errorf("%s: asked for %s", one.name, sidecarId)
			}
			return one.end, one.err
		}
		if given := sidecar.storageHolderGivenUp(t.Context(), &storageCopiesRecord{}, state, holderId); given != one.given {
			t.Errorf("%s: given up %t", one.name, given)
		}
	}
	// its sign-in stands at our servers all the same, and goes with the yes
	if signIns := storageHolderSignIns(state, holderId); !slices.Equal(signIns, []Id{holderId}) {
		t.Errorf("the sign-ins that end: %v", signIns)
	}
}
