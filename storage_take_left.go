//go:build !sidecar_http && !ios_extension

// The device that had the network's storage goes on with it, where the place that it was moving to is lost before it had
// everything (owner decisions 1593 and 1620). A move closes each folder where it was and frees none before all of them
// stand at the new place, so until then the old device has every folder whole, and nobody can open one. Its store takes
// the lost place as a full copy would (storage_take_over.go): a row of the same page, by the same yes to what is missing,
// with the same steps. What differs:
//
//	lost     a silent device counts as given up by the person's yes, which removes it. An enclave that is only locked is
//	         silent too, and has everything: it counts once its cloud said that machine and disk are deleted, or the person
//	         said that it is gone, on the device that says yes (noteEnclaveGone), or once nothing starts it again
//	first    our servers end the lost one's sign-in, and have said so, before any device is told: it could serve nobody
//	         then, and nobody could follow it. So there are never two stores that people write to
//	log      this device's log was stopped for the lost one. It takes what the devices read since, and goes on. Where it is
//	         refused it is stopped for the lost one as before
//	folders  what the move had closed opens again, by the hand of the program that has the disk: whoever administers a
//	         folder, nobody else can open them all. What was freed already is the lost one's, and the page says so before

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

const (
	// How long what was read of the store that this device gave away answers an open page.
	storageLeftReadTime = 10 * time.Second
	// How many enclaves are kept that were said to be gone.
	storageGoneMaxCount = 64
)

var (
	errStorageHolderLocked   = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the enclave that has the storage may only be locked or off: unlock it, or delete it on this device, or say here that it's gone"}
	errStorageHolderSignedIn = &StorageRefusalError{Code: StorageRefusalRefused, Message: "our servers haven't ended the lost device's sign-in, so nothing changed: check that this device is online, and try again. If the device is another person's, they have to remove it first"}
)

// Who this device's log was stopped for, and by which move.
type storageTakeLeft struct {
	HolderId    Id `json:"holder_id"`
	MigrationId Id `json:"migration_id"`
}

// One folder of the store that this device gave away.
type storageFormerFolder struct {
	repoId  Id
	state   protocol.EvsRepoState
	stateMs int64
}

// Whether the answer is of a storage that moved from its device and not to its end.
func (self *storageCopyAnswer) left() bool {
	return self != nil && self.State == StorageCopyLeft
}

// Whether the folder is whole in the store at which object says it stands: in use, deleted with its time to bring it
// back, or closed for a move. A cut of a merge's is the merge's own to open.
func storageLeftWhole(object *protocol.EvsRepoObject) bool {
	switch object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_DELETED:
		return true
	case protocol.EvsRepoState_EVS_REPO_MOVING:
		return len(object.GetMigrationSourceCut()) == 0
	}
	return false
}

// Each folder that is whole in the store at cluster, in the order of its keys. visit gets it with its ETag, nil for none.
func storageFormerFolders(ctx context.Context, cluster BlobCluster, visit func(object *protocol.EvsRepoObject, etag string) error) ([]storageFormerFolder, error) {
	folders := []storageFormerFolder{}
	for after, more := "", true; more; {
		var infos []*BlobInfo
		var err error
		if infos, more, err = cluster.List(ctx, EvsRepoObjectKeyPrefix, after, storageUpgradeRepoListCount); err != nil {
			return nil, err
		}
		if len(infos) == 0 {
			break
		}
		for _, info := range infos {
			after = info.Key
			repoId, ok := parseStorageExportKeyId(strings.TrimPrefix(info.Key, EvsRepoObjectKeyPrefix))
			if !ok {
				return nil, fmt.Errorf("%w: %s names no repo", ErrStorageDamaged, info.Key)
			}
			object, etag, err := ReadEvsRepoObject(ctx, cluster, repoId)
			if errors.Is(err, ErrEvsRepoNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !storageLeftWhole(object) {
				continue
			}
			if visit != nil {
				if err := visit(object, etag); err != nil {
					return nil, err
				}
			}
			folders = append(folders, storageFormerFolder{repoId: repoId, state: object.GetState(), stateMs: object.GetStateMs()})
		}
	}
	return folders, nil
}

// Opens every folder that a move closed in the store at cluster and that is whole there, or that migrationId's did alone.
// Again it does nothing.
func openStorageFormerFolders(ctx context.Context, cluster BlobCluster, now time.Time, migrationId *Id) (openedCount int, err error) {
	_, err = storageFormerFolders(ctx, cluster, func(object *protocol.EvsRepoObject, etag string) error {
		if object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING || migrationId != nil && !bytes.Equal(object.GetMigrationId(), migrationId[:]) {
			return nil
		}
		repoId, err := IdFromBytes(object.GetRepoId())
		if err != nil {
			return err
		}
		next := proto.Clone(object).(*protocol.EvsRepoObject)
		next.State, next.StateMs, next.MigrationId, next.MoveProof = protocol.EvsRepoState_EVS_REPO_ACTIVE, now.UnixMilli(), nil, nil
		if err := CheckEvsRepoTransition(object, next); err != nil {
			return err
		}
		content, err := MarshalEvsRepoObject(next)
		if err != nil {
			return err
		}
		// one that another program of this store's changed meanwhile is read again at the next try
		if _, err := cluster.PutIfMatch(ctx, EvsRepoObjectKey(repoId), etag, content, nil); err != nil {
			return err
		}
		openedCount += 1
		return nil
	})
	return openedCount, err
}

// What this device still has of the storage that it gave to the holder in use, and who its log is stopped for. nil where
// there is none, or nothing of it is whole.
func (self *Sidecar) readStorageLeft(ctx context.Context) (*storageCopyAnswer, *storageTakeLeft, error) {
	record, err := self.storageStateRecord()
	if err != nil || !record.StoreLeft {
		return nil, nil, err
	}
	inUse, network := self.storageCopiesOf()
	component, identity := self.storageComponent(), self.currentIdentity()
	if !network || identity == nil || *inUse.HolderId == identity.SidecarId || component == nil {
		return nil, nil, nil
	}
	service := component.Service()
	if service == nil {
		return nil, nil, nil
	}
	sequencer := service.ConfigSequencer()
	moved, err := sequencer.MovedTo(ctx, service.networkId)
	if err != nil || moved == nil || moved.HolderId == (Id{}) {
		return nil, nil, err
	}
	state, err := sequencer.State(ctx, service.networkId)
	if err != nil || state == nil || !bytes.Equal(state.genesisChain[:], inUse.GenesisSha256) {
		return nil, nil, err
	}
	cluster, err := service.backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, nil, err
	}
	folders, err := storageFormerFolders(ctx, cluster, nil)
	if err != nil || len(folders) == 0 {
		return nil, nil, err
	}
	answer := storageLeftAnswer(state, folders, self.clock.Now())
	answer.Keeps = self.keepsStorageCopies()
	if status, err := service.Status(); err == nil {
		answer.DoneByteCount, answer.ByteCount = status.StoreBytes, status.StoreBytes
	}
	return answer, &storageTakeLeft{HolderId: moved.HolderId, MigrationId: moved.MigrationId}, nil
}

// The answer for a store whose log ends at state and that has folders whole.
func storageLeftAnswer(state *ConfigState, folders []storageFormerFolder, now time.Time) *storageCopyAnswer {
	answer := &storageCopyAnswer{State: StorageCopyLeft, CurrentAtMs: now.UnixMilli(), RepoCount: int64(len(folders))}
	answer.TipVersion, answer.GenesisSha256 = state.Pin().GetVersion(), bytes.Clone(state.genesisChain[:])
	folders = slices.Clone(folders)
	slices.SortFunc(folders, func(left storageFormerFolder, right storageFormerFolder) int { return left.repoId.Cmp(right.repoId) })
	hash := sha256.New()
	hash.Write(state.Pin().GetChain())
	answer.ReposNamed = len(folders) <= storageCopyNamedRepoMaxCount
	for _, folder := range folders {
		hash.Write(folder.repoId[:])
		hash.Write(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, uint32(folder.state)), uint64(folder.stateMs)))
		if answer.ReposNamed {
			answer.RepoIds = append(answer.RepoIds, folder.repoId[:]...)
		}
		if folder.state == protocol.EvsRepoState_EVS_REPO_MOVING && folder.stateMs != 0 {
			// what came in at the new place since the first one closed isn't here
			answer.CurrentAtMs = min(answer.CurrentAtMs, folder.stateMs)
		}
	}
	answer.ContentSha256 = hash.Sum(nil)
	return answer
}

// The same for a page or a device that asks, read again only now and then.
func (self *Sidecar) storageLeftNow() *storageCopyAnswer {
	copies, now := self.storageCopies(), self.clock.Now()
	copies.stateLock.Lock()
	left, readAt := copies.left, copies.leftReadAt
	copies.stateLock.Unlock()
	if !readAt.IsZero() && now.Sub(readAt) < storageLeftReadTime {
		return left
	}
	ctx := self.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx, cancel := context.WithTimeout(ctx, copies.settings.AskTimeout/2)
	defer cancel()
	left, _, err := self.readStorageLeft(readCtx)
	if err != nil {
		self.log.Infof("[storage]what this device has of the storage it gave away does not read: %s", err)
	}
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	copies.left, copies.leftReadAt = left, now
	return left
}

// Whether left has no more missing than own, this device's full copy.
func (self *Sidecar) storageLeftIsMore(left *storageCopyAnswer, own *storageCopyAnswer) bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return own == nil || own.CurrentAtMs == 0
	}
	ownMissing, known := storageCopyMissing(state, own)
	if !known {
		return true
	}
	leftMissing, known := storageCopyMissing(state, left)
	return known && len(leftMissing) < len(ownMissing)
}

// Whether the network's storage can be taken from holderId by record: any device's, and an enclave's only once that is gone
// for good. A locked one is silent as well, and it has everything.
func (self *Sidecar) storageHolderGivenUp(ctx context.Context, record *storageCopiesRecord, state *ConfigState, holderId Id) bool {
	row := state.SidecarRow(holderId)
	admission, enclave := ConfigRowEnclaveAdmission(row)
	if !enclave || row.GetRevokedAt() != 0 || slices.Contains(record.GoneTagIds, admission.EnclaveTagId) {
		return true
	}
	if row.GetNotAfter() == 0 || !time.UnixMilli(row.GetNotAfter()).Add(enclaveOpeningTime).Before(self.clock.Now()) || EnclaveStoreEndOf == nil {
		return false
	}
	// its admission is over, and yet another start may open the disk: one with a newer image where its cloud brings it there,
	// or with the same image where that is allowed for longer
	end, err := EnclaveStoreEndOf(ctx, self, holderId)
	if err != nil {
		self.log.Infof("[storage]whether the enclave with the storage can start again is not known: %s", err)
		return false
	}
	return end != nil && !end.Renews && end.imageEndsMs != 0 && !self.clock.Now().Before(time.UnixMilli(end.imageEndsMs))
}

// Keeps that the enclave of tagId is gone, by its cloud's word or the person's.
func (self *Sidecar) noteEnclaveGone(tagId Id) error {
	return self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if !slices.Contains(record.GoneTagIds, tagId) {
			record.GoneTagIds = append(record.GoneTagIds, tagId)
		}
		if over := len(record.GoneTagIds) - storageGoneMaxCount; 0 < over {
			record.GoneTagIds = slices.Delete(record.GoneTagIds, 0, over)
		}
		return nil
	})
}

// The sign-ins of the lost holder that no removal in state ended: its own, or each start's of its enclave. One whose
// admission is over counts too, since our servers don't go by that.
func storageHolderSignIns(state *ConfigState, holderId Id) []Id {
	admission, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(holderId))
	return slices.DeleteFunc(state.SidecarIds(), func(sidecarId Id) bool {
		row := state.SidecarRow(sidecarId)
		if row == nil || row.GetRevokedAt() != 0 {
			return true
		}
		if sidecarId == holderId {
			return false
		}
		start, isStart := ConfigRowEnclaveAdmission(row)
		return !enclave || !isStart || start.EnclaveTagId != admission.EnclaveTagId
	})
}

// Has our servers end the lost holder's sign-in before its storage goes on elsewhere. Any refusal leaves all as it was.
func (self *Sidecar) endStorageHolder(ctx context.Context, state *ConfigState, holderId Id, check SidecarPresenceCheck) error {
	err := self.endSignIns(context.WithValue(ctx, enclavePresenceKey{}, check), storageHolderSignIns(state, holderId))
	if errors.Is(err, errEnclaveClientStands) {
		self.log.Infof("[storage]the lost holder of the storage was not signed out: %s", err)
		return errStorageHolderSignedIn
	}
	return err
}

// Checks a yes to this device's own left store, and answers what its taking over needs.
func (self *Sidecar) checkStorageLeft(ctx context.Context, ask *storageTakeAsk) (*storageTakeLeft, error) {
	if !ask.HolderEnded {
		return nil, errStorageHolderSignedIn
	}
	answer, left, err := self.readStorageLeft(ctx)
	switch {
	case err != nil:
		return nil, err
	case answer == nil:
		return nil, errStorageCopyNone
	case !bytes.Equal(answer.ContentSha256, ask.ContentSha256):
		return nil, errStorageTakeChanged
	}
	return left, nil
}

// This device's log goes on from where it was stopped, with what the devices read since, and takes the signatures.
func (self *Sidecar) extendStorageLeft(ctx context.Context, take *storageTake) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	sequencer, networkId, err := self.pushedLog()
	if err != nil {
		return err
	}
	if take.Stage == storageTakeAsked {
		if err := self.changeStorageTake(take, func(record *storageCopiesRecord) { record.Take.Stage = storageTakeLog }); err != nil {
			return err
		}
	}
	return self.extendStorageLeftLog(ctx, sequencer, networkId, identity, take)
}

// Has this device's own log go on from where it stopped for the move, once nobody else can have the storage. A refusal
// stops it again.
func (self *Sidecar) extendStorageLeftLog(ctx context.Context, sequencer *ConfigSequencer, networkId Id, identity *SidecarIdentity, take *storageTake) error {
	refuse := func(refusal error) error {
		return errors.Join(sequencer.stopAgain(ctx, networkId, take.Left), refusal)
	}
	var refusal *StorageRefusalError
	if err := self.checkStorageTakeAlone(ctx, take, true); err != nil {
		if errors.As(err, &refusal) {
			return refuse(refusal)
		}
		return err
	}
	run, err := self.storageTakeRun(ctx, sequencer, networkId, take)
	if err != nil {
		switch {
		case storageTakeLogRefused(err):
			return refuse(errStorageTakeForked)
		case errors.As(err, &refusal):
			return refuse(refusal)
		}
		return err
	}
	state := (*ConfigState)(nil)
	if run != nil {
		state = run.State()
	} else if state, err = sequencer.State(ctx, networkId); err != nil {
		return err
	}
	if !storageTakeReaches(state, networkId, take.Ask.Statements) {
		return refuse(errStorageTakeShort)
	}
	// before the log goes on: that move would stop it again, or free what is about to open
	if err := self.endStoragePushes(ctx); err != nil {
		return err
	}
	if run != nil {
		err = sequencer.TakeRunBack(ctx, networkId, run, take.Left.HolderId)
	} else {
		err = sequencer.ContinueMoved(ctx, networkId)
	}
	if err != nil {
		return err
	}
	for _, statement := range take.Ask.Statements {
		if _, err := sequencer.AppendStatement(ctx, networkId, statement); err != nil {
			var refused *ConfigSequencerError
			if errors.As(err, &refused) && refused.Status < 500 {
				self.log.Infof("[storage]the log here did not take the signature: %s", err)
				return refuse(errStorageTakeUnsigned)
			}
			return err
		}
	}
	if state, err = sequencer.State(ctx, networkId); err != nil {
		return err
	}
	if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != identity.SidecarId || !storageJoinAdmits(state, identity, self.clock.Now()) {
		return refuse(errStorageTakeUnsigned)
	}
	return self.changeStorageTake(take, func(record *storageCopiesRecord) {
		record.Take.Stage, record.Take.Head = storageTakeSwitch, newStorageStatePin(state.Pin())
	})
}

// Stops a log that went on as it was stopped for left. Nothing for one that is stopped.
func (self *ConfigSequencer) stopAgain(ctx context.Context, id Id, left *storageTakeLeft) error {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	checkpoint := network.checkpoint
	if checkpoint.Moved != nil {
		return nil
	}
	if err := self.catchUp(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	if network.log == nil {
		return errConfigHandoffRun
	}
	tip := proto.Clone(network.log.Pin()).(*bridge.AuthPin)
	checkpoint.Moved = &ConfigSequencerMoved{HolderId: left.HolderId, MigrationId: left.MigrationId, Tip: tip}
	return self.checkpointWrite(ctx, network, checkpoint)
}

// Ends this device's own moves into an enclave: the enclave is gone, and what they had closed opens here. The network's log
// names this device next, and then their records are forgotten (forgetPushes).
func (self *Sidecar) endStoragePushes(ctx context.Context) error {
	engine := self.StorageMigrations()
	if engine == nil {
		return nil
	}
	migrations, err := engine.List()
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if migration.pushedInto() == nil || migration.State == SidecarMigrationDone || !migration.homeStopped() {
			continue
		}
		if _, err := engine.updateRecordInTurn(ctx, migration.MigrationId, func(migration *SidecarMigration) {
			enclave := migration.pushedInto()
			if enclave == nil {
				return
			}
			*enclave = SidecarMigrationEnclave{TagId: enclave.TagId, FirstId: enclave.FirstId, Stopped: true}
			migration.Home.Committed = false
			migration.State, migration.Error = SidecarMigrationFailed, ErrStorageEnclaveGone.Error()
		}); err != nil && !errors.Is(err, ErrStorageMigrationUnknown) {
			return err
		}
	}
	return nil
}

// The store that this device gave away is the network's again: its folders open, and this device's clients go over to it.
func (self *Sidecar) placeStorageLeft(ctx context.Context, take *storageTake) error {
	service := self.storageTakenDirectory(take)
	if service == nil {
		return ErrStorageStoreUnreachable
	}
	cluster, err := service.backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	// before the first of them opens, in the store that is open and for one that opens after a kill (storageTakeOverAt): a job
	// would delete what a drop here lists, whose cancel is still to come
	service.setTakeOver(take.Ask.TakeOverId)
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		// an app's own store stays one by the person's yes alone
		record.StoreTakenAgain, record.StoreHere = true, record.StoreHere || self.storageComponent().appHost
	}); err != nil {
		return err
	}
	openedCount, err := openStorageFormerFolders(ctx, cluster, self.clock.Now(), nil)
	if err != nil {
		return err
	}
	self.log.Infof("[storage]%d folders that a move had closed are open on this device again", openedCount)
	if err := self.changeStorageTake(take, func(record *storageCopiesRecord) { record.Take.Placed = true }); err != nil {
		return err
	}
	self.storageJoin().signal(false)
	return nil
}

// Whether migration went to a device that lost its place meanwhile: the network's log names another holder, whose store is
// in use.
func (self *Sidecar) storageMoveOvertaken(migration *SidecarMigration, isDestination func(state *ConfigState, holderId Id) bool) bool {
	inUse, initialized := self.storageJoinInUse()
	state, err := self.verifiedConfigState()
	if err != nil || !initialized || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || !migration.Home.Committed || !storageJoinStateOf(state, inUse) {
		return false
	}
	indexer, named := state.StoreIndexer()
	return named && indexer.SidecarId == *inUse.HolderId && !isDestination(state, *inUse.HolderId)
}
