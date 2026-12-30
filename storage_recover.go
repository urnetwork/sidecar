//go:build !sidecar_http && !ios_extension

// A lost holder's recovery (D-EVS-81; §11.13.1's lost-holder paragraph, R-EVS-33; FS-138's lost-holder twin; STORAGE-814
// T48): a holder lost with its disk is a site loss for its store, recovered from the newest whole copy of it, an export,
// into a new holder an Owner's device names, then carried past the copy by what the devices keep.
//
//	restore   on the new holder, before its store serves anything (RestoreStorageRecovery): the record
//	          migrate/recover-<network_id>, naming the recovery, the export and the export's log tip, is written before
//	          the first object; then the export, checked whole (ImportStorageCheck), is restored as it stands, every
//	          object create-once and held to its SHA-256, into a store that holds nothing else
//	          (StorageImportOffer.RestoreInto), and the record is marked restored. A kill anywhere runs again from the
//	          record, the rerun writing only what the store lacks; a record of another recovery or another export is
//	          refused before anything is written
//	resume    as the store opens (ResumeStorageRecovery, which StorageServiceArgs.ResumeMigrations runs before the store
//	          serves): a record still restoring fails the open, so a half-restored store serves nothing; a restored one
//	          has its log take the export's tip as its restore floor (ConfigSequencer.RequireRestore), so reads pass and
//	          every append answers restore_required until devices' retained runs carry the log to or past the copy
//	          (§7.9's site-loss and restore rows; POST /network/config/reseed), and turns its reseed gate on under the
//	          recovery's id (StorageService.BeginInbound), so evs and gkm take the devices' re-seeds (§11.13's re-seed
//	          row). From before that until just before it goes off the store is raw with no end (storage_backend_raw.go)
//	devices   each member device's part (RecoverStorageDevice), in §19.10's order: its retained log run first
//	          (ConfigClient.UploadReseed); then, once the holder answers the log restored, each repo the device
//	          administers, the config repo first, placed (EvsRepo.ReseedPlace, which goes on to the walk where the
//	          export restored the repo already) and re-seeded from its mirror, which is also its cache of a store
//	          another device holds (EvsRepo.Reseed), so the holder takes what the device holds past the copy and
//	          answers what it holds already by its version (§11.8's 5a). A log not yet restored, where another member's
//	          witness is still due, re-seeds no repo: the device runs its part again later. One repo's stop never
//	          stops the others, and the result names each
//	finish    the person ends the recovery (StorageRecovery.Finish), refused while the log still waits for its
//	          restore: the raw mark has its end, the record is removed, then the gate goes off. A person whose 12 words go to the store
//	          (FinishAlone) has no device left to run the devices row, so there the export's own log ends the wait
//	designate where the new holder is an indexer, an Owner's device then files its IndexerSet with store, once the lost
//	          holder's own designation has ended by its revocation; the recovery files nothing itself
//
// What no export, OS backup, mirror or cache holds is lost, as the storage screen says (R-EVS-33). Only a person's
// confirmed act restores, re-seeds or finishes (ErrStorageRefused otherwise): storage acts are the person's.
//
// The restore and the resume run on a device whose every other device is gone: it keeps an island of its own by then,
// the export's store opens beside it, and its person's 12 words admit it there (storage_restore.go).
//
// Incomplete: the devices row's caller, so a network whose holder is lost while another of its devices lives: that
// device's import waits for the lost holder's store, to compare the export with (storage_bring_back.go); with it the
// wizard's half on the Owner's device, which names the new holder and drives it over evs/store
// (storage_migrate_remote.go), and the IndexerSet's filing after the recovery, which the existing
// designation (DesignateStoreIndexer) makes once the lost holder is revoked; and a phone's island restored from its OS
// backup, which restores no export.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The store holds no recovery's record.
	ErrStorageRecoveryAbsent = errors.New("storage: no recovery stands in this store")
	// The store holds the record of another recovery, or of this recovery from another export: a store takes one
	// recovery, from one export, at a time.
	ErrStorageRecoveryOther = errors.New("storage: another recovery stands in this store")
	// The store's restore did not finish: it serves nothing until the restore runs again.
	ErrStorageRecoveryUnfinished = errors.New("storage: the store's restore from its export did not finish")
	// The store's log still waits for devices' retained runs to carry it to or past the export's tip.
	ErrStorageRecoveryLogPending = errors.New("storage: the log waits for the devices' retained runs")
	// The recovery was finished or closed.
	ErrStorageRecoveryClosed = errors.New("storage: the recovery is no longer open")
)

// Where a recovery's record stands.
type StorageRecoveryPhase string

const (
	// The record is written and the restore may be part way: the store serves nothing.
	StorageRecoveryRestoring StorageRecoveryPhase = "restoring"
	// Every object of the export stands in the store: the store opens with its floor set and its reseed gate on.
	StorageRecoveryRestored StorageRecoveryPhase = "restored"
)

// The barriers a test stops a recovery at, as a kill would: after the record is first written, after the export's
// objects are restored and before the record says so, and after the floor is set and before the gate goes on.
type StorageRecoverBarrier string

const (
	StorageRecoverBarrierRecord   StorageRecoverBarrier = "record"
	StorageRecoverBarrierRestore  StorageRecoverBarrier = "restore"
	StorageRecoverBarrierResume   StorageRecoverBarrier = "resume"
	StorageRecoverBarrierFinished StorageRecoverBarrier = "finished"
)

// A recovery's record, the store's control file migrate/recover-<network_id>.
type StorageRecoveryRecord struct {
	RecoveryId Id `json:"recovery_id"`
	NetworkId  Id `json:"network_id"`
	// The export restored, and its Genesis's SHA-256.
	ExportId      Id     `json:"export_id"`
	GenesisSha256 []byte `json:"genesis_sha256"`
	// The export's log tip (n, C_n): the restore's floor, which devices' retained runs must carry the log to or past.
	FloorVersion uint64               `json:"floor_version"`
	FloorChain   []byte               `json:"floor_chain"`
	Phase        StorageRecoveryPhase `json:"phase"`
	// The device that restored the store with no other device left (storage_recover_alone.go), nil where others carry
	// the log.
	Alone *StorageRecoverAlone `json:"alone,omitempty"`
	// With Alone: the export held a recovery open by a code of the member's, so the store waits for a new code too. Kept
	// here, since the restored log closes that recovery on the way.
	CodeShared bool `json:"code_shared,omitempty"`
	// When the export was made, which says which one goes on with a restore that stopped. 0 in a record without it.
	ExportTimeMs int64 `json:"export_time_ms,omitempty"`
	// The objects the restore's runs wrote, summed over them.
	WrittenCount int64 `json:"written_count"`
}

// The floor as a pin.
func (self *StorageRecoveryRecord) Floor() *bridge.AuthPin {
	return &bridge.AuthPin{Version: self.FloorVersion, Chain: bytes.Clone(self.FloorChain)}
}

// The control file's name: one recovery a store, of its one network.
func storageRecoveryControlName(networkId Id) string {
	return storageMigratePrefix + "recover-" + networkId.String()
}

// What a recovery reads and writes its record through: a store's backend.
type storageRecoveryControl interface {
	ReadControl(ctx context.Context, name string) ([]byte, error)
	WriteControl(ctx context.Context, name string, body []byte) error
	DeleteControl(ctx context.Context, name string) error
}

// The store's record, ErrStorageRecoveryAbsent for none.
func readStorageRecovery(ctx context.Context, control storageRecoveryControl, networkId Id) (*StorageRecoveryRecord, error) {
	body, err := control.ReadControl(ctx, storageRecoveryControlName(networkId))
	if errors.Is(err, ErrBlobNotFound) {
		return nil, ErrStorageRecoveryAbsent
	}
	if err != nil {
		return nil, err
	}
	record := &StorageRecoveryRecord{}
	if err := json.Unmarshal(body, record); err != nil {
		return nil, fmt.Errorf("%w: the recovery's record does not parse", ErrStorageDamaged)
	}
	if record.NetworkId != networkId || record.RecoveryId == (Id{}) || !validConfigAdoptionPin(record.Floor()) ||
		record.Alone != nil && (record.Alone.SidecarId == (Id{}) || record.Alone.MemberId == (Id{})) {
		return nil, fmt.Errorf("%w: the recovery's record is not this store's", ErrStorageDamaged)
	}
	switch record.Phase {
	case StorageRecoveryRestoring, StorageRecoveryRestored:
	default:
		return nil, fmt.Errorf("%w: the recovery's record names no phase", ErrStorageDamaged)
	}
	return record, nil
}

// Writes the record whole and durably.
func writeStorageRecovery(ctx context.Context, control storageRecoveryControl, record *StorageRecoveryRecord) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return control.WriteControl(ctx, storageRecoveryControlName(record.NetworkId), body)
}

// What a new holder's restore is asked.
type StorageRecoverRestoreArgs struct {
	// The new holder's store before its service opens, holding nothing but what an earlier run of this recovery
	// restored.
	Backend *StorageBackend
	// The newest export of the network, checked whole (ImportStorageCheck).
	Offer *StorageImportOffer
	// The recovery's id, which names it on every device and is the re-seeds' incident id.
	RecoveryId Id
	// Nil where another device is left, which carries the log past the copy. Set, the person has none: the log goes on
	// from the export's tip by the code's statement, in a store that serves this device alone until nobody else stands
	// (storage_recover_alone.go).
	Alone  *StorageRecoverAlone
	Origin SidecarActOrigin
	// A test's barrier, nil in production: an error ends the run there as a kill would.
	Barrier func(barrier StorageRecoverBarrier, recoveryId Id) error
}

// The new holder's restore (the file header's restore row): the record, then the export restored whole into the
// store. A repeat of a restored recovery answers its record and writes nothing.
func RestoreStorageRecovery(ctx context.Context, args *StorageRecoverRestoreArgs) (*StorageRecoveryRecord, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no recovery asked", errInvalidSettings)
	}
	if err := storageMigrateConfirmed(args.Origin); err != nil {
		return nil, err
	}
	if args.Backend == nil || args.Offer == nil || args.Offer.Reader == nil || args.RecoveryId == (Id{}) {
		return nil, fmt.Errorf("%w: a recovery needs a store, a checked export and an id", errInvalidSettings)
	}
	reader := args.Offer.Reader
	manifest := reader.Manifest()
	exportId, err := IdFromBytes(manifest.GetExportId())
	if err != nil || !validConfigAdoptionPin(manifest.GetTip()) {
		return nil, fmt.Errorf("%w: the export names no id or no log tip", ErrStorageExportInvalid)
	}
	if args.Alone != nil {
		if err := args.Offer.CheckAlone(args.Alone); err != nil {
			return nil, err
		}
	}
	networkId := reader.NetworkId()
	barrier := func(at StorageRecoverBarrier) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if args.Barrier == nil {
			return nil
		}
		return args.Barrier(at, args.RecoveryId)
	}
	record, err := readStorageRecovery(ctx, args.Backend, networkId)
	switch {
	case errors.Is(err, ErrStorageRecoveryAbsent):
		if args.Alone != nil {
			if err := checkStorageRecoverEmpty(ctx, args.Backend); err != nil {
				return nil, err
			}
		}
		tip := manifest.GetTip()
		record = &StorageRecoveryRecord{
			RecoveryId: args.RecoveryId, NetworkId: networkId, ExportId: exportId,
			GenesisSha256: bytes.Clone(manifest.GetGenesisSha256()),
			FloorVersion:  tip.GetVersion(), FloorChain: bytes.Clone(tip.GetChain()), Phase: StorageRecoveryRestoring,
			Alone: args.Alone, CodeShared: args.Alone != nil && args.Offer.codeShared(), ExportTimeMs: manifest.GetTimeMs(),
		}
		// before the first object, so a kill mid-restore leaves a store that refuses to serve
		if err := writeStorageRecovery(ctx, args.Backend, record); err != nil {
			return nil, err
		}
		if err := barrier(StorageRecoverBarrierRecord); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case record.RecoveryId != args.RecoveryId || record.ExportId != exportId:
		return nil, ErrStorageRecoveryOther
	case record.Phase == StorageRecoveryRestoring && record.Alone.sameWords(args.Alone) && !record.Alone.equal(args.Alone):
		// the person signed in anew since it stopped, which makes this another device, and the store is to be this one's
		record.Alone = args.Alone
		if err := writeStorageRecovery(ctx, args.Backend, record); err != nil {
			return nil, err
		}
	case !record.Alone.equal(args.Alone):
		return nil, ErrStorageRecoveryOther
	}
	if record.Phase == StorageRecoveryRestored {
		return record, nil
	}
	written, err := args.Offer.RestoreInto(ctx, args.Backend)
	record.WrittenCount += written
	if err != nil {
		return nil, err
	}
	if err := barrier(StorageRecoverBarrierRestore); err != nil {
		return nil, err
	}
	record.Phase = StorageRecoveryRestored
	if err := writeStorageRecovery(ctx, args.Backend, record); err != nil {
		return nil, err
	}
	return record, nil
}

// What a recovery's resume needs of the new holder's store: *StorageService's.
type StorageRecoverHost interface {
	Backend() *StorageBackend
	ConfigSequencer() *ConfigSequencer
	BeginInbound(migrationId Id) (end func())
}

var _ StorageRecoverHost = (*StorageService)(nil)

// A recovery its store resumed: the log's floor set and the reseed gate on until Finish, or Close at the store's close,
// which leaves the record for the next open to resume. Safe for concurrent use.
type StorageRecovery struct {
	host      StorageRecoverHost
	networkId Id
	barrier   func(barrier StorageRecoverBarrier, recoveryId Id) error

	stateLock sync.Mutex
	record    *StorageRecoveryRecord
	// the gate's end, nil once finished or closed
	end func()
}

// Resumes the store's recovery as the store opens, before it serves (the file header's resume row): nil and
// ErrStorageRecoveryAbsent for none; ErrStorageRecoveryUnfinished for a restore that did not finish, which fails the
// open. barrier is a test's, nil in production.
func ResumeStorageRecovery(ctx context.Context, host StorageRecoverHost, networkId Id, barrier func(barrier StorageRecoverBarrier, recoveryId Id) error) (*StorageRecovery, error) {
	if host == nil || host.Backend() == nil || host.ConfigSequencer() == nil {
		return nil, fmt.Errorf("%w: a recovery resumes in a store", errInvalidSettings)
	}
	record, err := readStorageRecovery(ctx, host.Backend(), networkId)
	if err != nil {
		return nil, err
	}
	if record.Phase != StorageRecoveryRestored {
		return nil, ErrStorageRecoveryUnfinished
	}
	if record.Alone != nil {
		// no device carries this log: the service locks the store down instead (storage_recover_alone.go)
		return nil, ErrStorageRecoveryAbsent
	}
	sequencer := host.ConfigSequencer()
	// the restore wrote the log's objects under a sequencer that may have read the store empty
	if err := sequencer.Forget(ctx, networkId); err != nil {
		return nil, err
	}
	if err := sequencer.RequireRestore(ctx, networkId, record.Floor()); err != nil {
		return nil, err
	}
	if barrier != nil {
		if err := barrier(StorageRecoverBarrierResume, record.RecoveryId); err != nil {
			return nil, err
		}
	}
	// while the devices bring what the export lacked nothing here is judged by its date (storage_backend_raw.go)
	if err := host.Backend().MarkRaw(ctx, true); err != nil {
		return nil, err
	}
	return &StorageRecovery{
		host: host, networkId: networkId, barrier: barrier, record: record,
		end: host.BeginInbound(record.RecoveryId),
	}, nil
}

// A copy of the recovery's record.
func (self *StorageRecovery) Record() *StorageRecoveryRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *self.record
	copied.GenesisSha256 = bytes.Clone(self.record.GenesisSha256)
	copied.FloorChain = bytes.Clone(self.record.FloorChain)
	return &copied
}

// Whether the log is restored: no restore stands due in its checkpoint, and its tip lies at or past the floor.
func (self *StorageRecovery) LogRestored(ctx context.Context) (bool, error) {
	sequencer := self.host.ConfigSequencer()
	due, err := sequencer.restoreDue(ctx, self.networkId)
	if err != nil || due {
		return false, err
	}
	tip, err := sequencer.Tip(ctx, self.networkId)
	if err != nil {
		return false, err
	}
	floor := self.Record().Floor()
	if tip == nil || tip.GetVersion() < floor.GetVersion() {
		return false, nil
	}
	if tip.GetVersion() == floor.GetVersion() && !equalConfigAdoptionPin(tip, floor) {
		return false, ErrConfigAdoptDisagrees
	}
	return true, nil
}

// Ends the recovery (the file header's finish row) as the person confirmed it: ErrStorageRecoveryLogPending while the
// log waits for its restore; then the store's raw mark has its end, the record is removed and the gate goes off. A kill
// before the record goes leaves the recovery as it was, and one after it leaves none, so the next open turns no gate on.
func (self *StorageRecovery) Finish(ctx context.Context, origin SidecarActOrigin) error {
	return self.finish(ctx, origin, false)
}

// Finish for a store brought back by a person whose every other device is gone, as their 12 words go to it
// (storage_restore.go): the log goes on from the export's own tip, no retained run awaited. A later position some
// device showed the store since still waits for that device's run (ErrStorageRecoveryLogPending).
func (self *StorageRecovery) FinishAlone(ctx context.Context, origin SidecarActOrigin) error {
	return self.finish(ctx, origin, true)
}

// Finish and, with alone, FinishAlone.
func (self *StorageRecovery) finish(ctx context.Context, origin SidecarActOrigin, alone bool) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	self.stateLock.Lock()
	open := self.end != nil
	self.stateLock.Unlock()
	if !open {
		return ErrStorageRecoveryClosed
	}
	if alone {
		if err := self.host.ConfigSequencer().restoreFromCopy(ctx, self.networkId, self.Record().Floor()); err != nil {
			return err
		}
	}
	restored, err := self.LogRestored(ctx)
	if err != nil {
		return err
	}
	if !restored {
		return ErrStorageRecoveryLogPending
	}
	if err := self.host.Backend().MarkRaw(ctx, false); err != nil {
		return err
	}
	if err := self.host.Backend().DeleteControl(ctx, storageRecoveryControlName(self.networkId)); err != nil {
		return err
	}
	if self.barrier != nil {
		if err := self.barrier(StorageRecoverBarrierFinished, self.Record().RecoveryId); err != nil {
			return err
		}
	}
	self.close()
	return nil
}

// Turns the gate off and leaves the record, as the store closes: its next open resumes the recovery.
func (self *StorageRecovery) Close() {
	self.close()
}

// Ends the gate once.
func (self *StorageRecovery) close() {
	self.stateLock.Lock()
	end := self.end
	self.end = nil
	self.stateLock.Unlock()
	if end != nil {
		end()
	}
}

// Whether a restore stands due in the network's checkpoint: a floor not yet reached, or an adoption half written.
func (self *ConfigSequencer) restoreDue(ctx context.Context, id Id) (bool, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return false, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return false, err
	}
	return network.checkpoint.restoring(), nil
}

// What a device uploads its retained log run with: *ConfigClient's UploadReseed.
type StorageRecoverLogUploader interface {
	UploadReseed(ctx context.Context, poster ConfigReseedPoster, sidecarId Id, configPushes [][]byte) (*ConfigReseedAnswer, error)
}

var _ StorageRecoverLogUploader = (*ConfigClient)(nil)

// What a device re-seeds a repo through: its client of the new holder's store (NewStorageRecoverDeviceRepos).
type StorageRecoverDeviceRepos interface {
	// The repo's groups step (EvsRepo.ReseedPlace).
	Place(ctx context.Context, repoId Id) (*EvsReseedPlaced, error)
	// The repo's walk from the device's mirror (EvsRepo.Reseed).
	Reseed(ctx context.Context, repoId Id, args *EvsReseedArgs) (*EvsReseedResult, error)
}

// A device's repos on its evs client of the new holder's store, its groups re-formed by reform (GkmGroupClient's
// ReformGroup; nil re-forms through the client's key client, as EvsReseedPlaceArgs says).
func NewStorageRecoverDeviceRepos(client *EvsClient, reform func(ctx context.Context, args *GkmReformArgs) (Id, error)) StorageRecoverDeviceRepos {
	return &storageRecoverEvsRepos{client: client, reform: reform}
}

// An evs client's repos (NewStorageRecoverDeviceRepos).
type storageRecoverEvsRepos struct {
	client *EvsClient
	reform func(ctx context.Context, args *GkmReformArgs) (Id, error)
}

// See StorageRecoverDeviceRepos.
func (self *storageRecoverEvsRepos) Place(ctx context.Context, repoId Id) (*EvsReseedPlaced, error) {
	return self.client.Repo(repoId).ReseedPlace(ctx, &EvsReseedPlaceArgs{ReformGroup: self.reform})
}

// See StorageRecoverDeviceRepos. The holder says first what it has, so that nothing of that stops the walk, and nothing that
// was deleted there for good goes back. Every call takes an admin's scope, the reads too: the walk needs it anyway, and the
// exchange mints no other while a restore holds the network.
func (self *storageRecoverEvsRepos) Reseed(ctx context.Context, repoId Id, args *EvsReseedArgs) (*EvsReseedResult, error) {
	ctx = withEvsRestoreScope(ctx, repoId)
	stored, answered, err := storageStoredRefs(ctx, self.client, repoId)
	if err != nil && !answered {
		return nil, err
	}
	asked := EvsReseedArgs{}
	if args != nil {
		asked = *args
	}
	asked.Stored, asked.AskStored = stored, err != nil
	return self.client.Repo(repoId).Reseed(ctx, &asked)
}

// The heads of repoId's refs as the store has them, by ref. answered: an error is the store's refusal of the repo, a deleted
// one's for one, which may take what it lacks all the same.
func storageStoredRefs(ctx context.Context, evs *EvsClient, repoId Id) (stored map[Id]*EvsReseedStored, answered bool, err error) {
	listing, err := evs.Repo(repoId).ListRefs(ctx, nil)
	if err != nil {
		refusal, refused := EvsErrorOf(err)
		return nil, refused && !refusal.RefusesNothing() && !refusal.OutcomeUnknown, err
	}
	stored = map[Id]*EvsReseedStored{}
	for _, head := range listing.Refs {
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return nil, false, err
		}
		chain, err := EvsChainFromBytes(head.GetChain())
		if err != nil {
			return nil, false, err
		}
		if head.GetVersion() != 0 {
			stored[refId] = &EvsReseedStored{Version: head.GetVersion(), Chain: chain}
		}
	}
	return stored, true, nil
}

// What a device's part of a recovery is asked.
type StorageRecoverDeviceArgs struct {
	// The recovery's id, each EvsReseed's incident.
	RecoveryId Id
	// This device's sidecar_id, whose retained run it uploads.
	SidecarId Id
	Origin    SidecarActOrigin
	// The device's verified log client and the new holder's log routes (its store handle's log client).
	Log    StorageRecoverLogUploader
	Holder ConfigReseedPoster
	// A config writer's re-seeded config head's pushes from version 1, which the restore's descent check reads; nil for
	// none.
	ConfigPushes [][]byte
	Repos        StorageRecoverDeviceRepos
	// The repos this device administers, in §19.10's order, and the config repo among them, which goes first wherever
	// it is listed; nil for none.
	RepoIds      []Id
	ConfigRepoId *Id
	// Sign and file an EvsReseed over each re-seeded head: the admin's statement that what the holder serves is all
	// that survived, under which a reader pinned above it accepts the shorter history.
	SignReseed bool
}

// What a device's part did with one repo.
type StorageRecoverDeviceRepo struct {
	RepoId   Id
	Placed   *EvsReseedPlaced
	Reseeded *EvsReseedResult
	// The step that stopped the repo, nil where both ran.
	Err error
}

// Whether the repo was placed and re-seeded whole, nothing of it lost.
func (self *StorageRecoverDeviceRepo) Whole() bool {
	return self.Err == nil && self.Reseeded != nil && self.Reseeded.Whole()
}

// Whether the repo was placed and everything this device holds of it went, whatever of it evs reports lost.
func (self *StorageRecoverDeviceRepo) Returned() bool {
	return self.Err == nil && self.Reseeded != nil && self.Reseeded.Returned()
}

// What a device's part did.
type StorageRecoverDeviceResult struct {
	// The holder's answer to the device's retained run, nil where the device uploads none.
	Log *ConfigReseedAnswer
	// The device uploads no log (ErrConfigReseedNotUploader): read_only, tagged, ephemeral or not admitted.
	NotUploader bool
	// The holder's log is not restored yet, so no repo was re-seeded: the device runs its part again later.
	LogWaiting bool
	Repos      []*StorageRecoverDeviceRepo
}

// Whether the log is restored and every repo went whole.
func (self *StorageRecoverDeviceResult) Whole() bool {
	if self.LogWaiting {
		return false
	}
	for _, repo := range self.Repos {
		if !repo.Whole() {
			return false
		}
	}
	return true
}

// A device's part of a recovery (the file header's devices row). A failed upload is the call's error with nothing
// re-seeded; a repo's stop is that repo's Err.
func RecoverStorageDevice(ctx context.Context, args *StorageRecoverDeviceArgs) (*StorageRecoverDeviceResult, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no recovery asked", errInvalidSettings)
	}
	if err := storageMigrateConfirmed(args.Origin); err != nil {
		return nil, err
	}
	if args.RecoveryId == (Id{}) || args.SidecarId == (Id{}) || args.Log == nil || args.Holder == nil ||
		(0 < len(args.RepoIds) && args.Repos == nil) {
		return nil, fmt.Errorf("%w: a device's recovery needs its log, the holder and its repos", errInvalidSettings)
	}
	result := &StorageRecoverDeviceResult{}
	answer, err := args.Log.UploadReseed(ctx, args.Holder, args.SidecarId, args.ConfigPushes)
	switch {
	case errors.Is(err, ErrConfigReseedNotUploader):
		// such a device holds no admin's repos a holder would take, and cannot tell the log restored: it sends nothing
		result.NotUploader, result.LogWaiting = true, true
		return result, nil
	case err != nil:
		return nil, err
	}
	result.Log = answer
	if answer == nil || !answer.Written {
		result.LogWaiting = true
		return result, nil
	}
	reseedArgs := &EvsReseedArgs{IncidentId: args.RecoveryId.Bytes(), SignReseed: args.SignReseed}
	for _, repoId := range storageRecoverRepoOrder(args.RepoIds, args.ConfigRepoId) {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		repo := &StorageRecoverDeviceRepo{RepoId: repoId}
		result.Repos = append(result.Repos, repo)
		if repo.Placed, repo.Err = args.Repos.Place(ctx, repoId); repo.Err != nil {
			continue
		}
		copied := *reseedArgs
		copied.IncidentId = bytes.Clone(reseedArgs.IncidentId)
		repo.Reseeded, repo.Err = args.Repos.Reseed(ctx, repoId, &copied)
	}
	return result, nil
}

// §19.10's order of a device's repos: the config repo first, then the rest as listed, each once.
func storageRecoverRepoOrder(repoIds []Id, configRepoId *Id) []Id {
	ordered := make([]Id, 0, len(repoIds))
	if configRepoId != nil && slices.Contains(repoIds, *configRepoId) {
		ordered = append(ordered, *configRepoId)
	}
	for _, repoId := range repoIds {
		if !slices.Contains(ordered, repoId) {
			ordered = append(ordered, repoId)
		}
	}
	return ordered
}
