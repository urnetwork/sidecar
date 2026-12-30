//go:build !sidecar_http && !ios_extension

// The stores that this program keeps itself, with the host's engines (storage_held.go): StorageService for an open one, its
// backend for a closed one's disk, and StorageImportOffer for an export. Only LinkStorageService names any of it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	_ storageHeldNetwork   = (*StorageService)(nil)
	_ storageHeldGkmSource = (*StorageService)(nil)
	_ StorageAloneOffer    = (*StorageImportOffer)(nil)
)

// Lets this program keep the stores of a host that sets StorageEngines, and so links the storage service with all it needs.
// Package storageengines calls it: a program with no engines carries none of it.
func LinkStorageService() {
	storageLocalKeeperOf = newStorageLocalKeeper
	// ur.io's program that keeps a browser's store has no Sidecar, and these steps would bring the whole core into it. Of
	// ur.io's programs only the whole one has both (sidecar_page_whole_leg.go)
	if !sidecarEnrolledPageLeg || sidecarPageWholeLeg {
		linkStoragePages()
	}
}

// See the file header.
type storageLocalKeeper struct {
	// the Sidecar's, which ends its stores' wakes
	ctx     context.Context
	engines SidecarStorageEngines
	// the host's disk, nil for the one under stateDirectory
	fs             StorageFs
	stateDirectory string
	// for the engines' temporary files, "" for the system's
	temporaryDirectory string
	clock              Clock
	log                Logger
}

// sidecar's stores, kept with the host's engines on storageFs, or on this system's disk for nil.
func newStorageLocalKeeper(sidecar *Sidecar, engines SidecarStorageEngines, storageFs StorageFs) StorageKeeper {
	keeper := &storageLocalKeeper{ctx: sidecar.ctx, engines: engines, fs: storageFs, clock: sidecar.clock, log: sidecar.log}
	if keeper.ctx == nil {
		keeper.ctx = context.Background()
	}
	if storageFs == nil {
		keeper.stateDirectory = sidecar.storageStateDirectory()
		keeper.temporaryDirectory = sidecar.instance.temporaryDirectory()
	}
	return keeper
}

// The store this program holds open, nil for none.
func (self *storageComponent) Service() *StorageService {
	service, _ := self.held().(*StorageService)
	return service
}

// See StorageKeeper. The engines' Push also asks api to wake the store's sleeping subscribers (storage_backend_wake.go),
// until the store closes.
func (self *storageLocalKeeper) OpenHeld(ctx context.Context, args *StorageHeldArgs) (StorageHeld, error) {
	if self.fs == nil && self.stateDirectory == "" {
		return nil, errStorageNoDisk
	}
	serviceArgs := &StorageServiceArgs{
		NetworkId:      args.NetworkId,
		PlaceId:        args.PlaceId,
		GenesisSha256:  args.GenesisSha256,
		Fs:             self.fs,
		StateDirectory: self.stateDirectory,
		Engines:        self.engines,
		Settings:       args.Settings,
		// no job runs on a store that is only read
		AppHost: args.AppHost || args.ReadOnly,
		Clock:   self.clock,
		Limits:  args.Host,
		Log:     self.log,

		SupportLog: args.SupportLog,
	}
	serviceArgs.TemporaryDirectory = self.temporaryDirectory
	var wake *StorageWake
	if !args.ReadOnly {
		wake = newStorageHeldWake(self.ctx, args.Host, args.Settings, self.clock)
		serviceArgs.Engines = StorageWakeEngines(self.engines, wake, args.Settings)
		serviceArgs.verifyPairedJoin = args.Host.VerifyPairedJoin
		serviceArgs.HolderId = args.Host.HolderId
		serviceArgs.NetworkStore = func(state *ConfigState) bool { return args.Network }
		serviceArgs.ClientsGone = args.Host.ClientsGone
		serviceArgs.HostedLog = args.Host.HostedLog
		serviceArgs.HostedRepos = args.Host.HostedRepos
		serviceArgs.AloneEnded = args.Host.AloneEnded
		serviceArgs.released = args.Host.LogReleased
		if giver, ok := args.Host.(storageHandoffHost); ok {
			serviceArgs.HandoffTo, serviceArgs.HandoffHolds = giver.HandoffTo, true
		}
		serviceArgs.ResumeMigrations = func(ctx context.Context, service *StorageService) error {
			if args.TakeOverId == (Id{}) {
				// a mark that a taking over left is given its end by the keeper's first look (keepStorageTakeOpen), which can
				// try again: here its reading would hold the store's opening up
				return nil
			}
			return service.setTakeOver(ctx, args.TakeOverId)
		}
	}
	service, err := OpenStorageService(serviceArgs)
	if err != nil {
		wake.Close()
		return nil, err
	}
	service.wake = wake
	return service, nil
}

// The disk of this device's stores.
func (self *storageLocalKeeper) disk() (StorageFs, error) {
	if self.fs != nil {
		return self.fs, nil
	}
	if self.stateDirectory == "" {
		return nil, errStorageNoDisk
	}
	return NewStorageOsFs(self.stateDirectory + "/" + storeTreeName)
}

// See StorageKeeper.
func (self *storageLocalKeeper) OpenAloneDisk(ctx context.Context, directory string) (StorageAloneDisk, error) {
	storageFs, err := self.disk()
	if err != nil {
		return nil, err
	}
	backend, err := OpenStorageBackend(storageFs, directory, self.clock, nil)
	if err != nil {
		return nil, err
	}
	return &storageLocalDisk{backend: backend}, nil
}

// See StorageKeeper.
func (self *storageLocalKeeper) CheckExport(ctx context.Context, folder StorageFolder, check *StorageExportCheck) (StorageAloneOffer, error) {
	offer, err := ImportStorageCheck(ctx, folder, check, nil)
	if err != nil {
		return nil, err
	}
	return offer, nil
}

// See StorageKeeper.
func (self *storageLocalKeeper) AloneRoom(ctx context.Context, directory string, offer StorageAloneOffer, writtenByteCount int64) (*StorageRestoreAloneRoom, error) {
	checked, err := storageLocalOffer(offer)
	if err != nil {
		return nil, err
	}
	storageFs, err := self.disk()
	if err != nil {
		return nil, err
	}
	root, err := storageFs.OpenStorageRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return storageRestoreRoom(checked, writtenByteCount, root.DiskSpace), nil
}

// The export behind offer, which this program checked.
func storageLocalOffer(offer StorageAloneOffer) (*StorageImportOffer, error) {
	checked, ok := offer.(*StorageImportOffer)
	if !ok || checked == nil {
		return nil, fmt.Errorf("%w: an export not checked here is not restored", ErrStorageExportInvalid)
	}
	return checked, nil
}

// A closed store's disk.
type storageLocalDisk struct {
	backend *StorageBackend
}

// See StorageAloneDisk.
func (self *storageLocalDisk) Restore(ctx context.Context, offer StorageAloneOffer, alone *StorageRecoverAlone, origin SidecarActOrigin) error {
	checked, err := storageLocalOffer(offer)
	if err != nil {
		return err
	}
	recoveryId := NewId()
	// a run that these words began goes on under its id
	if record, err := readStorageRecovery(ctx, self.backend, checked.Reader.NetworkId()); err == nil && record.Alone.sameWords(alone) {
		recoveryId = record.RecoveryId
	} else if err != nil && !errors.Is(err, ErrStorageRecoveryAbsent) {
		return err
	}
	if err := checkStorageRestoreRoom(ctx, self.backend, checked); err != nil {
		return err
	}
	_, err = RestoreStorageRecovery(ctx, &StorageRecoverRestoreArgs{
		Backend: self.backend, Offer: checked, RecoveryId: recoveryId, Alone: alone, Origin: origin,
	})
	return err
}

// See StorageAloneDisk.
func (self *storageLocalDisk) TakeOver(ctx context.Context, networkId Id, alone *StorageRecoverAlone) error {
	record, err := readStorageRecovery(ctx, self.backend, networkId)
	if err != nil {
		return err
	}
	if record.Phase != StorageRecoveryRestored || !record.Alone.sameWords(alone) {
		return ErrStorageRecoveryOther
	}
	record.Alone = alone
	return writeStorageRecovery(ctx, self.backend, record)
}

// The record of a restore alone that stopped here: ErrStorageRecoveryAbsent for none, ErrStorageRecoveryOther for another's.
func (self *storageLocalDisk) stopped(ctx context.Context, networkId Id) (*StorageRecoveryRecord, error) {
	record, err := readStorageRecovery(ctx, self.backend, networkId)
	if err != nil {
		return nil, err
	}
	if record.Phase != StorageRecoveryRestoring || record.Alone == nil {
		return nil, ErrStorageRecoveryOther
	}
	return record, nil
}

// See StorageAloneDisk.
func (self *storageLocalDisk) Unfinished(ctx context.Context, networkId Id) (*StorageRestoreAloneUnfinished, error) {
	record, err := self.stopped(ctx, networkId)
	if err != nil {
		return nil, err
	}
	unfinished := &StorageRestoreAloneUnfinished{}
	if record.ExportTimeMs != 0 {
		unfinished.ExportTime = time.UnixMilli(record.ExportTimeMs).UTC()
	}
	if unfinished.WrittenByteCount, err = self.backend.CountBytes(ctx); err != nil {
		return nil, err
	}
	return unfinished, nil
}

// See StorageAloneDisk.
func (self *storageLocalDisk) GiveUp(ctx context.Context, networkId Id) error {
	record, err := self.stopped(ctx, networkId)
	if err != nil {
		return err
	}
	return removeStoppedRestore(ctx, self.backend, record)
}

// See StorageAloneDisk.
func (self *storageLocalDisk) Close() error {
	return self.backend.Close()
}

// See StorageAloneOffer.
func (self *StorageImportOffer) Export() *StorageAloneExport {
	if self == nil {
		return nil
	}
	summary := self.AloneSummary()
	if summary == nil {
		return nil
	}
	exportId, err := IdFromBytes(self.Reader.Manifest().GetExportId())
	if err != nil {
		return nil
	}
	return &StorageAloneExport{
		ExportId: exportId, NetworkId: self.Reader.NetworkId(), GenesisSha256: self.Reader.state.GenesisSha256(),
		MemberIds: self.Reader.state.MemberIds(), ByteCount: self.Reader.ByteCount(), Summary: summary,
	}
}

// See StorageAloneOffer.
func (self *StorageImportOffer) SetProgress(progress func(progress StorageImportProgress)) {
	self.Progress = progress
}

// See StorageAloneOffer.
func (self *StorageImportOffer) Close() {
	self.Reader.Close()
}

// The store's network.
func (self *StorageService) NetworkId() Id {
	return self.networkId
}

// See StorageHeld.
func (self *StorageService) Context() context.Context {
	return self.ctx
}

// See StorageHeld.
func (self *StorageService) StorageSettings() *SidecarStorageSettings {
	return self.settings
}

// See StorageHeld.
func (self *StorageService) StorageClock() Clock {
	return self.clock
}

// See StorageHeld.
func (self *StorageService) Standing() bool {
	return self.indexerCurrent()
}

// See StorageHeld. This store asks its host each time.
func (self *StorageService) HostChanged() {}

// See StorageHeld.
func (self *StorageService) HostedLogHeard() {
	self.hostedLogHeard()
}

// See StorageHeld.
func (self *StorageService) JudgeWrites(held bool, logStopped bool) {
	self.writes.judge(held, logStopped)
}

// See StorageHeld.
func (self *StorageService) LogState(ctx context.Context) (*ConfigState, error) {
	return self.sequencer.State(ctx, self.networkId)
}

// See StorageHeld. A repeat can answer a previous, stronger revoke's position, so the durable entry is read and has to
// hold the same Signed bytes.
func (self *StorageService) FilePairingRevoke(ctx context.Context, holderId Id, peerId Id, signed []byte) error {
	pin, err := self.logRoutes.PostConfigDelta(ctx, ConfigLogCaller{SidecarId: holderId, InProcess: true}, signed)
	if err != nil {
		if !errors.Is(err, ErrConfigReplay) {
			return err
		}
		pin, err = islandPairingRevokeAfterExpiry(ctx, self.sequencer, self.networkId, peerId, signed, err)
		if err != nil {
			return err
		}
	}
	entry, err := self.sequencer.entry(ctx, self.networkId, pin.GetVersion())
	if err != nil {
		return err
	}
	if entry.value.GetKind() != bridge.AuthEntryKindStatement || !bytes.Equal(entry.pin.GetChain(), pin.GetChain()) ||
		!bytes.Equal(entry.value.GetBody(), signed) {
		return fmt.Errorf("%w: the island log has a different revocation at its reply's position", ErrSidecarActState)
	}
	return nil
}

// See StorageHeld.
func (self *StorageService) RepoHasRefs(ctx context.Context, repoId Id) (bool, error) {
	cluster, err := self.backend.BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		return false, err
	}
	heads, _, err := cluster.List(ctx, storageExportHeadKeyPrefix+EvsKeyId(repoId)+"/", "", 1)
	return 0 < len(heads), err
}

// See StorageHeld.
func (self *StorageService) AloneWaitsFor(ctx context.Context) (*StorageRecoverAlone, error) {
	return self.alone.waitsFor(), nil
}

// See StorageHeld.
func (self *StorageService) Export(ctx context.Context, args *StorageHeldExportArgs) (*StorageExportResult, error) {
	snapshot, err := self.ExportSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer snapshot.Release()
	return ExportStorage(ctx, &StorageExportArgs{
		Source: snapshot, Folder: args.Folder, ExporterId: args.ExporterId, Sign: args.Sign, Progress: args.Progress,
		Settings: self.ExportSettings(),
	})
}

// See StorageHeld.
func (self *StorageService) HintPaired(ctx context.Context, sidecarIds []Id, topic string, version uint64, needed func(sidecarId Id, version uint64) bool) error {
	push, ok := self.host.Push.(*StorageWakePush)
	if !ok {
		return ErrMailRemoteWakeNoIsland
	}
	return push.hintPaired(ctx, sidecarIds, topic, version, needed)
}

// Hints paired devices with MailRemoteWakeHint. A device may unpair or poll while the wake waits for the storage batch or a
// retry, so needed is asked again at each.
func (self *StorageWakePush) hintPaired(ctx context.Context, sidecarIds []Id, topic string, version uint64, needed func(sidecarId Id, version uint64) bool) error {
	ids := make([]connect.Id, 0, len(sidecarIds))
	for _, sidecarId := range sidecarIds {
		ids = append(ids, connect.Id(sidecarId))
	}
	return self.hintSidecars(ctx, ids, MailRemoteWakeHint(topic, version), func(_ context.Context, _, sidecarId Id) bool {
		return needed(sidecarId, version)
	})
}

// See storageHeldNetwork.
func (self *StorageService) networkListenState(ctx context.Context) (*ConfigState, *AclGateSnapshot, error) {
	state, err := self.LogState(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("its log does not read: %w", err)
	}
	if !self.evs.Ready() || !self.gkm.Ready() {
		return nil, nil, fmt.Errorf("its engines are not ready: %w", ErrStorageStoreUnreachable)
	}
	gate, err := self.classifier.snapshot()
	if err != nil {
		return nil, nil, fmt.Errorf("its gate holds no state: %w", err)
	}
	return state, gate, nil
}

// See storageHeldGkmSource.
func (self *StorageService) freezeGkmWrites(ctx context.Context) (func(), error) {
	freezer, ok := self.gkm.(interface {
		FreezeMigrationWrites(context.Context) (func(), error)
	})
	if !ok {
		return nil, fmt.Errorf("%w: the source's GKM writes cannot be frozen", ErrStorageMigrationIncomplete)
	}
	return freezer.FreezeMigrationWrites(ctx)
}
