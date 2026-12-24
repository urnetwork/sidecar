//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-138's lost-holder twin (D-EVS-81; §11.13.1's lost-holder paragraph, R-EVS-33; STORAGE-814 T48) on T2: the store's
// holder, exported, moves its log one entry past the export, which its owner's device keeps, and is then lost with its
// disk. A new device's empty store takes the newest export whole (sidecar.RestoreStorageRecovery), a kill after the
// recovery's record running again to the end; its service opens through the recovery's resume (ResumeMigrations), a
// kill at the resume failing that open and the next one resuming, with its log at the export's tip refusing every
// append with restore_required and its reseed gate on; the person's finish is refused while the log waits; the owner's
// device uploads its retained run (sidecar.RecoverStorageDevice), which restores the log to the device's tip; the
// person finishes, the gate goes off, and the holder continues the log at that tip plus one.
//
// Readings and gaps: the evs and gkm engines are inert here (fs138.go's header), so the device re-seeds no repo
// through evs: a repo's order and stops are storage_recover_test.go's, and evs's re-seed route's own tests hold what it
// takes. The new holder's designation, the wizard that names it and its drive over evs/store are not built
// (storage_recover.go's incomplete). Exhaustive kill schedules are the review phase's.

package fault

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The twin's world: FS-138's, the owner device's retained run past the export, and the new holder's store.
type fs138RecoverWorld struct {
	*fs138World
	upload *sidecar.ConfigReseedUpload
	moved  *bridge.AuthPin
	// the new holder's disk, its service and the recovery the service resumed
	recoveryId sidecar.Id
	disk       sidecar.StorageFs
	service    *sidecar.StorageService
	recovery   *sidecar.StorageRecovery
}

// The owner device's log client of the store service holds, in process.
func (self *fs138RecoverWorld) logClient(service *sidecar.StorageService) (sidecar.ConfigLogClient, error) {
	holderId := self.world.OwnerSidecarId()
	peer := &sidecar.StoragePeer{NetworkId: self.world.NetworkId(), ClientId: sidecar.NewId(), SidecarId: holderId, InProcess: true}
	ref := sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: &holderId, Name: "desktop"}
	return sidecar.NewStorageInProcessStoreHandle(ref, service, peer).LogClient()
}

// The holder's log moves one entry past the export, and the owner's device keeps the run, which it later uploads.
func (self *fs138RecoverWorld) moveOn(ctx context.Context, net *Net) error {
	client, err := self.logClient(self.service)
	if err != nil {
		return err
	}
	self.world.SetTip(self.tip)
	if self.moved, err = client.PostConfigDelta(ctx, self.world.MemberAdmit()); err != nil {
		return err
	}
	self.world.SetTip(self.moved)
	projection, err := client.ReadConfigProjection(ctx, 0)
	if err != nil {
		return err
	}
	if !proto.Equal(projection.Tip, self.moved) || projection.More {
		return fmt.Errorf("the holder's log reads at %v", projection.Tip)
	}
	self.upload = &sidecar.ConfigReseedUpload{
		SignedGenesis: projection.SignedGenesis, Entries: projection.Entries, Rows: projection.Rows,
		ConfigPushes: self.world.ConfigPushes(0, 1),
	}
	return nil
}

// The holder is lost with its disk; a new device's empty store takes the newest export whole, a kill after the record
// running again to the end.
func (self *fs138RecoverWorld) restore(ctx context.Context, net *Net) error {
	if err := self.fs138World.service.Close(); err != nil {
		return err
	}
	offer, err := sidecar.ImportStorageCheck(ctx, self.folder, &sidecar.StorageExportCheck{NetworkId: self.world.NetworkId()}, nil)
	if err != nil {
		return err
	}
	defer offer.Reader.Close()
	self.recoveryId = sidecar.NewId()
	self.disk = sidecartest.NewFakeFs(net.Faults(), nil)
	backend, err := sidecar.OpenStorageBackend(self.disk, sidecar.StorageStoreDirectoryName(self.world.NetworkId(), nil), net.Clock(), nil)
	if err != nil {
		return err
	}
	defer backend.Close()
	args := &sidecar.StorageRecoverRestoreArgs{
		Backend: backend, Offer: offer, RecoveryId: self.recoveryId, Origin: sidecar.SidecarActConfirmed,
		Barrier: func(at sidecar.StorageRecoverBarrier, recoveryId sidecar.Id) error {
			if at == sidecar.StorageRecoverBarrierRecord {
				return errors.New("killed after the record")
			}
			return nil
		},
	}
	if _, err := sidecar.RestoreStorageRecovery(ctx, args); err == nil {
		return errors.New("the kill after the record did not stop the restore")
	}
	args.Barrier = nil
	record, err := sidecar.RestoreStorageRecovery(ctx, args)
	if err != nil {
		return err
	}
	if record.Phase != sidecar.StorageRecoveryRestored || uint64(record.WrittenCount) != offer.Reader.Manifest().GetObjectCount() ||
		!proto.Equal(record.Floor(), self.tip) {
		return fmt.Errorf("the recovery's record reads %+v", record)
	}
	return nil
}

// The new holder's service, opened through the recovery's resume; kill ends the open at the resume.
func (self *fs138RecoverWorld) open(net *Net, kill bool) (*sidecar.StorageService, error) {
	return sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: self.world.NetworkId(),
		Fs:        self.disk,
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return fs128Engine{}, fs128Engine{}, nil
		},
		HolderId: self.world.OwnerSidecarId,
		Clock:    net.Clock(),
		OsClock:  fs128OsClock{clock: net.Clock()},
		ResumeMigrations: func(ctx context.Context, service *sidecar.StorageService) error {
			recovery, err := sidecar.ResumeStorageRecovery(ctx, service, self.world.NetworkId(), func(at sidecar.StorageRecoverBarrier, recoveryId sidecar.Id) error {
				if kill && at == sidecar.StorageRecoverBarrierResume {
					return errors.New("killed at the resume")
				}
				return nil
			})
			if err != nil {
				return err
			}
			self.recovery = recovery
			return nil
		},
	})
}

// The new holder's store opens, a kill at the resume failing that open and the next one resuming: the log at the
// export's tip refuses every append, the reseed gate is on, and the person's finish waits for the log.
func (self *fs138RecoverWorld) resume(ctx context.Context, net *Net) error {
	if _, err := self.open(net, true); err == nil {
		return errors.New("the kill at the resume did not stop the open")
	}
	service, err := self.open(net, false)
	if err != nil {
		return err
	}
	self.service = service
	recovery := self.recovery
	context.AfterFunc(net.Context(), func() {
		recovery.Close()
		_ = service.Close()
	})
	if !service.Host().GatesOrClosed().Reseed() {
		return errors.New("the recovered store's reseed gate is off")
	}
	client, err := self.logClient(service)
	if err != nil {
		return err
	}
	if tip, err := service.ConfigSequencer().Tip(ctx, self.world.NetworkId()); err != nil || !proto.Equal(tip, self.tip) {
		return fmt.Errorf("the recovered log reads at %v: %v", tip, err)
	}
	if _, err := client.PostConfigDelta(ctx, self.world.MemberAdmit()); !fs138RestoreRequired(err) {
		return fmt.Errorf("the recovered store took an append before its restore: %v", err)
	}
	if err := self.recovery.Finish(ctx, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoveryLogPending) {
		return fmt.Errorf("a finish before the log's restore: %v", err)
	}
	return nil
}

// The owner's device sends the new holder its retained run, which carries the log past the export.
func (self *fs138RecoverWorld) device(ctx context.Context, net *Net) error {
	holder, err := self.logClient(self.service)
	if err != nil {
		return err
	}
	result, err := sidecar.RecoverStorageDevice(ctx, &sidecar.StorageRecoverDeviceArgs{
		RecoveryId: self.recoveryId, SidecarId: self.world.OwnerSidecarId(), Origin: sidecar.SidecarActConfirmed,
		Log: fs138Uploader{upload: self.upload}, Holder: holder,
	})
	if err != nil {
		return err
	}
	if result.LogWaiting || result.Log == nil || !result.Log.Written || !proto.Equal(result.Log.Tip, self.moved) {
		return fmt.Errorf("the device's part: %+v", result)
	}
	return nil
}

// The person finishes: the gate goes off, and the holder continues the log at the device's tip plus one.
func (self *fs138RecoverWorld) finish(ctx context.Context, net *Net) error {
	if err := self.recovery.Finish(ctx, sidecar.SidecarActConfirmed); err != nil {
		return err
	}
	if self.service.Host().GatesOrClosed().Reseed() {
		return errors.New("the finished recovery left the reseed gate on")
	}
	client, err := self.logClient(self.service)
	if err != nil {
		return err
	}
	pin, err := client.PostConfigDelta(ctx, self.world.MemberAdmit())
	if err != nil || pin.GetVersion() != self.moved.GetVersion()+1 {
		return fmt.Errorf("the recovered holder did not continue the log: %v %v", pin, err)
	}
	return nil
}

// Whether the log routes answered 409 restore_required, as the store's log client reads it.
func fs138RestoreRequired(err error) bool {
	var refused *sidecar.SidecarApiError
	return errors.As(err, &refused) && refused.Status == http.StatusConflict && refused.Code == sidecar.SidecarApiCodeRestoreRequired
}

// The owner device's log client, which posts its retained run as ConfigClient.UploadReseed would.
type fs138Uploader struct {
	upload *sidecar.ConfigReseedUpload
}

// See sidecar.StorageRecoverLogUploader.
func (self fs138Uploader) UploadReseed(ctx context.Context, poster sidecar.ConfigReseedPoster, sidecarId sidecar.Id, configPushes [][]byte) (*sidecar.ConfigReseedAnswer, error) {
	return poster.PostConfigReseed(ctx, self.upload)
}

// See the file header.
func Fs138HolderRecovers(net *Net) *Schedule {
	world := &fs138RecoverWorld{fs138World: newFs138World()}
	steps := []*Step{
		{Actor: "desktop", Action: world.fs138World.setup},
		{Actor: "desktop", Action: func(ctx context.Context, net *Net) error {
			world.service = world.fs138World.service
			return world.exportKilledAndRerun(ctx, net)
		}},
		{Actor: "desktop", Action: world.moveOn},
		{Actor: "newDevice", Action: world.restore},
		{Actor: "newDevice", Action: world.resume},
		{Actor: "desktop", Action: world.device},
		{Actor: "newDevice", Action: world.finish},
		{Actor: "desktop", Action: world.removeFolder},
	}
	return &Schedule{Id: "FS-138", Steps: steps, Check: []Invariant{world.exportUnchanged()}, Tiers: []Tier{TierT2}}
}
