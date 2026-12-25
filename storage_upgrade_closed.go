//go:build !sidecar_http && !ios_extension

// A repo that a move to the hosted store closes on this device (storage_upgrade_repo.go) isn't closed for longer than its
// last round takes (owner decision 1396):
//
//	before   rounds go on until at most storageUpgradeCutByteCount is left. Then the disk has to have room for the rest,
//	         and the runner says whether the files may go: paid, and over a connection that the person lets them use. A repo
//	         that brings nothing before it is closed asks the same
//	closed   recorded first. The run goes on over every connection, and in a move that is paused or failed too
//	refused  our servers take nothing without payment, over a limit or without room, or the disk here is full: they give
//	         the hidden copy up, and the repo opens here again, before anybody is told what the move waits for
//	held     the same once nothing more of it has arrived for storageUpgradeHeldMax, whatever the reason
//
// Only our servers can give the hidden copy up, so the repo stays closed while they don't answer. The page says that its
// changes wait (StorageMoveView.ClosedName).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The most of a repo that may be left to bring as it closes here.
	storageUpgradeCutByteCount = 20 * 1000 * 1000
	// How many rounds a repo in use gets for that in one call.
	storageUpgradeCutRoundCount = 10
	// How long a closed repo is tried with nothing more of it arriving.
	storageUpgradeHeldMax = 10 * time.Minute
)

// A repo that is closed on this device, from before it closes until it is open with the hosted store or here again.
type SidecarMigrationClosed struct {
	AtMillis int64 `json:"at_ms"`
	// Since when nothing more of it arrived, 0 while nothing holds it, and how many versions the hidden copy had then.
	HeldMillis          int64  `json:"held_ms,omitempty"`
	ArrivedVersionCount uint64 `json:"arrived_version_count,omitempty"`
	// Its hidden copy is given up, and it opens here again.
	Reopens bool `json:"reopens,omitempty"`
}

// The repo that this move has closed on this device, nil for none.
func (self *SidecarMigration) closedRepo() *SidecarMigrationRepo {
	if self == nil {
		return nil
	}
	if self.Upgrade != nil && self.Upgrade.Config != nil && self.Upgrade.Config.Closed != nil {
		return self.Upgrade.Config
	}
	for _, repo := range self.Repos {
		if repo.Closed != nil {
			return repo
		}
	}
	return nil
}

// Records repo as closed here, or as open.
func (self *storageUpgradeRun) recordClosed(repo *SidecarMigrationRepo, closed bool) error {
	switch {
	case !closed:
		repo.Closed = nil
	case repo.Closed == nil:
		repo.Closed = &SidecarMigrationClosed{AtMillis: self.nowMillis()}
	}
	return self.save()
}

// The device's time, in milliseconds.
func (self *storageUpgradeRun) nowMillis() int64 {
	return self.mover.sidecar.clock.Now().UnixMilli()
}

// Closes repo here once little of it is left to bring and nothing stands in the way of that. errStorageMoveStopped where
// the files may not go now.
func (self *storageUpgradeRun) close(ctx context.Context, one *storageMigrationRun, repo *SidecarMigrationRepo) error {
	if repo.Closed == nil {
		leftByteCount, err := self.catchUp(ctx, one, repo)
		if err != nil {
			return err
		}
		if missing := self.mover.missingRoom(leftByteCount); 0 < missing {
			return fmt.Errorf("%w: %d bytes are missing for a repo's last round", ErrStorageDiskFull, missing)
		}
		// from here on another connection doesn't end the run, so the answer holds
		self.door.set(true)
		if !self.settings(repo) && !self.door.allows(ctx) {
			self.door.set(false)
			return errStorageMoveStopped
		}
		if err := self.recordClosed(repo, true); err != nil {
			repo.Closed = nil
			self.door.set(false)
			return err
		}
	}
	return self.cut(ctx, one, repo)
}

// Whether repo is the config repo, which moves before anything is paid and over every connection.
func (self *storageUpgradeRun) settings(repo *SidecarMigrationRepo) bool {
	return repo == self.migration.Upgrade.Config
}

// Brings what repo got since its last round, until little enough is left, and answers how much that may be: all of it
// where its history arrives only once it is closed.
func (self *storageUpgradeRun) catchUp(ctx context.Context, one *storageMigrationRun, repo *SidecarMigrationRepo) (leftByteCount int64, err error) {
	if repo.WholeArrival {
		return repo.ByteCount, nil
	}
	for range storageUpgradeCutRoundCount {
		_, err := one.copyRoundTaking(ctx, repo, false)
		if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY) {
			return repo.ByteCount, nil
		}
		if err != nil {
			return 0, err
		}
		if one.tookByteCount <= storageUpgradeCutByteCount {
			return storageUpgradeCutByteCount, nil
		}
	}
	return 0, fmt.Errorf("%w: a repo gets more than its rounds bring", ErrStorageMoveAway)
}

// Judges what keeps a closed repo from its end, missing being no failure of the repo's own. True where the repo goes on
// after all; else the error to end the call with, the repo open here again if it may be.
func (self *storageUpgradeRun) hold(ctx context.Context, repo *SidecarMigrationRepo, missing error) (goesOn bool, err error) {
	closed := repo.Closed
	if closed == nil {
		return false, missing
	}
	if !closed.Reopens && !storageUpgradeRefused(missing) {
		now := self.nowMillis()
		if closed.HeldMillis == 0 || closed.ArrivedVersionCount < self.arrivedVersionCount || now < closed.HeldMillis {
			closed.HeldMillis, closed.ArrivedVersionCount = now, max(closed.ArrivedVersionCount, self.arrivedVersionCount)
			return false, errors.Join(missing, self.save())
		}
		if now-closed.HeldMillis < storageUpgradeHeldMax.Milliseconds() {
			return false, missing
		}
	}
	if err := self.takeBack(ctx, repo); err != nil {
		// they don't answer now, and the next try asks them again
		return false, err
	}
	return repo.Step == SidecarMigrationStepActivated, missing
}

// Whether err is a refusal of our servers, or this device's full disk, which the next try finds again.
func storageUpgradeRefused(err error) bool {
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL,
	} {
		if IsEvsRefusal(err, code) {
			return true
		}
	}
	if refusal := (*SidecarApiError)(nil); errors.As(err, &refusal) && refusal.Status == http.StatusPaymentRequired {
		return true
	}
	return errors.Is(err, ErrStorageMoveUnpaid) || errors.Is(err, ErrStorageDiskFull) || errors.Is(err, syscall.ENOSPC)
}
