//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// The provider reauthenticates the carried keys from the frozen source at cut-over.
type storageMigrateCutoverKeys interface {
	CheckMigrationCutover(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error
}

// Checks the exact source group and ladder against the chosen signed destination form.
func (self *verifiedStorageMigrateGkmKeys) CheckMigrationCutover(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error {
	return self.checkMovedCutover(ctx, migrationId, repoId, cause)
}

// A provider that can carry a source which went on turning its key while its history was copied.
type storageMigrateFollowedKeys interface {
	// Forms the destination's group again where the source's holds more than the standing form of this migration carries, or
	// where that form names a milder cause. formed is false where the standing one covers the source as it is.
	FollowMigrationSource(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) (formed bool, err error)
}

// Forms again over the source's ladder as it is now (formMoved).
func (self *verifiedStorageMigrateGkmKeys) FollowMigrationSource(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) (bool, error) {
	return self.formMoved(ctx, migrationId, repoId, cause)
}

// Whether an earlier cut's plan is still what the two stores' policies ask for: the same recipients, and a cause that is
// this plan's or the harder REMOVE, which nothing lowers.
func (self *StorageMigrateKeys) planStands(record *storageMigrateKeysRecord, plan *StorageMigrateKeysPlan) bool {
	return (GkmCause(record.Cause) == plan.Cause || GkmCause(record.Cause) == GkmCauseRemove) &&
		slices.Equal(record.Deliver, storageMigrateHolderNames(plan.Deliver)) &&
		slices.Equal(record.Recovery, storageMigrateHolderNames(plan.Recovery)) &&
		slices.Equal(record.Behind, storageMigrateHolderNames(plan.Behind))
}

// Checks a plan left by an earlier cut against the current policy and authenticated ladder before another cut
// can activate, and plans anew where the policy moved on. Destination-only delivery uses its already committed plan.
func (self *StorageMigrateKeys) prepareActivationDeliveries(ctx context.Context, migrationId Id, repoId Id) error {
	proof, ok := self.api.(storageMigrateCutoverKeys)
	if !ok {
		return fmt.Errorf("%w: the merge provider cannot prove its source keys at cut-over", ErrStorageMigrationIncomplete)
	}
	if err := self.follow(ctx, migrationId, repoId); err != nil {
		return err
	}
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	if record.Planned {
		plan, err := self.planKeys(ctx, repoId)
		if err != nil {
			return err
		}
		if self.planStands(record, plan) {
			if err := proof.CheckMigrationCutover(ctx, migrationId, repoId, GkmCause(record.Cause)); err != nil {
				return err
			}
			return self.prepareDeliveries(ctx, record)
		}
		if 0 < len(record.Delivered) || 0 < len(record.Refused) || 0 < len(record.Recovered) || 0 < len(record.RecoveryReceipts) {
			return fmt.Errorf("%w: the key carry no longer matches the new source cut", ErrGkmReformRefused)
		}
		// nothing is delivered before the repo is active, so the earlier cut's plan binds nothing: a device admitted or
		// removed at the destination since makes a new one, checked and saved as a first one is
		record.Planned = false
	}
	if err := self.prepareDeliveries(ctx, record); err != nil {
		return err
	}
	if _, checkedBeforeSave := self.api.(storageMigrateVerifiedForms); checkedBeforeSave {
		return nil
	}
	return proof.CheckMigrationCutover(ctx, migrationId, repoId, GkmCause(record.Cause))
}
