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

// Whether the hidden copy's keys are still those of the closed source, before anybody relies on the copy. It prepares and
// writes nothing. ErrGkmReformRefused where they aren't.
func (self *StorageMigrateKeys) checkCutover(ctx context.Context, migrationId Id, repoId Id) error {
	proof, ok := self.api.(storageMigrateCutoverKeys)
	if !ok {
		return fmt.Errorf("%w: the merge provider cannot prove its source keys at cut-over", ErrStorageMigrationIncomplete)
	}
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	plan, err := self.planKeys(ctx, repoId)
	if err != nil {
		return err
	}
	if GkmCause(record.Cause) != plan.Cause {
		return fmt.Errorf("%w: the key carry no longer matches the new source cut", ErrGkmReformRefused)
	}
	return proof.CheckMigrationCutover(ctx, migrationId, repoId, plan.Cause)
}

// The provider's own word on a form that was signed, for a carry whose record is lost.
type storageMigrateHeldForms interface {
	movedFormCause(migrationId Id, repoId Id) (GkmCause, error)
}

// Takes the key carry up again where its record here is lost or older than the form, from the form that this device signed.
// ErrGkmReformRefused where its keychain has none either.
func (self *StorageMigrateKeys) takeUpForm(migrationId Id, repoId Id) error {
	record, err := self.load(migrationId, repoId)
	if err != nil || record.Formed {
		return err
	}
	forms, ok := self.api.(storageMigrateHeldForms)
	if !ok {
		return ErrStorageMigrationIncomplete
	}
	cause, err := forms.movedFormCause(migrationId, repoId)
	if err != nil {
		return err
	}
	record.Formed, record.Cause = true, uint32(cause)
	return self.save(record)
}

// Prepares the deliveries of a copy that opens under a standing merge entry. The form was signed before the entry and is
// never made anew, so its cause stands, whoever the destination has let in or dropped since: a drop there comes after the
// form's pin, and its own log makes the next rotation a REMOVE by it (GkmRemoveDue). The recipients are the destination's
// holders now, also where an earlier call planned others. The source is closed, and still has to be what the form carries.
func (self *StorageMigrateKeys) prepareGivenDeliveries(ctx context.Context, migrationId Id, repoId Id) error {
	proof, ok := self.api.(storageMigrateCutoverKeys)
	if !ok {
		return fmt.Errorf("%w: the merge provider cannot prove its source keys at cut-over", ErrStorageMigrationIncomplete)
	}
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	if !record.Formed || record.Cause == 0 {
		return fmt.Errorf("%w: repo %s's group is not formed at the destination", ErrStorageMigrationState, repoId)
	}
	if err := proof.CheckMigrationCutover(ctx, migrationId, repoId, GkmCause(record.Cause)); err != nil {
		return err
	}
	plan, err := self.planKeys(ctx, repoId)
	if err != nil {
		return err
	}
	record.Deliver = storageMigrateHolderNames(plan.Deliver)
	record.Recovery = storageMigrateHolderNames(plan.Recovery)
	record.Behind = storageMigrateHolderNames(plan.Behind)
	record.Planned = true
	if err := self.save(record); err != nil {
		return err
	}
	return self.mark(ctx, record)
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
