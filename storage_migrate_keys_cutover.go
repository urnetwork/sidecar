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

// Checks a plan left by an earlier cut against the current policy and authenticated ladder before another cut
// can activate. Destination-only delivery uses its already committed plan.
func (self *StorageMigrateKeys) prepareActivationDeliveries(ctx context.Context, migrationId Id, repoId Id) error {
	proof, ok := self.api.(storageMigrateCutoverKeys)
	if !ok {
		return fmt.Errorf("%w: the merge provider cannot prove its source keys at cut-over", ErrStorageMigrationIncomplete)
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
		if GkmCause(record.Cause) != plan.Cause || !slices.Equal(record.Deliver, storageMigrateHolderNames(plan.Deliver)) ||
			!slices.Equal(record.Recovery, storageMigrateHolderNames(plan.Recovery)) ||
			!slices.Equal(record.Behind, storageMigrateHolderNames(plan.Behind)) {
			return fmt.Errorf("%w: the key carry no longer matches the new source cut", ErrGkmReformRefused)
		}
		if err := proof.CheckMigrationCutover(ctx, migrationId, repoId, plan.Cause); err != nil {
			return err
		}
		return self.prepareDeliveries(ctx, record)
	}
	if err := self.prepareDeliveries(ctx, record); err != nil {
		return err
	}
	if _, checkedBeforeSave := self.api.(storageMigrateVerifiedForms); checkedBeforeSave {
		return nil
	}
	return proof.CheckMigrationCutover(ctx, migrationId, repoId, GkmCause(record.Cause))
}
