//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// Checks a plan left by an earlier cut against the current policy and authenticated ladder before another cut
// can activate. Destination-only delivery uses its already committed plan.
func (self *StorageMigrateKeys) prepareActivationDeliveries(ctx context.Context, migrationId Id, repoId Id) error {
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	if carry, ok := self.api.(storageMigrateVerifiedForms); ok && record.Planned {
		plan, err := self.planKeys(ctx, repoId)
		if err != nil {
			return err
		}
		if GkmCause(record.Cause) != plan.Cause || !slices.Equal(record.Deliver, storageMigrateHolderNames(plan.Deliver)) ||
			!slices.Equal(record.Recovery, storageMigrateHolderNames(plan.Recovery)) ||
			!slices.Equal(record.Behind, storageMigrateHolderNames(plan.Behind)) {
			return fmt.Errorf("%w: the key carry no longer matches the new source cut", ErrGkmReformRefused)
		}
		if err := carry.checkMovedCutover(ctx, migrationId, repoId, plan.Cause); err != nil {
			return err
		}
	}
	return self.prepareDeliveries(ctx, record)
}
