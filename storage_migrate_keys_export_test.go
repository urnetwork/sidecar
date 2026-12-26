//go:build !ios_extension && !sidecar_http

// The bridge the key carry's external tests reach the engine's own step through (storage_migrate_keys.go). Tests only.

package sidecar

import "context"

// The step each copy round takes before its pushes go over.
func (self *StorageMigrateKeys) TestFollow(ctx context.Context, migrationId Id, repoId Id) error {
	return self.follow(ctx, migrationId, repoId)
}

// The step before the destination activates a repo: the last follow, the plan of its deliveries and the cut-over's check.
func (self *StorageMigrateKeys) TestPrepareActivation(ctx context.Context, migrationId Id, repoId Id) error {
	return self.prepareActivationDeliveries(ctx, migrationId, repoId)
}

// How many recipients the recorded plan delivers to, and whether its first rotation there is a REMOVE.
func (self *StorageMigrateKeys) TestPlan(migrationId Id, repoId Id) (deliverCount int, remove bool, err error) {
	record, err := self.load(migrationId, repoId)
	if err != nil || !record.Planned {
		return 0, false, err
	}
	return len(record.Deliver), GkmCause(record.Cause) == GkmCauseRemove, nil
}

// The recovery wrap of memberId's that a carry of migrationId makes, or owes.
func (self *verifiedStorageMigrateGkmKeys) TestRecoveryWrap(ctx context.Context, migrationId Id, repoId Id, memberId Id) error {
	_, err := self.recoveryWrap(ctx, migrationId, repoId, memberId.Bytes(), "")
	return err
}
