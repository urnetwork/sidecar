//go:build sidecar_testhooks

// A move's copy and its replay (§11.13.1's copy row), apart from the migration that runs them: for a test that has the
// services of two stores and none of the devices and people a migration asks.

package sidecar

import (
	"context"
)

// The mirror a migration copies repoId's store into, as its copy rounds open it.
func (self *EvsClient) MigrationMirrorForTest(repoId Id, migrationId Id) (*EvsMirror, error) {
	return newEvsMigrationMirror(self, repoId, migrationId, DefaultEvsMirrorSettings())
}

// A copy round's first half: the source's refs into the mirror.
func (self *EvsMirror) SyncMigrationForTest(ctx context.Context) (*EvsMirrorSyncResult, error) {
	return self.syncMigration(ctx)
}

// Its second half, the last round's with its slots: the mirror into this repo's store, over the re-seed route of a store
// in a recovery, which takes what the migrate route takes.
func (self *EvsRepo) ReplayMigrationForTest(ctx context.Context, mirror *EvsMirrorStore) (*EvsReseedResult, error) {
	return self.reseedMigration(ctx, mirror, Id{}, true)
}
