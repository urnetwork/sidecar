//go:build !ios_extension

package sidecar

import "context"

// One pass of a storage move's copy of repoId from client, into the store the move keeps on this device.
func SyncEvsMigrationForTest(ctx context.Context, client *EvsClient, repoId Id, migrationId Id) (*EvsMirror, *EvsMirrorSyncResult, error) {
	mirror, err := newEvsMigrationMirror(client, repoId, migrationId, DefaultEvsMirrorSettings())
	if err != nil {
		return nil, nil, err
	}
	result, err := mirror.syncMigration(ctx)
	return mirror, result, err
}
