//go:build !sidecar_http && !ios_extension

// The person's later devices, each bringing its own storage into the log that the first one's move left with the hosted
// store (owner decision 1339). Not here yet: no record of it is ever made, so nothing of it asks anybody.

package sidecar

import "context"

// Goes on with a second device's record, whose run the caller has claimed.
func (self *storageTeamMover) goOnSecond(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	return ErrStorageMigrationIncomplete
}

// See StorageTeamMover.
func (self *storageTeamMover) Next(ctx context.Context) (*SidecarMigration, error) {
	return nil, nil
}

func (self *storageTeamMover) ApproveSecondStorage(ctx context.Context, migrationId Id) error {
	return ErrStorageMigrationIncomplete
}

// See StorageTeamMover.
func (self *storageTeamMover) AnswerRemovedDevice(ctx context.Context, migrationId Id, remove bool) error {
	return ErrStorageMigrationIncomplete
}

// See StorageTeamMover.
func (self *storageTeamMover) PauseSession(ctx context.Context, migrationId Id) error {
	return ErrStorageMigrationIncomplete
}

// See StorageTeamMover.
func (self *storageTeamMover) Others(ctx context.Context) ([]StorageTeamDevice, error) {
	return nil, nil
}
