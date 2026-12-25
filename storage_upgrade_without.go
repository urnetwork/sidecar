//go:build !sidecar_http && !ios_extension

package sidecar

import "context"

// See StorageTeamMover. Not here yet: the hidden copies of a merge that stands have to open first.
func (self *storageTeamMover) GoOnWithout(ctx context.Context, migrationId Id) error {
	return ErrStorageMigrationIncomplete
}
