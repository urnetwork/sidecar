//go:build !ios_extension && !sidecar_http

// The bridge the key carry's external tests reach the engine's own step through (storage_migrate_keys.go). Tests only.

package sidecar

import "context"

// The step each copy round takes before its pushes go over.
func (self *StorageMigrateKeys) TestFollow(ctx context.Context, migrationId Id, repoId Id) error {
	return self.follow(ctx, migrationId, repoId)
}
