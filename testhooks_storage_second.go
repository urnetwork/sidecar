//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

import "strings"

// Removes a migration's record and those of its keys, as a disk that lost them.
func LoseStorageMigrationForTest(device *Sidecar, migrationId Id) error {
	engine := device.StorageMigrations()
	if engine == nil {
		return ErrStorageMoveAway
	}
	entries, err := engine.args.Store.List(storageMigrateRecordPrefix)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		// the store names it with its directory or without
		name := strings.TrimPrefix(entry.Name, storageMigrateRecordPrefix)
		if strings.HasPrefix(name, migrationId.String()+"-") {
			if err := engine.args.Store.Remove(storageMigrateRecordPrefix + name); err != nil {
				return err
			}
		}
	}
	return engine.forget(migrationId)
}
