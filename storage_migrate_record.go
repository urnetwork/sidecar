//go:build !ios_extension && !sidecar_http

// A migration's record (§11.13.1's resume row): migrate/<migration_id>.json in the mover's sealed store, the whole
// SidecarMigration with each repo's step, written by a Commit that swaps the file in at once after every step and
// before the next starts, so a kill or a power loss leaves the record at the last step done. Every step it names runs
// again harmlessly: the place answers its own arrival, /migrate answers a version the destination holds with its
// version (§11.8's 5a), the mirror's sync takes what it lacks, /move answers its own target state 200, activate
// answers an active repo 200. At M2 the driver is the mover, so the driver's sealed record and the mover's are this
// one file.
//
// Incomplete: where the source is hosted or an export the design keeps the record in the mover's store as well, which
// is this device's at M2; a mover other than the driver (storage-moves, M5) keeps its own.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The record's directory in the mover's store.
const storageMigrateRecordPrefix = "migrate/"

// Removes the record of a yes that came to nothing, as though it had not been given.
func (self *StorageMigrationEngine) forget(migrationId Id) error {
	if err := self.args.Store.Remove(storageMigrateRecordName(migrationId)); err != nil {
		return err
	}
	self.stateLock.Lock()
	delete(self.byId, migrationId)
	self.stateLock.Unlock()
	if changed := self.args.Changed; changed != nil {
		changed()
	}
	return nil
}

// The record's file name.
func storageMigrateRecordName(migrationId Id) string {
	return storageMigrateRecordPrefix + migrationId.String() + ".json"
}

// Reads every record once.
func (self *StorageMigrationEngine) load() error {
	self.stateLock.Lock()
	loaded := self.loaded
	self.stateLock.Unlock()
	if loaded {
		return nil
	}
	entries, err := self.args.Store.List(storageMigrateRecordPrefix)
	if err != nil {
		return err
	}
	byId := map[Id]*SidecarMigration{}
	for _, entry := range entries {
		name := entry.Name
		if !strings.HasPrefix(name, storageMigrateRecordPrefix) {
			name = storageMigrateRecordPrefix + name
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		migration, err := self.readRecord(name)
		if err != nil {
			return err
		}
		if migration != nil {
			byId[migration.MigrationId] = migration
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.loaded {
		self.byId = byId
		self.loaded = true
	}
	return nil
}

// Loads one migration record from the engine's sealed directory.
func (self *StorageMigrationEngine) readRecord(name string) (*SidecarMigration, error) {
	reader, err := self.args.Store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	maxByteCount := storageMigrateRecordMaxByteCount(self.settings)
	data, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < int64(len(data)) {
		return nil, fmt.Errorf("%w: %s is too large", ErrSidecarStoreFailed, name)
	}
	migration := &SidecarMigration{}
	if err := json.Unmarshal(data, migration); err != nil {
		return nil, fmt.Errorf("%w: %s does not parse", ErrSidecarStoreFailed, name)
	}
	return migration, nil
}

// A record's bound, a migration's or one repo's keys': settings', the defaults' where it leaves it unset.
func storageMigrateRecordMaxByteCount(settings *SidecarStorageMigrateSettings) int64 {
	if settings != nil && 0 < settings.RecordMaxByteCount {
		return settings.RecordMaxByteCount
	}
	return DefaultSidecarStorageSettings().Migrate.RecordMaxByteCount
}

// Writes migration's record, then keeps it as the engine's and tells Changed.
func (self *StorageMigrationEngine) save(migration *SidecarMigration) error {
	data, err := json.Marshal(migration)
	if err != nil {
		return err
	}
	if storageMigrateRecordMaxByteCount(self.settings) < int64(len(data)) {
		return fmt.Errorf("%w: a migration record past its bound", errInvalidSettings)
	}
	writer, err := self.args.Store.Create(storageMigrateRecordName(migration.MigrationId))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.stateLock.Lock()
	self.byId[migration.MigrationId] = migration.clone()
	self.stateLock.Unlock()
	if changed := self.args.Changed; changed != nil {
		changed()
	}
	return nil
}
