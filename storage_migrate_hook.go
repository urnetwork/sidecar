//go:build !ios_extension && !sidecar_http

// What a migration tells the parts of this device that move with a repo (§11.12's Migration; §15.4's receiver move,
// D-MAIL-17; STORAGE-814 T58): RegisterStorageMigrationHook, which a Community mail receiver registers so it moves only
// with the mail repos' migration (mail_receiver_move.go).
//
//	copying    a repo's copy rounds are about to begin: the destination's holder may get ready, as a new receiver
//	           posts its mail-host key ahead of its listen
//	cut        a repo's cut-over is recorded: its source takes no more writes, so what took them there stops
//	activated  a repo's destination is active, its source freed or freeing after the final round that moved what the
//	           source took meanwhile: what moved with it serves from the destination
//
// A hook hears of a step once its record is saved, on the run's goroutine with no engine lock held, and must not block
// or call the engine. It is told, never asked: what it does cannot stop or fail the migration. A kill between a step's
// record and its hook leaves the hook unheard of for that step, so a hook's part keeps its own record of what it acted
// on and reads the engine's records (List) for what it may have missed. Hooks run only on the device whose engine runs
// the migration.

package sidecar

import (
	"context"
	"slices"
	"sync"
)

// The points a hook hears of (see the file header).
type StorageMigrationHookPoint string

const (
	StorageMigrationHookCopying   StorageMigrationHookPoint = "copying"
	StorageMigrationHookCut       StorageMigrationHookPoint = "cut"
	StorageMigrationHookActivated StorageMigrationHookPoint = "activated"
)

// What a hook is told: the point, the migration's id, reason and stores, and the repo's record, a copy.
type StorageMigrationHookEvent struct {
	Point       StorageMigrationHookPoint
	MigrationId Id
	Reason      SidecarMigrationReason
	Source      StorageStoreRef
	Destination StorageStoreRef
	Repo        *SidecarMigrationRepo
}

// A hook (see the file header).
type StorageMigrationHook func(ctx context.Context, event *StorageMigrationHookEvent)

// The hooks registered on one engine.
type storageMigrationHooks struct {
	stateLock sync.Mutex
	nextId    uint64
	entries   []*storageMigrationHookEntry
}

// One registered hook.
type storageMigrationHookEntry struct {
	id   uint64
	name string
	hook StorageMigrationHook
}

// Adds hook under name, a part's own ("mail-receiver"), after those already there; the answer removes it.
func (self *StorageMigrationEngine) RegisterStorageMigrationHook(name string, hook StorageMigrationHook) func() {
	if hook == nil {
		return func() {}
	}
	hooks := &self.hooks
	hooks.stateLock.Lock()
	hooks.nextId += 1
	id := hooks.nextId
	hooks.entries = append(hooks.entries, &storageMigrationHookEntry{id: id, name: name, hook: hook})
	hooks.stateLock.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			hooks.stateLock.Lock()
			defer hooks.stateLock.Unlock()
			hooks.entries = slices.DeleteFunc(hooks.entries, func(entry *storageMigrationHookEntry) bool {
				return entry.id == id
			})
		})
	}
}

// Tells every hook of point for repo of migration, in the order they registered.
func (self *StorageMigrationEngine) runHooks(ctx context.Context, migration *SidecarMigration, repo *SidecarMigrationRepo, point StorageMigrationHookPoint) {
	hooks := &self.hooks
	hooks.stateLock.Lock()
	entries := slices.Clone(hooks.entries)
	hooks.stateLock.Unlock()
	if len(entries) == 0 {
		return
	}
	event := &StorageMigrationHookEvent{
		Point:       point,
		MigrationId: migration.MigrationId,
		Reason:      migration.Reason,
		Source:      migration.Source.clone(),
		Repo:        repo.clone(),
	}
	if migration.Destination != nil {
		event.Destination = migration.Destination.clone()
	}
	for _, entry := range entries {
		entry.hook(ctx, event)
	}
}

// The point a repo's step reaches as its record is saved, "" for none: its cut-over, and the activation of its
// destination, which a move reaches at freeing or freed and a merge at merged.
func storageMigrationHookPointAfter(step SidecarMigrationStep) StorageMigrationHookPoint {
	switch step {
	case SidecarMigrationStepCut:
		return StorageMigrationHookCut
	case SidecarMigrationStepFreeing, SidecarMigrationStepFreed, SidecarMigrationStepMerged:
		return StorageMigrationHookActivated
	}
	return ""
}
