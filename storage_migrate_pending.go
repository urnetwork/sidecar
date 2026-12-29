//go:build !ios_extension && !sidecar_http

// The bar's pending state (§11.13.1's bar row; FS-141): every repo of a migration not done, with its migration's
// state, which the apps show as the storage bar until the repo is freed and its keys arrive, and every repo the
// person skipped, which stays where it is with its bar standing (question storage-plan-skipped-repos, QD-1572; FS-133)
// until a later migration frees it, but for the kinds that hold nothing a person misses (SidecarMigrationKindKeepsBar).
// A repo past its free shows nothing.
//
// The engine fills the bar's fields of §5.4's SidecarStorageState as one of its sources ("migrate";
// FillStorageStatus), a Sidecar's own engine registering it when it is built (Sidecar.StorageMigrations), so `ur
// storage status` and every app's Storage() read the same bar.
//
// Incomplete: a skipped repo deleted at its source still shows until a later migration names it: the source's
// deletion is read by the routing that keeps a skipped repo at its old store (storage-moves).

package sidecar

import (
	"math"

	"github.com/urnetwork/sidecar/protocol"
)

// One repo the bar shows.
type SidecarMigrationBarRepo struct {
	MigrationId Id
	Reason      SidecarMigrationReason
	State       SidecarMigrationState
	Repo        SidecarMigrationRepo
}

// See the file header. Nil where the records cannot be read, which shows no bar rather than a wrong one.
func (self *StorageMigrationEngine) Pending() []*SidecarMigrationBarRepo {
	migrations, err := self.List()
	if err != nil {
		return nil
	}
	return storageMigrationPending(migrations)
}

// The state a person sees: a move of which everything has moved is done, though its run stands for as long as something is
// left to clean on this device, which may be days (§11.13.1).
func (self *SidecarMigration) shownState() SidecarMigrationState {
	if self.State == SidecarMigrationRunning && self.Stage == StorageMoveStageCleaning {
		return SidecarMigrationDone
	}
	return self.State
}

// Whether a repo of kind that the person skipped is content that waits, for which the bar stands. The settings they left
// behind are none, nor is the list of what each device listens on, which each writes again in the store it uses.
func SidecarMigrationKindKeepsBar(kind protocol.RepoKind) bool {
	return kind != protocol.RepoKind_REPO_KIND_CONFIG && kind != protocol.RepoKind_REPO_KIND_LISTENERS
}

// The repos' key clients ask the migrations too.
func init() {
	storageMoveNamesRepo = func(sidecar *Sidecar, repoId Id) bool {
		engine := sidecar.StorageMigrations()
		return engine != nil && engine.brings(repoId)
	}
}

// Whether the newest migration that names the repo has not freed it in its source, or left it there: the destination's
// log may name it by then, while this device's keys of it are the source's still. False where the records can't be read.
func (self *StorageMigrationEngine) brings(repoId Id) bool {
	if err := self.load(); err != nil {
		return false
	}
	brings := false
	for _, migration := range self.migrationSnapshot() {
		if repo := migration.repo(repoId); repo != nil {
			brings = repo.Step != SidecarMigrationStepFreed
		}
	}
	return brings
}

// The bar's repos of migrations, listed oldest id first.
func storageMigrationPending(migrations []*SidecarMigration) []*SidecarMigrationBarRepo {
	// a repo a later migration freed shows no bar for an earlier one's skip
	freedAfter := map[Id]int{}
	for i, migration := range migrations {
		for _, repo := range migration.Repos {
			if repo.Step == SidecarMigrationStepFreed {
				freedAfter[repo.RepoId] = i
			}
		}
	}
	pending := []*SidecarMigrationBarRepo{}
	for i, migration := range migrations {
		for _, repo := range migration.Repos {
			switch {
			case repo.Step == SidecarMigrationStepFreed:
				continue
			case repo.Step == SidecarMigrationStepSkipped:
				if !SidecarMigrationKindKeepsBar(repo.Kind) {
					continue
				}
				if freed, ok := freedAfter[repo.RepoId]; ok && i < freed {
					continue
				}
			case migration.shownState() == SidecarMigrationDone:
				continue
			}
			pending = append(pending, &SidecarMigrationBarRepo{
				MigrationId: migration.MigrationId, Reason: migration.Reason, State: migration.shownState(), Repo: *repo,
			})
		}
	}
	return pending
}

// The bar's fields of §5.4's SidecarStorageState, a StorageStatusSource: MigrationBytes, the bytes of every repo the bar
// shows (0 before a migration's inventory counts them); Migrations, the migrations not done or holding a repo the bar
// shows, never fewer than another source counted; and Migration, the newest's state. Records that cannot be read fill
// nothing.
func (self *StorageMigrationEngine) FillStorageStatus(state *SidecarStorageState) {
	if self.load() == nil {
		self.fillLoadedMigrationStatus(state)
	}
}

// A status source must use memory alone. A damaged record must never yield a partial count or
// panic during startup, even if it parsed as JSON with a null repo.
func (self *StorageMigrationEngine) fillLoadedMigrationStatus(state *SidecarStorageState) {
	migrations := self.migrationSnapshot()
	if len(migrations) == 0 {
		return
	}
	for _, migration := range migrations {
		if migration.MigrationId == (Id{}) {
			return
		}
		switch migration.State {
		case SidecarMigrationPending, SidecarMigrationClashed, SidecarMigrationRunning,
			SidecarMigrationPaused, SidecarMigrationDone, SidecarMigrationFailed:
		default:
			return
		}
		for _, repo := range migration.Repos {
			if repo == nil || repo.ByteCount < 0 {
				return
			}
		}
	}
	shown := map[Id]bool{}
	byteCount := int64(0)
	for _, repo := range storageMigrationPending(migrations) {
		if math.MaxInt64-byteCount < repo.Repo.ByteCount {
			return
		}
		byteCount += repo.Repo.ByteCount
		shown[repo.MigrationId] = true
	}
	for _, migration := range migrations {
		if migration.shownState() != SidecarMigrationDone {
			shown[migration.MigrationId] = true
		}
	}
	state.MigrationBytes = byteCount
	state.Migrations = max(state.Migrations, len(shown))
	// ids grow with their time (id.go), so the last listed is the newest
	state.Migration = string(migrations[len(migrations)-1].shownState())
}

// Names each store of migrations that has no name yet as the network's config names its holder now: a move is recorded
// as its device joins a store, before it can read the names there. The bar and the wizard say them (DESIGN-UI.md ST1).
func (self *Sidecar) NameStorageMigrations(migrations []*SidecarMigration) {
	name := func(ref *StorageStoreRef) {
		if ref != nil && ref.Name == "" && ref.HolderId != nil && !storageRefHosted(*ref) {
			ref.Name = self.storageHolderConfigName(*ref.HolderId)
		}
	}
	for _, migration := range migrations {
		name(&migration.Source)
		name(migration.Destination)
		for i := range migration.Destinations {
			name(&migration.Destinations[i])
		}
	}
}
