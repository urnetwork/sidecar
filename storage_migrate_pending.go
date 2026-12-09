//go:build !ios_extension && !sidecar_http

// The bar's pending state (§11.13.1's bar row; FS-141): every repo of a migration not done, with its migration's
// state, which the apps show as the storage bar until the repo's free. A repo the person skipped, or one past its
// free, shows nothing.

package sidecar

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
	pending := []*SidecarMigrationBarRepo{}
	for _, migration := range migrations {
		if migration.State == SidecarMigrationDone {
			continue
		}
		for _, repo := range migration.Repos {
			if repo.Finished() {
				continue
			}
			pending = append(pending, &SidecarMigrationBarRepo{
				MigrationId: migration.MigrationId, Reason: migration.Reason, State: migration.State, Repo: *repo,
			})
		}
	}
	return pending
}
