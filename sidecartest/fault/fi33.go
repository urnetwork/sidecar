//go:build !sidecar_http && !sidecar_page && !ios_extension

// FI-33's oracle (§22.8; catalog.yml's oracle EVS1-M2-52, storage-migrate-engine; D-TEST-19): store migration. A
// source object is freed only after the destination has verified the whole closure of its repo, writes that reached
// the source during the run included; a kill or power cut at any step resumes to the end a run without it reaches, no
// repo or object lost or freed early; nothing a person skipped is freed.
//
// A schedule that moves repos adds a witness as the Net's process Fi33WitnessName (AddFi33Witness): the mover's
// records, read for each repo's step, and a store's objects of a repo by key with each one's SHA-256, keyed as both
// stores name them (the migration list route's logical keys, or the content-addressed seg/<repo>/<id> keys, which every
// store shares). The schedule seeds the witness with each source's objects once their history is written (Seed), so
// a run that frees within a single step is judged too. After every step, and at the end, each repo is judged by the
// newest migration naming it, since an older one's source or destination may since have moved on (a retry under a new
// id, the renewal twin's way back, a skipped repo moved later):
//
//   - a repo short of its free, a skipped one among them, keeps at its source every object the witness has seen there,
//     byte for byte: nothing freed early, a write the source took mid-run kept from the check that first saw it;
//   - a repo its record reads freed has, at its destination, every object the witness saw at its source, byte for
//     byte: the whole closure, the run's late writes included, verified there before the source went.
//
// The witness lists only objects no step but the migration's free removes: a schedule whose steps erase, drop or
// collect at the source mid-run lists the content-addressed segments alone, whose bytes never change. A repo's keys
// and deliveries are FI-28's (storage-migrate-keys), each clash's choice FS-133's own check (storage-migrate-clash),
// and that content changes stores only through a migration is the services' refusal of any other route, which FS-132's
// stale-client push shows. FS-132's T2 schedule, the witness's first user, is not built yet (incomplete): the oracle's
// rules are held by fi33_test.go over a fake witness, and sidecartest's migration world checks the same rules at every
// barrier of a real engine's run (storage_world_test.go).

package fault

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The Net's process name FI-33's witness runs under.
const Fi33WitnessName = "store-migration"

// What FI-33's oracle reads. See the file header.
type Fi33Witness struct {
	// The mover's migration records, as a restarted engine reads them (StorageMigrationEngine.List).
	Records func(ctx context.Context) ([]*sidecar.SidecarMigration, error)
	// A store's objects of a repo, the store as a record names it: each key with its bytes' SHA-256.
	Objects func(ctx context.Context, store sidecar.StorageStoreRef, repoId sidecar.Id) (map[string][sha256.Size]byte, error)

	stateLock sync.Mutex
	// by store, then repo: every object seen there while the repo was short of its free
	seen map[string]map[sidecar.Id]map[string][sha256.Size]byte
}

// Adds witness as the Net's FI-33 witness, which a schedule naming FI(33) does at its setup.
func AddFi33Witness(net *Net, witness *Fi33Witness) error {
	if witness == nil || witness.Records == nil || witness.Objects == nil {
		return errors.New("FI-33's witness needs the records and the stores' objects")
	}
	_, err := net.AddProcess(Fi33WitnessName, func(context.Context, string) (any, error) {
		return witness, nil
	})
	return err
}

var _ = RegisterInvariant(33, func(ctx context.Context, oracle *Oracle) error {
	witness, ok := oracle.Net.Process(Fi33WitnessName).(*Fi33Witness)
	if !ok {
		return errors.New("store migration has no witness")
	}
	return witness.Check(ctx)
})

// A store's name in the witness: its mode and holder.
func fi33Store(store sidecar.StorageStoreRef) string {
	if store.HolderId == nil {
		return string(store.Mode)
	}
	return string(store.Mode) + "/" + store.HolderId.String()
}

// The objects seen at store for repoId, made on first use. Called with stateLock held.
func (self *Fi33Witness) seenAt(store sidecar.StorageStoreRef, repoId sidecar.Id) map[string][sha256.Size]byte {
	if self.seen == nil {
		self.seen = map[string]map[sidecar.Id]map[string][sha256.Size]byte{}
	}
	byRepo := self.seen[fi33Store(store)]
	if byRepo == nil {
		byRepo = map[sidecar.Id]map[string][sha256.Size]byte{}
		self.seen[fi33Store(store)] = byRepo
	}
	objects := byRepo[repoId]
	if objects == nil {
		objects = map[string][sha256.Size]byte{}
		byRepo[repoId] = objects
	}
	return objects
}

// Records what store holds of each repo as seen, before a run that may free within one step.
func (self *Fi33Witness) Seed(ctx context.Context, store sidecar.StorageStoreRef, repoIds ...sidecar.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, repoId := range repoIds {
		objects, err := self.Objects(ctx, store, repoId)
		if err != nil {
			return fmt.Errorf("repo %s at %s: %w", repoId, fi33Store(store), err)
		}
		seen := self.seenAt(store, repoId)
		for key, sum := range objects {
			seen[key] = sum
		}
	}
	return nil
}

// FI-33's rules at this moment. See the file header.
func (self *Fi33Witness) Check(ctx context.Context) error {
	migrations, err := self.Records(ctx)
	if err != nil {
		return fmt.Errorf("the mover's records: %w", err)
	}
	migrations = slices.Clone(migrations)
	slices.SortFunc(migrations, func(a *sidecar.SidecarMigration, b *sidecar.SidecarMigration) int {
		return a.MigrationId.Cmp(b.MigrationId)
	})
	type judged struct {
		migration *sidecar.SidecarMigration
		repo      *sidecar.SidecarMigrationRepo
	}
	newest := map[sidecar.Id]judged{}
	order := []sidecar.Id{}
	for _, migration := range migrations {
		for _, repo := range migration.Repos {
			if _, ok := newest[repo.RepoId]; !ok {
				order = append(order, repo.RepoId)
			}
			newest[repo.RepoId] = judged{migration: migration, repo: repo}
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, repoId := range order {
		latest := newest[repoId]
		if latest.repo.Step == sidecar.SidecarMigrationStepFreed {
			if err := self.checkFreed(ctx, latest.migration, repoId); err != nil {
				return err
			}
			continue
		}
		if err := self.checkKept(ctx, latest.migration, latest.repo); err != nil {
			return err
		}
	}
	return nil
}

// A repo short of its free keeps every object seen at its source, and what the source holds now is seen.
func (self *Fi33Witness) checkKept(ctx context.Context, migration *sidecar.SidecarMigration, repo *sidecar.SidecarMigrationRepo) error {
	objects, err := self.Objects(ctx, migration.Source, repo.RepoId)
	if err != nil {
		return fmt.Errorf("migration %s, repo %s at its source: %w", migration.MigrationId, repo.RepoId, err)
	}
	seen := self.seenAt(migration.Source, repo.RepoId)
	for key, sum := range seen {
		if held, ok := objects[key]; !ok || held != sum {
			return fmt.Errorf("migration %s freed or changed %s at repo %s's source at step %q, before its free", migration.MigrationId, key, repo.RepoId, repo.Step)
		}
	}
	for key, sum := range objects {
		seen[key] = sum
	}
	return nil
}

// A freed repo's destination holds every object seen at its source.
func (self *Fi33Witness) checkFreed(ctx context.Context, migration *sidecar.SidecarMigration, repoId sidecar.Id) error {
	if migration.Destination == nil {
		return fmt.Errorf("migration %s freed repo %s with no destination", migration.MigrationId, repoId)
	}
	seen := self.seenAt(migration.Source, repoId)
	if len(seen) == 0 {
		return nil
	}
	objects, err := self.Objects(ctx, *migration.Destination, repoId)
	if err != nil {
		return fmt.Errorf("migration %s, repo %s at its destination: %w", migration.MigrationId, repoId, err)
	}
	for key, sum := range seen {
		if held, ok := objects[key]; !ok || held != sum {
			return fmt.Errorf("migration %s freed repo %s's source, whose %s its destination does not hold as the source did", migration.MigrationId, repoId, key)
		}
	}
	return nil
}
