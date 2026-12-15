//go:build !sidecar_http && !sidecar_page && !ios_extension

// FI-33's oracle over a fake witness (fi33.go): records and two stores held in memory, each case moving them as a run
// would and asking the oracle after each move.

package fault

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Two stores' objects by repo, and the mover's records.
type fi33Fake struct {
	stores  map[string]map[sidecar.Id]map[string][sha256.Size]byte
	records []*sidecar.SidecarMigration
}

func newFi33Fake() *fi33Fake {
	return &fi33Fake{stores: map[string]map[sidecar.Id]map[string][sha256.Size]byte{}}
}

func (self *fi33Fake) witness() *Fi33Witness {
	return &Fi33Witness{
		Records: func(ctx context.Context) ([]*sidecar.SidecarMigration, error) {
			return self.records, nil
		},
		Objects: func(ctx context.Context, store sidecar.StorageStoreRef, repoId sidecar.Id) (map[string][sha256.Size]byte, error) {
			objects := map[string][sha256.Size]byte{}
			for key, sum := range self.stores[fi33Store(store)][repoId] {
				objects[key] = sum
			}
			return objects, nil
		},
	}
}

func (self *fi33Fake) put(store sidecar.StorageStoreRef, repoId sidecar.Id, key string, body string) {
	byRepo := self.stores[fi33Store(store)]
	if byRepo == nil {
		byRepo = map[sidecar.Id]map[string][sha256.Size]byte{}
		self.stores[fi33Store(store)] = byRepo
	}
	if byRepo[repoId] == nil {
		byRepo[repoId] = map[string][sha256.Size]byte{}
	}
	byRepo[repoId][key] = sha256.Sum256([]byte(body))
}

func (self *fi33Fake) remove(store sidecar.StorageStoreRef, repoId sidecar.Id, key string) {
	delete(self.stores[fi33Store(store)][repoId], key)
}

// Copies every object of repoId from source to destination, as a run's copy does.
func (self *fi33Fake) copy(source sidecar.StorageStoreRef, destination sidecar.StorageStoreRef, repoId sidecar.Id) {
	for key, sum := range self.stores[fi33Store(source)][repoId] {
		byRepo := self.stores[fi33Store(destination)]
		if byRepo == nil {
			byRepo = map[sidecar.Id]map[string][sha256.Size]byte{}
			self.stores[fi33Store(destination)] = byRepo
		}
		if byRepo[repoId] == nil {
			byRepo[repoId] = map[string][sha256.Size]byte{}
		}
		byRepo[repoId][key] = sum
	}
}

// Frees repoId at store, as the source's shred does after a free.
func (self *fi33Fake) free(store sidecar.StorageStoreRef, repoId sidecar.Id) {
	delete(self.stores[fi33Store(store)], repoId)
}

func (self *fi33Fake) migration(source sidecar.StorageStoreRef, destination sidecar.StorageStoreRef, repoIds ...sidecar.Id) *sidecar.SidecarMigration {
	migration := &sidecar.SidecarMigration{
		MigrationId: sidecar.NewId(), Reason: sidecar.SidecarMigrationDowngrade, State: sidecar.SidecarMigrationRunning,
		Source: source, Destinations: []sidecar.StorageStoreRef{destination}, Destination: &destination,
	}
	for _, repoId := range repoIds {
		migration.Repos = append(migration.Repos, &sidecar.SidecarMigrationRepo{RepoId: repoId, Admin: true, Step: sidecar.SidecarMigrationStepInventoried})
	}
	self.records = append(self.records, migration)
	return migration
}

func fi33Stores() (sidecar.StorageStoreRef, sidecar.StorageStoreRef) {
	holderId := sidecar.NewId()
	return sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId}
}

func fi33Expect(t *testing.T, witness *Fi33Witness, want string) {
	t.Helper()
	err := witness.Check(t.Context())
	switch {
	case want == "" && err != nil:
		t.Fatalf("FI-33 failed: %v", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Fatalf("FI-33 answered %v, want %q", err, want)
	}
}

func TestFi33PassesARunThatFreesOnlyWhatItVerified(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "seg/a", "segment a")
	fake.put(hosted, repoId, "slot/b", "slot b")
	witness := fake.witness()
	migration := fake.migration(hosted, island, repoId)
	repo := migration.Repos[0]
	fi33Expect(t, witness, "")
	fake.copy(hosted, island, repoId)
	repo.Step = sidecar.SidecarMigrationStepCopied
	fi33Expect(t, witness, "")
	// a write the source takes mid-run, seen before the cut-over, moves in the final round
	fake.put(hosted, repoId, "seg/mid", "written mid-run")
	repo.Step = sidecar.SidecarMigrationStepCut
	fi33Expect(t, witness, "")
	fake.copy(hosted, island, repoId)
	repo.Step = sidecar.SidecarMigrationStepVerified
	fi33Expect(t, witness, "")
	repo.Step = sidecar.SidecarMigrationStepFreed
	migration.State = sidecar.SidecarMigrationDone
	fake.free(hosted, repoId)
	fi33Expect(t, witness, "")
}

func TestFi33RefusesAnObjectFreedBeforeItsRepoFree(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "seg/a", "segment a")
	witness := fake.witness()
	migration := fake.migration(hosted, island, repoId)
	fi33Expect(t, witness, "")
	fake.copy(hosted, island, repoId)
	migration.Repos[0].Step = sidecar.SidecarMigrationStepVerified
	fake.remove(hosted, repoId, "seg/a")
	fi33Expect(t, witness, "before its free")
}

func TestFi33RefusesAFreeTheDestinationCannotServe(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "seg/a", "segment a")
	witness := fake.witness()
	migration := fake.migration(hosted, island, repoId)
	fi33Expect(t, witness, "")
	fake.copy(hosted, island, repoId)
	// a write the source took after the last round, which never reached the destination
	fake.put(hosted, repoId, "seg/late", "written after the last round")
	fi33Expect(t, witness, "")
	migration.Repos[0].Step = sidecar.SidecarMigrationStepFreed
	fake.free(hosted, repoId)
	fi33Expect(t, witness, "seg/late")
}

func TestFi33RefusesAChangedDestinationObject(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "slot/b", "slot b")
	witness := fake.witness()
	migration := fake.migration(hosted, island, repoId)
	fi33Expect(t, witness, "")
	fake.put(island, repoId, "slot/b", "other bytes")
	migration.Repos[0].Step = sidecar.SidecarMigrationStepFreed
	fi33Expect(t, witness, "slot/b")
}

func TestFi33KeepsASkippedRepoAtItsSource(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "seg/a", "segment a")
	witness := fake.witness()
	migration := fake.migration(hosted, island, repoId)
	fi33Expect(t, witness, "")
	migration.Repos[0].Step = sidecar.SidecarMigrationStepSkipped
	migration.State = sidecar.SidecarMigrationDone
	fi33Expect(t, witness, "")
	fake.free(hosted, repoId)
	fi33Expect(t, witness, "before its free")
}

func TestFi33JudgesEachRepoByItsNewestMigration(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "seg/a", "segment a")
	witness := fake.witness()
	// down: the hosted copy moved to the island and freed
	down := fake.migration(hosted, island, repoId)
	fi33Expect(t, witness, "")
	fake.copy(hosted, island, repoId)
	down.Repos[0].Step = sidecar.SidecarMigrationStepFreed
	down.State = sidecar.SidecarMigrationDone
	fake.free(hosted, repoId)
	fi33Expect(t, witness, "")
	// the renewal twin's way back: the island's copy moved up and freed, which the move down no longer judges
	up := fake.migration(island, hosted, repoId)
	fi33Expect(t, witness, "")
	fake.copy(island, hosted, repoId)
	up.Repos[0].Step = sidecar.SidecarMigrationStepFreed
	up.State = sidecar.SidecarMigrationDone
	fake.free(island, repoId)
	fi33Expect(t, witness, "")
}

// A run that frees within one step is judged against what Seed saw before it.
func TestFi33JudgesARunOfOneStepAgainstItsSeed(t *testing.T) {
	fake := newFi33Fake()
	hosted, island := fi33Stores()
	repoId := sidecar.NewId()
	fake.put(hosted, repoId, "seg/a", "segment a")
	fake.put(hosted, repoId, "seg/b", "segment b")
	witness := fake.witness()
	if err := witness.Seed(t.Context(), hosted, repoId); err != nil {
		t.Fatal(err)
	}
	migration := fake.migration(hosted, island, repoId)
	// the whole run in one step, its copy short of seg/b
	fake.put(island, repoId, "seg/a", "segment a")
	migration.Repos[0].Step = sidecar.SidecarMigrationStepFreed
	fake.free(hosted, repoId)
	fi33Expect(t, witness, "seg/b")
}

func TestFi33IsBound(t *testing.T) {
	if !invariantBound(33) {
		t.Fatal("FI-33 has no bound check")
	}
	if err := AddFi33Witness(nil, &Fi33Witness{}); err == nil {
		t.Fatal("a witness with nothing to read was added")
	}
}
