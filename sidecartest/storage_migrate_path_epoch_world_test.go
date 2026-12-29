package sidecartest

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// A move of a repo past a path epoch (DESIGN 11.13.1's epochs row): the versions that the source took once its own copy of
// the paths had ended name no older path, so the destination takes them only once its copy has ended too.
type migrateEpochWorld struct {
	*migrateWorld
	engine *sidecar.StorageMigrationEngine
	refId  sidecar.Id
	// what the source's files hold
	files migrateEpochFiles
}

// The paths that one device wrote, by their content.
type migrateEpochFiles struct {
	writer   *epochDevice
	contents map[string][]byte
}

// A repo of three files, its ref in epoch 2, and its move proposed; copied says whether the source's copy has ended. After
// it one file is written again and one is removed.
func newMigrateEpochWorld(t *testing.T, copied bool) *migrateEpochWorld {
	t.Helper()
	store := newEpochWorld(t)
	mirrorWorldAdmin(store, "w")
	writer := store.device("w", nil)
	files := migrateEpochFiles{writer: writer, contents: map[string][]byte{}}
	files.write(t, "docs/a", "first a")
	files.write(t, "docs/b", "first b")
	store.advance([]string{"w", "v", "m", "r"}, 2, nil)
	files.write(t, "docs/c", "first c")
	refId := store.mainRefId(writer)
	if err := writer.repo.TickMapper(store.ctx, refId); err != nil {
		t.Fatal(err)
	}
	if copied {
		store.copyInto(refId, 2)
	}
	if sourceCount := len(store.head(refId).GetPathEpoch().GetSources()); copied != (sourceCount == 0) {
		t.Fatalf("copied %t: the source's head lists %d sources", copied, sourceCount)
	}
	files.write(t, "docs/a", "second a")
	files.write(t, "docs/b", "")
	world := &migrateEpochWorld{migrateWorld: newMigrateWorldOf(t, store, writer), refId: refId, files: files}
	world.openReseed(world.destination.host)
	world.engine = world.migrateWorld.engine(nil)
	world.propose(world.engine)
	return world
}

// Writes the path, or removes it for no label.
func (self *migrateEpochFiles) write(t *testing.T, path string, label string) {
	t.Helper()
	var content []byte
	if label != "" {
		content = versionlessContent(label, 40*1024)
	}
	if _, err := self.writer.write(path, content); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if content == nil {
		delete(self.contents, path)
	} else {
		self.contents[path] = content
	}
}

// One run of the destination's copy job, over moveCount moves at the most, 0 for all.
func (self *migrateEpochWorld) copyAtDestination(moveCount int) *evsservice.EvsEpochCopyResult {
	self.t.Helper()
	settings := evsservice.DefaultEvsSettings()
	settings.CopyRepoOpsPerSecond = 1 << 20
	settings.CopyRepoSourcesOpsPerSecond = 1 << 20
	settings.CopyRunMoveCount = moveCount
	host := self.destination.host
	host.Budget.SetCopyOpsPerSecond("meta-1", 1<<20)
	result, err := evsservice.RunPathEpochCopy(self.ctx, host.ServiceHost(), &evsservice.EvsEpochCopyDeps{Settings: settings}, evsservice.EvsEpochCopyArgs(self.repoId, self.refId, 2))
	if err != nil {
		self.t.Fatalf("the destination's copy: %v", err)
	}
	return result
}

// The move is done, and the destination has the files that the source had, no other name in their directory.
func (self *migrateEpochWorld) requireMoved(when string, migration *sidecar.SidecarMigration, err error) {
	self.t.Helper()
	if err != nil {
		self.t.Fatalf("%s: %v", when, err)
	}
	self.checkMoved(migration, self.files.contents)
	self.useStore(self.destination)
	defer self.useStore(self.source)
	names, err := self.device("r", nil).list("docs")
	if err != nil {
		self.t.Fatalf("%s: %v", when, err)
	}
	want := []string{}
	for path := range self.files.contents {
		want = append(want, path[len("docs/"):])
	}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		self.t.Fatalf("%s: the destination lists %q, wanted %q", when, names, want)
	}
}

// Without the destination's copy the move pauses and keeps the source, however often it is tried; after it, the move ends.
// Versions that name their older paths wait for no copy, and one that runs only after the move changes nothing.
func TestStorageMigrateWaitsForThePathEpochsCopy(t *testing.T) {
	world := newMigrateEpochWorld(t, true)
	migration, err := world.engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	for _, when := range []string{"the first run", "the second run"} {
		if !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT) || migration == nil || migration.State != sidecar.SidecarMigrationPaused {
			t.Fatalf("%s: %+v, %v", when, migration, err)
		}
		if source, destination := world.repoState(world.source), world.repoState(world.destination); source != protocol.EvsRepoState_EVS_REPO_ACTIVE ||
			destination != protocol.EvsRepoState_EVS_REPO_ARRIVING {
			t.Fatalf("%s: the source is %s, the destination %s", when, source, destination)
		}
		migration, err = world.engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	}
	if result := world.copyAtDestination(0); !result.SourcesDropped {
		t.Fatalf("the destination's copy: %+v", result)
	}
	migration, err = world.engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	world.requireMoved("after the copy", migration, err)

	named := newMigrateEpochWorld(t, false)
	migration, err = named.engine.Start(named.ctx, named.migrationId, named.holderId, sidecar.SidecarActConfirmed)
	named.requireMoved("with its older paths named", migration, err)
	if result := named.copyAtDestination(0); !result.SourcesDropped {
		t.Fatalf("the copy after the move: %+v", result)
	}
	named.requireMoved("after the later copy", migration, nil)
}

// One run of the move waits through the destination's copy, and takes along what the source commits meanwhile.
func TestStorageMigrateTakesAPushMadeWhileTheDestinationCopies(t *testing.T) {
	world := newMigrateEpochWorld(t, true)
	waits := 0
	world.destination.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		if recorder.Code == http.StatusTooManyRequests {
			waits += 1
			switch waits {
			case 1:
				if result := world.copyAtDestination(1); result.SourcesDropped || result.MovesLeft == 0 {
					t.Errorf("the copy's first part: %+v", result)
				}
				world.files.write(t, "docs/c", "")
				world.files.write(t, "docs/b", "second b")
			case 2:
				if result := world.copyAtDestination(0); !result.SourcesDropped {
					t.Errorf("the copy's rest: %+v", result)
				}
			}
		}
		return recorder.Result(), nil
	}
	migration, err := world.engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if waits != 2 {
		t.Errorf("%d waits: %v", waits, err)
	}
	world.requireMoved("in one run", migration, err)
}
