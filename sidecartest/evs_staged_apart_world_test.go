// Staged content past its first store (§11.7's staged row, §11.13's contents and re-seed rows, 11.13.1; HOME-7). A small
// versionless file rides in its push's record, and evs keeps it at seg/ once the record is evacuated, re-seeded or moved
// to another store. A mirror, a re-seed and a store's move take it from there, so it goes on from store to store: a
// store that moved up moves home and up again with every file.

package sidecartest

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Writes, by the repo's admin w, a small versionless file twice and a push in parts of many more, each staged in its
// push. The answer is what some of them read.
func writeStagedFiles(t *testing.T, world *epochWorld, w *epochDevice) map[string][]byte {
	t.Helper()
	paths := map[string][]byte{"set": []byte("the setting that stands")}
	for _, content := range [][]byte{[]byte("a setting written before"), paths["set"]} {
		if _, err := w.writeSetting("set", content, sidecar.EvsVersioningOff); err != nil {
			t.Fatalf("a versionless write: %v", err)
		}
	}
	writes := []*sidecar.EvsPathWrite{}
	for i := range 1100 {
		path, content := fmt.Sprintf("bulk/f-%04d", i), []byte(fmt.Sprintf("file %d of the push in parts", i))
		if i%549 == 0 {
			// a file of each part's range is read back; the mirror's check and the re-seed hold the rest
			paths[path] = content
		}
		writes = append(writes, &sidecar.EvsPathWrite{
			Path: path, Content: bytes.NewReader(content), Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS),
		})
	}
	if _, err := w.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
		t.Fatalf("the push in parts: %v", err)
	}
	head := world.head(world.mainRefId(w))
	if head.GetVersion() != 3 || world.recordAt(head, 3).Type != protocol.EvsBatchRecordType_EVS_BATCH_SEAL {
		t.Fatalf("the head at %d, the last push not sealed in parts", head.GetVersion())
	}
	return paths
}

// Mirrors the current store on admin's device, loses the store, and re-seeds a new one from that mirror.
func (self *epochWorld) reseedFormat2Store(admin *epochDevice) {
	t := self.t
	t.Helper()
	mirror := newWorldMirror(t, self, admin)
	synced, err := mirror.Sync(self.ctx)
	if err != nil || synced.MissingCount != 0 {
		t.Fatalf("the mirror's sync: %+v, %v", synced, err)
	}
	if check, err := mirror.Check(self.ctx); err != nil || len(check.Failures) != 0 {
		t.Fatalf("the mirror's check: %+v, %v", check, err)
	}
	self.loseSite()
	self.openReseed(self.host)
	result, err := self.reseed(admin, &sidecar.EvsReseedArgs{IncidentId: []byte("incident staged")})
	if err != nil || !result.Whole() {
		t.Fatalf("the re-seed: %+v, %v", result, err)
	}
}

func TestEvsStagedContentGoesOnThroughEachReseedEndToEnd(t *testing.T) {
	world := newEpochWorld(t)
	mirrorWorldAdmin(world, "w")
	w := world.device("w", nil)
	paths := writeStagedFiles(t, world, w)
	for store := 2; store <= 3; store += 1 {
		world.reseedFormat2Store(w)
		// a device that holds nothing of the store before reads it all, and mirrors it for the next
		w = world.device("w", nil)
		for path, want := range paths {
			if got, _, err := w.read(path); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s from store %d: %q, %v", path, store, got, err)
			}
		}
	}
	// the mirror holds each such file apart from its push's record, and its check misses one that is gone
	mirror := newWorldMirror(t, world, w)
	if synced, err := mirror.Sync(world.ctx); err != nil || synced.MissingCount != 0 {
		t.Fatalf("the last mirror's sync: %+v, %v", synced, err)
	}
	segments := mirrorKeys(t, mirror, sidecar.EvsMirrorSegments)
	if len(segments) == 0 {
		t.Fatal("the last mirror holds no staged file apart from its record")
	}
	if err := mirror.Store().Remove(segments[0]); err != nil {
		t.Fatal(err)
	}
	name, err := segments[0].Name()
	if err != nil {
		t.Fatal(err)
	}
	if check, err := mirror.Check(world.ctx); err != nil || len(check.Failures) != 1 || !strings.Contains(check.Failures[0], name) {
		t.Fatalf("the check of a mirror without %s: %+v, %v", name, check, err)
	}
}

func TestStorageMigrateMovesStagedContentOfAStoreThatTookIt(t *testing.T) {
	for _, taken := range []bool{false, true} {
		store := newEpochWorld(t)
		mirrorWorldAdmin(store, "w")
		w := store.device("w", nil)
		paths := writeStagedFiles(t, store, w)
		if taken {
			store.reseedFormat2Store(w)
			w = store.device("w", nil)
		}
		// a segment beside the staged ones, which the first store holds in its records alone
		paths["large"] = versionlessContent("a large file", 40*1024)
		if _, err := w.write("large", paths["large"]); err != nil {
			t.Fatal(err)
		}
		world := newMigrateWorldOf(t, store, w)
		world.openReseed(world.destination.host)
		engine := world.engine(nil)
		world.propose(engine)
		migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
		if err != nil {
			t.Fatalf("the move of a store that took the repo from another, %t: %v", taken, err)
		}
		world.checkMoved(migration, paths)
	}
}

// The copy loses a small file's content after the version had come. The source holds that content in its push's record
// alone, or in a part's, and lists nothing of it, so only what the mover noted tells. The move stops there, and the source
// keeps everything.
func TestStorageMigrateStopsAtAStagedSegmentThatTheCopyLost(t *testing.T) {
	for _, inParts := range []bool{false, true} {
		store := newEpochWorld(t)
		mirrorWorldAdmin(store, "w")
		w := store.device("w", nil)
		writeStagedFiles(t, store, w)
		if _, err := w.write("large", versionlessContent("a large file", 40*1024)); err != nil {
			t.Fatal(err)
		}
		world := newMigrateWorldOf(t, store, w)
		world.openReseed(world.destination.host)
		lost := ""
		engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
			if barrier != sidecar.StorageMigrateBarrierFinal || lost != "" {
				return nil
			}
			var err error
			lost, err = world.loseStagedSegment(inParts)
			return err
		})
		world.propose(engine)
		migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
		if err != nil {
			t.Fatalf("in parts %t: %v", inParts, err)
		}
		if migration.State != sidecar.SidecarMigrationClashed || lost == "" || migration.Repos[0].MismatchKey != lost {
			t.Fatalf("in parts %t: without %s the move is %s, naming %q", inParts, lost, migration.State, migration.Repos[0].MismatchKey)
		}
		if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
			t.Fatalf("in parts %t: the source is %s", inParts, state)
		}
	}
}

// Deletes one segment of the destination's copy that the source lists nothing of: of the push that has several, which came
// in parts, or of one that has a single one. The answer is its key in a list.
func (self *migrateWorld) loseStagedSegment(inParts bool) (string, error) {
	listed := self.sourceSegments()
	cluster, err := self.destination.host.Blobs.SegmentCluster()
	if err != nil {
		return "", err
	}
	prefix := "seg/" + sidecar.EvsKeyId(self.repoId) + "/"
	pushKeys := map[sidecar.Id][]string{}
	for startAfter, more := "", true; more; {
		var infos []*sidecar.BlobInfo
		if infos, more, err = cluster.List(self.ctx, prefix, startAfter, 1000); err != nil {
			return "", err
		}
		for _, info := range infos {
			startAfter = info.Key
			if _, ok := listed[info.Key]; ok {
				continue
			}
			object, err := cluster.Get(self.ctx, info.Key)
			if err != nil {
				return "", err
			}
			body, err := readAllAndClose(object)
			if err != nil {
				return "", err
			}
			header, err := sidecar.ParseEvsKind5SegmentHeader(body)
			if err != nil {
				return "", err
			}
			pushKeys[header.PushId] = append(pushKeys[header.PushId], info.Key)
		}
	}
	for _, keys := range pushKeys {
		if inParts == (1 < len(keys)) {
			return "seg/" + strings.TrimPrefix(keys[0], prefix), cluster.Delete(self.ctx, keys[0])
		}
	}
	return "", fmt.Errorf("no staged segment among those of %d pushes", len(pushKeys))
}
