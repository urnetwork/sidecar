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
	self.admitFormat2(self.host, "  reseed: true\n")
	result, err := self.reseed(admin, &sidecar.EvsReseedArgs{IncidentId: []byte("incident staged")})
	if err != nil || !result.Whole() {
		t.Fatalf("the re-seed: %+v, %v", result, err)
	}
}

func TestEvsStagedContentGoesOnThroughEachReseedEndToEnd(t *testing.T) {
	world := newVersionlessWorld(t)
	mirrorWorldAdmin(world, "w")
	w := world.format2Device("w")
	paths := writeStagedFiles(t, world, w)
	for store := 2; store <= 3; store += 1 {
		world.reseedFormat2Store(w)
		// a device that holds nothing of the store before reads it all, and mirrors it for the next
		w = world.format2Device("w")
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
		store := newVersionlessWorld(t)
		mirrorWorldAdmin(store, "w")
		w := store.format2Device("w")
		paths := writeStagedFiles(t, store, w)
		if taken {
			store.reseedFormat2Store(w)
			w = store.format2Device("w")
		}
		// a segment beside the staged ones, which the first store holds in its records alone
		paths["large"] = versionlessContent("a large file", 40*1024)
		if _, err := w.write("large", paths["large"]); err != nil {
			t.Fatal(err)
		}
		world := newMigrateWorldOf(t, store, w)
		world.admitFormat2(world.destination.host, "  reseed: true\n")
		engine := world.engine(nil)
		world.propose(engine)
		migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
		if err != nil {
			t.Fatalf("the move of a store that took the repo from another, %t: %v", taken, err)
		}
		world.checkMoved(migration, paths)
	}
}
