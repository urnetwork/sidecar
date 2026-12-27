//go:build sidecar_testhooks

package evsservice

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Two versionless files of the world's repo: one a person keeps without its old versions, and a shard of the search
// index, which is versionless whatever the repo's rules say (§11.14).
var purgeMoveWrites = []struct {
	path    string
	options *sidecar.EvsWriteOptions
}{
	{path: "v.bin", options: &sidecar.EvsWriteOptions{Versioning: sidecar.EvsVersioningOff}},
	{path: dropIndexClientShardPath, options: &sidecar.EvsWriteOptions{Reserved: sidecar.EvsReservedIndex}},
}

// Content that is stored in segments, another for each seed.
func purgeMoveContent(seed uint64) []byte {
	// seeded, so the content is cut into the same segments on every run
	random := rand.New(rand.NewPCG(seed, 9))
	content := make([]byte, 400000)
	for i := range content {
		content[i] = 'a' + byte(random.IntN(26))
	}
	return content
}

// Writes both files count times, going on after start versions, and answers the newest contents by path and the
// segments of the versions that were replaced, the newest versions' left out.
func (self *dropIndexClientWorld) writeVersionless(start int, count int) (newest map[string][]byte, replaced map[string]bool) {
	t := self.t
	t.Helper()
	newest, replaced = map[string][]byte{}, map[string]bool{}
	for i, write := range purgeMoveWrites {
		for version := start + 1; version <= start+count; version += 1 {
			before := self.segments()
			content := purgeMoveContent(uint64(100*i + version))
			if _, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{
				Path: write.path, Content: bytes.NewReader(content), Options: write.options,
			}}}); err != nil {
				t.Fatalf("version %d of file %d: %v", version, i, err)
			}
			newest[write.path] = content
			added := 0
			for key := range self.segments() {
				if before[key] {
					continue
				}
				added += 1
				if version < start+count {
					replaced[key] = true
				}
			}
			if added == 0 {
				t.Fatalf("version %d of file %d is in no segment", version, i)
			}
		}
	}
	return newest, replaced
}

// The sweep that deletes what the site's versionless versions left, as taskworker runs it after a time in which nothing
// was purged, stopped by atStep.
func (self *dropIndexClientWorld) sweepReplaced(atStep func(name string, key string) error) (*SweepResult, error) {
	self.t.Helper()
	sweep, err := NewSweep(self.host.ServiceHost(), &SweepDeps{
		Format2: &testFormat2Gate{purge: sidecar.Format2On}, EvsSettings: self.engine.settings, atStep: atStep,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return sweep.TurnOnPass(self.ctx, "meta-1", self.repoId, time.Time{})
}

// Every newest content reads whole at the site, by the device that wrote it and by one that never read it, and none of
// the replaced segments is left.
func (self *dropIndexClientWorld) checkPurged(newest map[string][]byte, replaced map[string]bool) {
	t := self.t
	t.Helper()
	for path, content := range newest {
		if read, _ := self.read(path); !bytes.Equal(read, content) {
			t.Errorf("%s reads %d bytes of %d after the deletes", path, len(read), len(content))
		}
		var second bytes.Buffer
		if _, err := self.secondDevice(t).Repo(self.repoId).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: path}, &second); err != nil || !bytes.Equal(second.Bytes(), content) {
			t.Errorf("another device reads %d bytes of %d after the deletes: %v", second.Len(), len(content), err)
		}
	}
	for key := range self.segments() {
		if replaced[key] {
			t.Errorf("the site still holds a replaced version's segment %s", key)
		}
	}
}

// A search index that is written again while its old shards are deleted: a sweep between the writes, one killed after
// its first DELETE, and one that a write overtakes delete what was replaced alone (owner decision 1586).
func TestSweepBesideAnIndexThatIsWrittenAgain(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, first := world.writeVersionless(0, 3)
	world.clock.Advance(10 * time.Minute)
	killed := errors.New("killed after a DELETE")
	if _, err := world.sweepReplaced(func(name string, key string) error {
		if name == BarrierSweepDeleteAfter {
			return killed
		}
		return nil
	}); !errors.Is(err, killed) {
		t.Fatalf("the killed sweep: %v", err)
	}
	// the write lands between the sweep's look at the newest version and its first DELETE
	var newest map[string][]byte
	var second map[string]bool
	overtaken := false
	if _, err := world.sweepReplaced(func(name string, key string) error {
		if name == BarrierSweepDeleteBefore && !overtaken {
			overtaken = true
			newest, second = world.writeVersionless(3, 2)
		}
		return nil
	}); err != nil {
		t.Fatalf("the overtaken sweep: %v", err)
	}
	if !overtaken {
		t.Fatal("the sweep deleted nothing, so no write overtook it")
	}
	world.checkPurged(newest, first)
	world.clock.Advance(10 * time.Minute)
	result, err := world.sweepReplaced(nil)
	if err != nil || result.DeletedCount == 0 {
		t.Fatalf("the last sweep: %+v, %v", result, err)
	}
	world.checkPurged(newest, second)
}

// A store that moves while its purge has not run, or was killed after its first DELETE: the newest versions come whole,
// and the sweep at the store it moved to deletes what the move carried of the replaced ones, and nothing else (owner
// decision 1586).
func TestMoveCarriesAPendingPurge(t *testing.T) {
	for _, begun := range []bool{false, true} {
		world := newDropIndexClientWorld(t)
		newest, replaced := world.writeVersionless(0, 3)
		world.clock.Advance(10 * time.Minute)
		if begun {
			killed := errors.New("killed after a DELETE")
			if _, err := world.sweepReplaced(func(name string, key string) error {
				if name == BarrierSweepDeleteAfter {
					return killed
				}
				return nil
			}); !errors.Is(err, killed) {
				t.Fatalf("the killed sweep: %v", err)
			}
		}
		mirror := world.moveMirror()
		if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
			t.Fatalf("the copy, the purge begun %t: %v", begun, err)
		}
		next := world.nextSite(t)
		result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store())
		if err != nil || !result.Whole() {
			t.Fatalf("the replay, the purge begun %t: %+v, %v", begun, result, err)
		}
		carried := 0
		for key := range next.segments() {
			if replaced[key] {
				carried += 1
			}
		}
		next.clock.Advance(10 * time.Minute)
		swept, err := next.sweepReplaced(nil)
		if err != nil {
			t.Fatalf("the sweep at the next store, the purge begun %t: %v", begun, err)
		}
		if int(swept.DeletedCount) != carried || swept.DeletedCount+swept.AbsentCount == 0 {
			t.Errorf("the sweep deleted %d of the %d replaced segments that came, %d were gone", swept.DeletedCount, carried, swept.AbsentCount)
		}
		next.checkPurged(newest, replaced)
	}
}
