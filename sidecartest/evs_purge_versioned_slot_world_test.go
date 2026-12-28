// The purge and the keys of a versionless path's versioned versions end to end on T2, in a repo that keeps its keys in
// slots (§11.7's keys, off and on rows, §11.13's purge row, I-EVS-9): sidecar.EvsClient devices against an
// evsservice.EvsEngine and its purge over FakeHost's stores, on the path-epoch world (evs_epoch_world_test.go).

package sidecartest

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Reads each versioned version of path by its number on a fresh device.
func (self *epochWorld) requireVersionsRead(when string, path string, versionContents map[uint64][]byte) {
	self.t.Helper()
	fresh := self.device("r", nil)
	for version, content := range versionContents {
		out := &bytes.Buffer{}
		if _, err := fresh.repo.ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: path, Version: version}, out); err != nil || !bytes.Equal(out.Bytes(), content) {
			self.t.Errorf("%s: version %d of %s, written while versioning was on: %d bytes of %d, %v", when, version, path, out.Len(), len(content), err)
		}
	}
}

// A version that was written while versioning was on is kept for the repo's life, and so is its key: in whatever order
// versioning goes off and on again and the file is written, removed and created anew, the purge takes the keys of the
// versionless versions alone.
func TestEvsPurgeKeepsTheKeysOfVersionedVersionsEndToEnd(t *testing.T) {
	const off, on = sidecar.EvsVersioningOff, sidecar.EvsVersioningOn
	type step struct {
		// what the file holds then, empty where it is removed, and the setting the write gives, empty to keep it
		content string
		setting string
	}
	for _, c := range []struct {
		name  string
		steps []*step
		// how many slots the versioned versions name, which are all that is left at the end
		slotCount int
	}{
		{name: "off and removed", slotCount: 1, steps: []*step{{content: "one"}, {content: "one", setting: off}, {}}},
		{name: "off, written twice and removed", slotCount: 1, steps: []*step{
			{content: "one"}, {content: "one", setting: off}, {content: "two"}, {content: "three"}, {},
		}},
		{name: "off, then other content", slotCount: 1, steps: []*step{{content: "one"}, {content: "two", setting: off}, {content: "three"}, {}}},
		{name: "on, off, written and removed", slotCount: 1, steps: []*step{
			{content: "one", setting: off}, {content: "one", setting: on}, {content: "one", setting: off}, {content: "two"}, {},
		}},
		{name: "off, written, on, written and removed", slotCount: 2, steps: []*step{
			{content: "one"}, {content: "one", setting: off}, {content: "two"}, {content: "three", setting: on}, {},
		}},
		{name: "removed, created anew and removed", slotCount: 1, steps: []*step{
			{content: "one"}, {content: "one", setting: off}, {}, {content: "two", setting: off}, {content: "three"}, {},
		}},
	} {
		func() {
			world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_RECORD)
			purger := world.startPurger()
			w := world.device("w", nil)
			path := "notes/draft.bin"
			versionContents := map[uint64][]byte{}
			for i, step := range c.steps {
				if step.content == "" {
					if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
						t.Fatalf("%s: step %d: %v", c.name, i, err)
					}
					continue
				}
				content := versionlessContent(step.content, 40*1024)
				result, err := w.writeSetting(path, content, step.setting)
				if err != nil {
					t.Fatalf("%s: step %d: %v", c.name, i, err)
				}
				if w.newestVersioning(path) == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
					versionContents[result.PathVersion] = content
				}
			}
			stats := world.purgeDue(purger)
			world.requireVersionsRead(c.name, path, versionContents)
			if slots := world.slotKeys(); len(slots) != c.slotCount {
				t.Errorf("%s: %d slots after the purge, which %d versioned versions name %d of: %+v", c.name, len(slots), len(versionContents), c.slotCount, stats)
			}
		}()
	}
}

// A large file whose versioning went off goes on with the chunks that didn't change, under the versioned version's key, and
// has one key of its own for the others, which each next write takes again. When no such chunk is left it draws a fresh
// key, and at the file's removal the purge takes that one alone.
func TestEvsPurgeOfALargeFileKeepsTheKeyOfItsVersionedChunksEndToEnd(t *testing.T) {
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_RECORD)
	purger := world.startPurger()
	w := world.device("w", nil)
	path := "media/clip.bin"
	const chunkByteCount = 4 * 1024 * 1024
	content := versionlessContent("clip", 2*chunkByteCount+64*1024)
	written := func(setting string, chunks ...int) *sidecar.EvsWriteResult {
		t.Helper()
		content = bytes.Clone(content)
		for _, chunk := range chunks {
			content[chunk*chunkByteCount] ^= 1
		}
		result, err := w.writeSetting(path, content, setting)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	slotCounts := []int{}
	first := written("")
	versioned := content
	slotCounts = append(slotCounts, len(world.slotKeys()))
	for _, chunks := range [][]int{{1}, {1}, {1}, {0, 1, 2}, {0}} {
		written(sidecar.EvsVersioningOff, chunks...)
		slotCounts = append(slotCounts, len(world.slotKeys()))
	}
	for i, want := range []int{1, 2, 2, 2, 3, 3} {
		if slotCounts[i] != want {
			t.Fatalf("the slots after each write: %v", slotCounts)
		}
	}
	world.requireReads("before the removal", path, content)
	newest := world.slotKeys()
	if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
		t.Fatal(err)
	}
	stats := world.purgeDue(purger)
	world.requireVersionsRead("after the purge", path, map[uint64][]byte{first.PathVersion: versioned})
	if slots := world.slotKeys(); len(slots) != len(newest)-1 || stats.DeletedCount == 0 {
		t.Fatalf("%d slots of %d after the purge: %+v", len(slots), len(newest), stats)
	}
}
