// The purge and the keys of a versionless path's versioned versions end to end on T2, in a repo that keeps its keys in
// slots (§11.7's keys, off and on rows, §11.13's purge row, I-EVS-9): sidecar.EvsClient devices against an
// evsservice.EvsEngine and its purge over FakeHost's stores, on the path-epoch world (evs_epoch_world_test.go).

package sidecartest

import (
	"bytes"
	"fmt"
	"slices"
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

// A large file whose versioning went off, where a write changes the last chunks of the versioned version and leaves one that
// the versionless versions wrote themselves: that chunk's key lies in a slot beside the versioned version's, which no version
// without versioned content may name (§11.7's keys row), so the write seals the chunk anew under the path's new key. The
// person's write commits, and the file's removal takes its key.
func TestEvsLargeFileKeepsItsOwnChunkWhenTheLastVersionedOneGoesEndToEnd(t *testing.T) {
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
			t.Fatalf("chunks %v: %v", chunks, err)
		}
		return result
	}
	first := written("")
	versioned := content
	versionedSlots := world.slotKeys()
	written(sidecar.EvsVersioningOff, 1)
	mixedSlots := world.slotKeys()
	// chunk 1 stays as the version before wrote it
	written("", 0, 2)
	world.requireReads("after the last versioned chunk went", path, content)
	written("", 1)
	// the path's new key, which the write after it took again
	if slots := world.slotKeys(); len(slots) != len(mixedSlots)+1 {
		t.Errorf("%d slots, want one more than the %d of the version with versioned content", len(slots), len(mixedSlots))
	}
	world.requireReads("before the removal", path, content)
	if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
		t.Fatal(err)
	}
	world.purgeDue(purger)
	world.requireVersionsRead("after the removal", path, map[uint64][]byte{first.PathVersion: versioned})
	if slots := world.slotKeys(); len(versionedSlots) != 1 || !slices.Equal(slots, mixedSlots) {
		t.Errorf("%d slots after the removal, want the %d of the version with versioned content", len(slots), len(mixedSlots))
	}
}

// The purge leaves the slots of a version that goes on with versioned content, the path's own key among them, for the repo's
// life. A person's erasure of the file still destroys each of them, whether the file stands or was removed and purged before.
func TestEvsFileEraseTakesTheKeysThatThePurgeLeftEndToEnd(t *testing.T) {
	for _, isRemoved := range []bool{false, true} {
		world := newFileEraseWorld(t)
		purger := world.startPurger()
		w := world.device("w", nil)
		kept := versionlessContent("kept", 2*1024)
		if _, err := w.write("team/keep.bin", kept); err != nil {
			t.Fatal(err)
		}
		before := world.slotKeys()
		path := "team/clip.bin"
		const chunkByteCount = 4 * 1024 * 1024
		content := versionlessContent("clip", 2*chunkByteCount+64*1024)
		slotIds := []sidecar.Id{}
		versionCount := 0
		for _, write := range []struct {
			setting string
			chunks  []int
		}{{}, {setting: sidecar.EvsVersioningOff, chunks: []int{1}}, {chunks: []int{0, 2}}, {setting: sidecar.EvsVersioningOn, chunks: []int{2}}} {
			content = bytes.Clone(content)
			for _, chunk := range write.chunks {
				content[chunk*chunkByteCount] ^= 1
			}
			if _, err := w.writeSetting(path, content, write.setting); err != nil {
				t.Fatal(err)
			}
			versionCount += 1
			slotIds = epochNewSlots(before, world.slotKeys())
		}
		if isRemoved {
			if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
				t.Fatal(err)
			}
		}
		world.purgeDue(purger)
		if left := epochNewSlots(before, world.slotKeys()); len(slotIds) != 4 || len(left) != len(slotIds) {
			t.Fatalf("removed %t: the purge left %d slots of %d", isRemoved, len(left), len(slotIds))
		}
		if erased, err := w.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
			t.Fatalf("removed %t: the erasure %+v, %v", isRemoved, erased, err)
		}
		for _, slotId := range slotIds {
			if count := world.slotKeyCount(slotId); 0 < count {
				t.Errorf("removed %t: slot %s holds %d keys after the erasure", isRemoved, slotId, count)
			}
		}
		world.requireNoVersionOpens("after the erasure", path, versionCount+1)
		world.requireReads("after the erasure", "team/keep.bin", kept)
	}
}

// What a person restores is written again as any content is: over the file whose versioning is off, or anew where the file
// was removed. The version it came from reads as before, whatever the purge took since, and so does what was restored.
func TestEvsRestoreOfAVersionWrittenWithVersioningOnEndToEnd(t *testing.T) {
	path := "media/clip.bin"
	const chunkByteCount = 4 * 1024 * 1024
	for _, byteCount := range []int{40 * 1024, 2*chunkByteCount + 64*1024} {
		for _, isRemoved := range []bool{false, true} {
			world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_RECORD)
			w, v := world.device("w", nil), world.device("v", nil)
			when := fmt.Sprintf("%d bytes, removed %t", byteCount, isRemoved)
			first := versionlessContent("clip", byteCount)
			written := func(device *epochDevice, content []byte, setting string) uint64 {
				t.Helper()
				result, err := device.writeSetting(path, content, setting)
				if err != nil {
					t.Fatalf("%s: %v", when, err)
				}
				return result.PathVersion
			}
			purged := func(change func()) {
				t.Helper()
				purger := world.startPurger()
				change()
				world.purgeDue(purger)
			}
			version := written(w, first, "")
			versioned := map[uint64][]byte{version: first}
			edited := bytes.Clone(first)
			edited[0] ^= 1
			purged(func() {
				written(v, first, sidecar.EvsVersioningOff)
				written(w, edited, "")
				if isRemoved {
					if _, err := v.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
						t.Fatalf("%s: %v", when, err)
					}
				}
			})
			for range 2 {
				restored := &bytes.Buffer{}
				if _, err := v.repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: path, Version: version}, restored); err != nil || !bytes.Equal(restored.Bytes(), first) {
					t.Fatalf("%s: version %d: %d bytes, %v", when, version, restored.Len(), err)
				}
				purged(func() { written(v, restored.Bytes(), sidecar.EvsVersioningOff) })
				world.requireReads(when+", restored", path, first)
				purged(func() { written(w, edited, "") })
				world.requireReads(when+", written after it", path, edited)
				world.requireVersionsRead(when, path, versioned)
			}
		}
	}
}
