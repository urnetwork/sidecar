// A file's older versions once its paths were moved into a new path epoch, end to end on T2 (§11.6's read row, §11.7's
// history row, §11.9's reply row, owner decisions 380 and 568): sidecar.EvsClient devices against an evsservice.EvsEngine
// over FakeHost's stores, on the path-epoch world (evs_epoch_world_test.go). A device that never read the file before names
// it in the current epoch alone once evs dropped the older one, and still reads each version that history shows.

package sidecartest

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Begins the ref's next path epoch, after a member lost its right to read, by device's mapper.
func (self *epochWorld) cutOver(device *epochDevice, epoch uint64) {
	self.t.Helper()
	self.clock.Advance(time.Minute)
	self.advance([]string{"w", "v", "m", "r"}, self.currentView().Pin().GetVersion()+1, nil)
	// the same file each time: a due epoch holds back a new path
	if _, err := device.writeSetting("beside", fmt.Appendf(nil, "beside %d", epoch), ""); err != nil {
		self.t.Fatalf("the write that begins epoch %d's generation: %v", epoch, err)
	}
	refId := self.mainRefId(device)
	if err := device.repo.TickMapper(self.ctx, refId); err != nil || self.head(refId).GetPathEpoch().GetCurrent() != epoch {
		self.t.Fatalf("epoch %d: %+v, %v", epoch, self.head(refId).GetPathEpoch(), err)
	}
}

// Requires a device that never read path to read each of its versions by its number and its history to show them all, each
// removal between them, and to end at the file's first version.
func (self *epochWorld) requireWholeHistory(when string, path string, contents map[uint64][]byte) {
	self.t.Helper()
	fresh := self.device("r", nil)
	for _, number := range slices.Sorted(maps.Keys(contents)) {
		out := &bytes.Buffer{}
		if _, err := fresh.repo.ReadVersion(self.ctx, &sidecar.EvsReadArgs{Path: path, Version: number, Fresh: true}, out); err != nil || !bytes.Equal(out.Bytes(), contents[number]) {
			self.t.Errorf("%s: version %d of %s: %d bytes of %d, %v", when, number, path, out.Len(), len(contents[number]), err)
		}
	}
	historian := self.device("r", nil)
	history, err := historian.repo.History(self.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true})
	if err != nil {
		self.t.Errorf("%s: the history of %s: %v", when, path, err)
		return
	}
	shown := []uint64{}
	for _, version := range history.Versions {
		if !version.Removed {
			shown = append(shown, version.Version)
		}
	}
	slices.Sort(shown)
	if want := slices.Sorted(maps.Keys(contents)); !slices.Equal(shown, want) || history.BelowUnknown {
		self.t.Errorf("%s: the history of %s shows %v of %v, unknown below %t", when, path, shown, want, history.BelowUnknown)
	}
	if raised := append(fresh.raised(), historian.raised()...); len(raised) != 0 {
		self.t.Errorf("%s: alarms %v", when, raised)
	}
}

// The history of a file that was removed after a path epoch began and before evs' copy ran, right after the copy: evs still
// answers from a cached head that lists the source, where a device names no path it has no evidence of, and the removal it
// has just read is that evidence (§11.6's read row).
func TestEvsHistoryGoesOnBelowARemovalOnACachedHeadEndToEnd(t *testing.T) {
	world := newEpochWorld(t)
	w := world.device("w", nil)
	if _, err := w.writeSetting("docs/first", []byte("first"), ""); err != nil {
		t.Fatal(err)
	}
	world.cutOver(w, 2)
	contents := map[uint64][]byte{}
	for i := range 3 {
		content := versionlessContent(fmt.Sprintf("version %d", i), 40*1024)
		written, err := w.writeSetting("docs/a", content, sidecar.EvsVersioningOn)
		if err != nil {
			t.Fatal(err)
		}
		contents[written.PathVersion] = content
	}
	if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: "docs/a", Remove: true}); err != nil {
		t.Fatal(err)
	}
	if copied := world.copyInto(world.mainRefId(w), 2); !copied.SourcesDropped {
		t.Fatalf("the copy: %+v", copied)
	}
	world.requireWholeHistory("copied", "docs/a", contents)
}

func TestEvsOldVersionsReadPastAPathEpochEndToEnd(t *testing.T) {
	for _, c := range []struct {
		name string
		// the file's contents in order in each path epoch, empty for its removal and "docs" for its directory's
		steps [][]string
	}{
		{name: "more versions than an entry holds", steps: [][]string{{"1", "2", "3", "4", "5", "6"}, {"7"}, {"8"}}},
		{name: "an entry's worth after the epoch", steps: [][]string{{"1", "2"}, {"3", "4", "5", "6", "7"}, {"8", "9", "10", "11", "12"}}},
		{name: "removed and made again before it", steps: [][]string{{"1", "2", "", "3"}, {"4", "5", "6", "7"}, {"8"}}},
		{name: "removed after it", steps: [][]string{{"1", "2", "3", "4", "5"}, {"6", ""}}},
		{name: "removed and made again after it", steps: [][]string{{"1", "2"}, {"3", "", "4"}, {"5", "6", "7", "8"}}},
		{name: "its directory removed after it", steps: [][]string{{"1", "2"}, {"3", "docs"}}},
		{name: "its directory removed and made again after it", steps: [][]string{{"1", "2"}, {"docs", "3"}, {"4"}}},
	} {
		for _, copiedFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, copied first %t", c.name, copiedFirst), func(t *testing.T) {
				world := newEpochWorld(t)
				w := world.device("w", nil)
				contents := map[uint64][]byte{}
				step := func(step string) {
					t.Helper()
					if removed := map[string]string{"": "docs/a", "docs": "docs"}[step]; removed != "" {
						if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: removed, Remove: true}); err != nil {
							t.Fatal(err)
						}
						return
					}
					content := versionlessContent("version "+step, 40*1024)
					written, err := w.writeSetting("docs/a", content, sidecar.EvsVersioningOn)
					if err != nil {
						t.Fatal(err)
					}
					contents[written.PathVersion] = content
				}
				copied := func(epoch uint64) {
					t.Helper()
					if result := world.copyInto(world.mainRefId(w), epoch); !result.SourcesDropped {
						t.Fatalf("the copy into epoch %d: %+v", epoch, result)
					}
					world.requireWholeHistory(fmt.Sprintf("epoch %d copied", epoch), "docs/a", contents)
				}
				for i, steps := range c.steps {
					epoch := uint64(i + 1)
					if 1 < epoch {
						world.cutOver(w, epoch)
						world.requireWholeHistory(fmt.Sprintf("epoch %d begun", epoch), "docs/a", contents)
						if copiedFirst {
							copied(epoch)
						}
					}
					for _, name := range steps {
						step(name)
					}
					// a removed file's name goes to evs only once the head lists no source (§11.6's read row)
					if last := steps[len(steps)-1]; copiedFirst || epoch == 1 || last != "" && last != "docs" {
						world.requireWholeHistory(fmt.Sprintf("written in epoch %d", epoch), "docs/a", contents)
					}
					if 1 < epoch && !copiedFirst {
						copied(epoch)
					}
				}
			})
		}
	}
}

// An erasure by a device that never read the file reaches its versions of the older epochs too: their keys go, and none of
// them opens by its number afterwards, though evs finds each of them (§11.13's erasure row, QD-1109).
func TestEvsFileErasePastAPathEpochDestroysEveryKeyEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	world.allowDrops()
	w := world.device("w", nil)
	if _, err := w.write("team/keep.bin", versionlessContent("kept", 2*1024)); err != nil {
		t.Fatal(err)
	}
	before, path := world.slotKeys(), "team/secret.bin"
	contents := map[uint64][]byte{}
	write := func(label string) {
		t.Helper()
		content := versionlessContent(label, 2*1024)
		written, err := w.write(path, content)
		if err != nil {
			t.Fatal(err)
		}
		contents[written.PathVersions[0]] = content
	}
	for i := range 6 {
		if i == 2 {
			// the first two are of an earlier life
			if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
				t.Fatal(err)
			}
		}
		write(fmt.Sprintf("secret %d", i))
	}
	slots := epochNewSlots(before, world.slotKeys())
	// twice: past one path epoch alone, the last version read tells a device the path's older name
	for _, epoch := range []uint64{2, 3} {
		world.cutOver(w, epoch)
		if copied := world.copyInto(world.mainRefId(w), epoch); !copied.SourcesDropped {
			t.Fatalf("the copy into epoch %d: %+v", epoch, copied)
		}
		kept := world.slotKeys()
		for i := range 5 {
			write(fmt.Sprintf("secret %d of epoch %d", i, epoch))
		}
		slots = append(slots, epochNewSlots(kept, world.slotKeys())...)
	}
	world.requireWholeHistory("before the erasure", path, contents)
	if _, err := world.device("w", nil).eraseFile(path); err != nil {
		t.Fatalf("the erasure: %v", err)
	}
	for _, slotId := range slots {
		if count := world.slotKeyCount(slotId); 0 < count {
			t.Errorf("slot %s of the erased versions holds %d keys", slotId, count)
		}
	}
	fresh := world.device("r", nil)
	for number := range contents {
		out := &bytes.Buffer{}
		if _, err := fresh.repo.ReadVersion(world.ctx, &sidecar.EvsReadArgs{Path: path, Version: number}, out); err == nil {
			t.Errorf("version %d opened after the erasure, %d bytes", number, out.Len())
		}
	}
	world.requireReads("after the erasure", "team/keep.bin", versionlessContent("kept", 2*1024))
}
