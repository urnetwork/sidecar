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
