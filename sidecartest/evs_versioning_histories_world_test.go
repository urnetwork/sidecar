// Random histories of files whose versioning goes off and on, end to end on T2 in a repo that keeps its keys in slots (§11.7's
// keys, off and on rows, §11.13's purge row, I-EVS-9): sidecar.EvsClient devices against an evsservice.EvsEngine and its purge
// over FakeHost's stores, on the path-epoch world (evs_epoch_world_test.go).

package sidecartest

import (
	"bytes"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One history: what each path holds, nil where it is removed, and by path and version what was written with versioning on.
type versioningHistory struct {
	world     *epochWorld
	random    *mathrand.Rand
	devices   []*epochDevice
	contents  map[string][]byte
	versioned map[string]map[uint64][]byte
	ops       []string
}

// Two devices' writes, unchanged content, settings, removals, restores and copies of a small file and of a large one, whose
// writes keep some of its chunks, each push's answer now and then lost: every write commits, and after each purge a fresh
// device reads every file and every version that was written while versioning was on. A mirror then holds the repo in full,
// and a new store takes all of it back.
func TestEvsVersioningHistoriesLoseNothingToThePurgeEndToEnd(t *testing.T) {
	for seed := range versioningHistoryCount {
		history := newVersioningHistory(t, uint64(seed))
		for range versioningHistoryStepCount {
			if history.step(); t.Failed() {
				break
			}
		}
		if t.Failed() {
			t.Fatalf("history %d: %q", seed, history.ops)
		}
		if history.returns(); t.Failed() {
			t.Fatalf("history %d returned: %q", seed, history.ops)
		}
	}
}

// How many histories the test runs, and the steps of each.
const (
	versioningHistoryCount     = 4
	versioningHistoryStepCount = 12
)

func newVersioningHistory(t *testing.T, seed uint64) *versioningHistory {
	t.Helper()
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_RECORD)
	return &versioningHistory{
		world: world, random: mathrand.New(mathrand.NewPCG(seed, 11)), devices: []*epochDevice{world.device("w", nil), world.device("v", nil)},
		contents: map[string][]byte{}, versioned: map[string]map[uint64][]byte{},
	}
}

// One random change, then the purge of what it and those before it replaced, and the check of what has to stand.
func (self *versioningHistory) step() {
	self.world.t.Helper()
	purger := self.world.startPurger()
	paths := []string{"notes/small.bin", "notes/large.bin", "media/large.bin"}
	for range 1 + self.random.IntN(3) {
		path := paths[self.random.IntN(len(paths))]
		setting := []string{"", "", sidecar.EvsVersioningOff, sidecar.EvsVersioningOff, sidecar.EvsVersioningOn}[self.random.IntN(5)]
		held := self.contents[path]
		switch op := self.random.IntN(10); {
		case held == nil || op < 4:
			self.write("write", path, self.changed(path, held), setting)
		case op < 6:
			self.write("unchanged", path, held, setting)
		case op == 6:
			self.remove(path)
		case op == 7:
			self.restore(path)
		case op == 8:
			other := paths[1+self.random.IntN(2)]
			if other != path && self.contents[other] != nil {
				self.write("copy of "+other, path, self.contents[other], setting)
			}
		case op == 9:
			self.remove("notes")
		}
		if self.world.t.Failed() {
			return
		}
	}
	self.world.purgeDue(purger)
	self.check("after the purge")
}

// New content of path, which keeps some chunks of a large file's.
func (self *versioningHistory) changed(path string, held []byte) []byte {
	const chunkByteCount = 4 * 1024 * 1024
	if path == "notes/small.bin" {
		return versionlessContent(fmt.Sprint("small ", self.random.Uint64()), 1024*(1+self.random.IntN(64)))
	}
	if len(held) <= 2*chunkByteCount {
		return versionlessContent(fmt.Sprint("large ", self.random.Uint64()), 2*chunkByteCount+64*1024)
	}
	content := bytes.Clone(held)
	for chunk, isKept := range []bool{self.random.IntN(2) == 0, self.random.IntN(2) == 0, self.random.IntN(2) == 0} {
		if !isKept {
			content[chunk*chunkByteCount+self.random.IntN(1024)] ^= byte(1 + self.random.IntN(255))
		}
	}
	return content
}

// Writes path on either device, the answer to its push lost at times.
func (self *versioningHistory) write(name string, path string, content []byte, setting string) {
	device := self.devices[self.random.IntN(len(self.devices))]
	isLost := self.random.IntN(4) == 0
	self.ops = append(self.ops, fmt.Sprintf("%s %s %q by %s, lost %t", name, path, setting, device.label, isLost))
	self.loseAnswer(isLost)
	defer self.world.setAnswered(nil)
	result, err := device.repo.Write(self.world.ctx, &sidecar.EvsWriteArgs{
		Path: path, Content: bytes.NewReader(content), Size: int64(len(content)), Versioning: setting,
	})
	if err != nil {
		self.world.t.Errorf("%s: %v", self.ops[len(self.ops)-1], err)
		return
	}
	self.contents[path] = content
	if device.newestVersioning(path) == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
		if self.versioned[path] == nil {
			self.versioned[path] = map[uint64][]byte{}
		}
		self.versioned[path][result.PathVersion] = content
	}
}

// Loses the answer to the next push once evs committed it.
func (self *versioningHistory) loseAnswer(isLost bool) {
	if !isLost {
		return
	}
	self.world.setAnswered(func(device *epochDevice, request *http.Request, response *http.Response) {
		if epochIsPush(request) && isLost {
			isLost = false
			response.StatusCode, response.Body = http.StatusBadGateway, io.NopCloser(bytes.NewReader(nil))
		}
	})
}

// Removes a file, or a directory and all below it.
func (self *versioningHistory) remove(path string) {
	below := []string{}
	for held, content := range self.contents {
		if content != nil && (held == path || len(path) < len(held) && held[:len(path)+1] == path+"/") {
			below = append(below, held)
		}
	}
	if len(below) == 0 {
		return
	}
	self.ops = append(self.ops, "remove "+path)
	if _, err := self.devices[self.random.IntN(2)].repo.Write(self.world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
		self.world.t.Errorf("remove %s: %v", path, err)
		return
	}
	for _, held := range below {
		self.contents[held] = nil
	}
}

// Writes what an earlier version of path held, read by its number, over what it holds now.
func (self *versioningHistory) restore(path string) {
	versions := []uint64{}
	for version := range self.versioned[path] {
		versions = append(versions, version)
	}
	if len(versions) == 0 {
		return
	}
	slices.Sort(versions)
	version := versions[self.random.IntN(len(versions))]
	out := &bytes.Buffer{}
	if _, err := self.devices[self.random.IntN(2)].repo.ReadHead(self.world.ctx, &sidecar.EvsReadArgs{Path: path, Version: version}, out); err != nil {
		self.world.t.Errorf("version %d of %s to restore: %v", version, path, err)
		return
	}
	self.write(fmt.Sprintf("restore %d of", version), path, out.Bytes(), "")
}

// Every file and every version written with versioning on reads on a fresh device.
func (self *versioningHistory) check(when string) {
	for path, content := range self.contents {
		if content != nil {
			self.world.requireReads(when, path, content)
		}
	}
	for path, versionContents := range self.versioned {
		self.world.requireVersionsRead(when, path, versionContents)
	}
}

// A mirror synced now holds the repo in full, and a new store takes it back from there with every version that stands.
func (self *versioningHistory) returns() {
	t := self.world.t
	mirrorWorldAdmin(self.world, "w")
	writer := self.devices[0]
	synced, err := newWorldMirror(t, self.world, writer).Sync(self.world.ctx)
	if err != nil || synced.MissingCount != 0 {
		t.Errorf("the mirror: %+v, %v", synced, err)
		return
	}
	self.world.loseSite()
	result, err := self.world.reseed(writer, &sidecar.EvsReseedArgs{IncidentId: []byte("incident 41")})
	if err != nil {
		t.Errorf("the re-seed: %v", err)
		return
	}
	for _, ref := range result.Refs {
		if ref.Stopped != nil || ref.Version != ref.MirrorVersion {
			t.Errorf("a ref went back to %d of %d: %v", ref.Version, ref.MirrorVersion, ref.Stopped)
		}
	}
	for _, slot := range result.Slots {
		t.Errorf("slot %s was not taken: %v", slot.SlotId, slot.Refused)
	}
	self.check("at the new store")
}
