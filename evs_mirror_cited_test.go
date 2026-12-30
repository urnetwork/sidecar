//go:build !sidecar_http && !ios_extension && !js

// What a full mirror's versions name and it does not hold (evs_mirror_cited.go), and the content of dropped versions,
// which it gives up (EvsMirrorStore.RemoveDropped): a mirror never counts as whole without its content, and always sends
// evs its history back after a drop, without what the drop took.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Counts from now on how often the device asks evs for each segment, by id.
func (self *evsTestDropDevice) countsAsked(t *testing.T) func(key EvsMirrorKey) int {
	t.Helper()
	stateLock, counts := sync.Mutex{}, map[string]int{}
	self.serve(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/read") {
			body, _ := io.ReadAll(request.Body)
			request.Body = io.NopCloser(bytes.NewReader(body))
			read := &protocol.EvsReadRequest{}
			if err := proto.Unmarshal(body, read); err != nil {
				t.Error(err)
			}
			stateLock.Lock()
			for _, asked := range read.GetRanges() {
				counts[hex.EncodeToString(asked.GetSegmentId())] += 1
			}
			stateLock.Unlock()
		}
		self.server.ServeHTTP(writer, request)
	})
	return func(key EvsMirrorKey) int {
		stateLock.Lock()
		defer stateLock.Unlock()
		return counts[hex.EncodeToString(key.ObjectId)]
	}
}

// Has evs serve the segment under world's ref, or not.
func (self *evsTestDropDevice) serves(world *evsTestWorld, key EvsMirrorKey, served bool) {
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	if world.collectedIds == nil {
		world.collectedIds = map[string]bool{}
	}
	world.collectedIds[string(key.ObjectId)] = !served
}

// The device's coverage, and its ref world's part of it.
func (self *evsTestDropDevice) covers(t *testing.T, world *evsTestWorld) (*EvsMirrorCoverage, *EvsMirrorRefCoverage) {
	t.Helper()
	coverage, err := self.mirror.Coverage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range coverage.Refs {
		if ref.RefId == world.refId {
			return coverage, ref
		}
	}
	t.Fatal("the ref is not covered")
	return nil, nil
}

// Syncs, and holds the result to how many named objects it lacks.
func (self *evsTestDropDevice) lacks(t *testing.T, what string, missingCount int) {
	t.Helper()
	result, err := self.mirror.Sync(t.Context())
	if err != nil || result.MissingCount != missingCount {
		t.Fatalf("%s: %+v, %v", what, result, err)
	}
}

// A mirror that lost a segment, and then takes a branch that names it, asks evs for it again.
func TestEvsMirrorReadsAgainWhatAnotherRefNames(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.lacks(t, "a whole mirror", 0)
	branch := device.writer.world.otherRef([]byte("a branch"))
	named := device.cross(t, branch)
	if err := device.mirror.Store().Remove(named); err != nil {
		t.Fatal(err)
	}
	device.lacks(t, "the sync that meets the branch", 0)
	if !testDropHeld(t, device.mirror.Store(), named) {
		t.Error("the segment the branch names is not held")
	}
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("the hash check: %+v, %v", check, err)
	}
	if coverage, ref := device.covers(t, branch); !coverage.Full || !ref.Mirrored {
		t.Errorf("coverage: %v", coverage.Reasons)
	}
}

// A branch every version of which is held, and not all of its content, never counts as mirrored: not after the sync that
// met it, nor one that had nothing to walk, nor a restart. evs is asked for what it did not serve once a day.
func TestEvsMirrorWithoutABranchsContentIsNotWhole(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.lacks(t, "a whole mirror", 0)
	world := device.writer.world
	branch := world.otherRef([]byte("a branch"))
	named := device.cross(t, branch)
	if err := device.mirror.Store().Remove(named); err != nil {
		t.Fatal(err)
	}
	device.serves(branch, named, false)
	asked := device.countsAsked(t)
	partial := func(what string, askedCount int) {
		t.Helper()
		device.lacks(t, what, 1)
		coverage, ref := device.covers(t, branch)
		if coverage.Full || coverage.MissingCount != 1 || ref.Mirrored || ref.MissingContentCount != 1 || ref.MirroredVersion != ref.HeadVersion {
			t.Errorf("%s: %+v, %v", what, ref, coverage.Reasons)
		}
		if _, main := device.covers(t, world); !main.Mirrored {
			t.Errorf("%s: another ref counts as not mirrored: %+v", what, main)
		}
		if count := asked(named); count != askedCount {
			t.Errorf("%s: evs was asked %d times, want %d", what, count, askedCount)
		}
	}
	partial("the sync that meets the branch", 1)
	if check, err := device.mirror.Check(t.Context()); err != nil || len(check.Failures) == 0 {
		t.Errorf("the hash check: %+v, %v", check, err)
	}
	for range 3 {
		device.host.clock.advance(7 * time.Hour)
		partial("a sync with nothing to walk", 1)
	}
	device.open(t)
	partial("after a restart", 1)
	device.host.clock.advance(4 * time.Hour)
	partial("a day later", 2)
	partial("the sync after it", 2)
	device.serves(branch, named, true)
	device.host.clock.advance(24 * time.Hour)
	device.lacks(t, "evs serves it again", 0)
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("the hash check: %+v, %v", check, err)
	}
	if coverage, ref := device.covers(t, branch); !coverage.Full || !ref.Mirrored || !testDropHeld(t, device.mirror.Store(), named) {
		t.Errorf("whole again: %+v, %v", ref, coverage.Reasons)
	}
}

// Content lost from under a mirror that counted as whole: the hash check finds it, coverage says so before the next sync,
// and that sync reads it back, also what the state had no room to name.
func TestEvsMirrorReadsBackWhatACheckFindsLost(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.lacks(t, "a whole mirror", 0)
	device.mirror.settings.MissingNameCount = 1
	for _, id := range append([][]byte{}, device.live[0], device.live[1], device.listedOnly[0]) {
		if err := device.mirror.Store().Remove(EvsMirrorSegmentKey(id)); err != nil {
			t.Fatal(err)
		}
	}
	check, err := device.mirror.Check(t.Context())
	if err != nil || len(check.Failures) != 3 {
		t.Fatalf("the hash check: %+v, %v", check, err)
	}
	if coverage, ref := device.covers(t, device.writer.world); coverage.Full || ref.Mirrored {
		t.Errorf("coverage: %+v, %v", ref, coverage.Reasons)
	}
	device.lacks(t, "the sync after the check", 0)
	if check, err = device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Errorf("the hash check after it: %+v, %v", check, err)
	}
	if coverage, ref := device.covers(t, device.writer.world); !coverage.Full || !ref.Mirrored {
		t.Errorf("coverage: %+v, %v", ref, coverage.Reasons)
	}
	device.holds(t, "read back", 4)
}

// More lost than the state names stays counted, whatever is served meanwhile, and the rest is found again a day later.
func TestEvsMirrorCountsWhatItsStateDoesNotName(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.lacks(t, "a whole mirror", 0)
	device.mirror.settings.MissingNameCount = 1
	world := device.writer.world
	asked := device.countsAsked(t)
	keys := []EvsMirrorKey{}
	for _, id := range device.live[:3] {
		key := EvsMirrorSegmentKey(id)
		keys = append(keys, key)
		device.serves(world, key, false)
		if err := device.mirror.Store().Remove(key); err != nil {
			t.Fatal(err)
		}
	}
	askedAll := func() int {
		count := 0
		for _, key := range keys {
			count += asked(key)
		}
		return count
	}
	if _, err := device.mirror.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		device.lacks(t, "evs serves none of them", 3)
		if coverage, ref := device.covers(t, world); coverage.Full || ref.Mirrored || coverage.MissingCount != 3 || askedAll() != 3 {
			t.Errorf("%d missing after %d asked: %+v, %v", coverage.MissingCount, askedAll(), ref, coverage.Reasons)
		}
	}
	for _, key := range keys {
		device.serves(world, key, true)
	}
	device.host.clock.advance(24 * time.Hour)
	device.lacks(t, "evs serves them again", 0)
	for _, key := range keys {
		if !testDropHeld(t, device.mirror.Store(), key) {
			t.Error("a segment evs serves again is not held")
		}
	}
}

// Sends the mirror's history back to an evs that lost all of it, and answers how far each ref went. The device keeps
// which versions were sent with a DROP's proof, and the segments sent.
func (self *evsTestDropDevice) reseeds(t *testing.T) *EvsReseedResult {
	t.Helper()
	self.provenVersions, self.sentIds = nil, nil
	self.serve(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		answer := proto.Message(&protocol.EvsUploadReceipt{})
		if strings.HasSuffix(request.URL.Path, "/reseed") {
			asked := &protocol.EvsReseedRequest{}
			if err := proto.Unmarshal(body, asked); err != nil {
				t.Error(err)
			}
			if end := asked.GetEnd(); end != nil {
				answer = &protocol.EvsPushReply{Version: end.GetVersion()}
			} else {
				statement, err := ParseEvsStatementFormat2(asked.GetStatement())
				if err != nil {
					t.Error(err)
					return
				}
				answer = &protocol.EvsPushReply{Version: statement.Push.GetBaseVersion() + 1}
				if 0 < len(asked.GetDrops()) {
					self.provenVersions = append(self.provenVersions, statement.Push.GetBaseVersion()+1)
				}
			}
		} else if strings.Contains(request.URL.Path, "/segments/") {
			sum := sha256.Sum256(body)
			self.sentIds = append(self.sentIds, sum[:])
		}
		reply, _ := proto.Marshal(answer)
		writer.Write(reply)
	})
	defer self.serve(nil)
	result, err := self.reader.client.Repo(self.writer.world.repoId).Reseed(t.Context(), &EvsReseedArgs{IncidentId: evsTestBytes("incident", 16)})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// A full mirror gives up what a drop took and sends evs its whole history back all the same, up to today's version: each
// version whose content went goes with the DROP that took it, no segment of one is sent, and evs is asked of the drop no
// more after a restart.
func TestFullMirrorReseedsPastADrop(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	device.meets(t)
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	device.sync(t, "the sync that proves the drop", 1)
	device.holds(t, "the sync that proves the drop", 0)
	device.mirrorHolds(t, "the sync that proves the drop", 0)
	if _, err := device.writer.write(t, "notes/later.md", evsTestDropContent("written after the drop")); err != nil {
		t.Fatal(err)
	}
	device.open(t)
	dropsAskedCount := 0
	device.serve(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/drops") {
			dropsAskedCount += 1
		}
		device.server.ServeHTTP(writer, request)
	})
	device.sync(t, "a sync past the drop", 0)
	if dropsAskedCount != 0 {
		t.Errorf("evs was asked of a proved drop %d times", dropsAskedCount)
	}
	device.holds(t, "a sync past the drop", 0)
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("the hash check: %+v, %v", check, err)
	}
	coverage, ref := device.covers(t, device.writer.world)
	if len(coverage.Reasons) != 0 || len(coverage.DroppedReasons) != 1 || ref.DroppedLackingVersion == 0 || ref.MirroredVersion != ref.HeadVersion || coverage.WaitingDropCount != 0 {
		t.Errorf("coverage: %+v, %+v", coverage, ref)
	}
	if lines := coverage.dropLines(); len(lines) != 0 {
		t.Errorf("the status lines of a drop applied: %q", lines)
	}
	headVersion, _ := device.writer.world.head()
	result := device.reseeds(t)
	if len(result.Refs) != 1 || result.Refs[0].Stopped != nil || result.Refs[0].Version != headVersion {
		t.Fatalf("re-seeded to %+v, the head at %d", result.Refs[0], headVersion)
	}
	if !result.Whole() || result.LackingCount != 0 || len(device.provenVersions) != 4 {
		t.Errorf("a re-seed past a drop: %+v, versions %v sent with its proof", result, device.provenVersions)
	}
	for _, id := range device.sentIds {
		if slices.ContainsFunc(device.listedOnly, func(listed []byte) bool { return bytes.Equal(listed, id) }) {
			t.Errorf("a segment the drop took was sent: %x", id)
		}
	}
	if len(device.sentIds) == 0 {
		t.Error("no segment was sent")
	}
	state, err := device.mirror.loadState()
	if err != nil || len(state.PendingDrops) != 1 || !state.PendingDrops[0].Executed || !bytes.Equal(state.PendingDrops[0].DropId[:], device.status.GetDropId()) {
		t.Errorf("the drop applied: %+v, %v", state, err)
	}
}

// A mirror first synced once evs has deleted what a drop lists cannot send that content back: it never counts as
// mirrored, names the first version it lacks content of, sends the versions back without it, and asks evs for it no more
// than twice: at the first sync, and as it proves the drop, which takes nothing that evs still serves.
func TestEvsMirrorFirstSyncedAfterADropIsNotWhole(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	asked := device.countsAsked(t)
	headVersion := uint64(0)
	for index, what := range []string{"the first sync", "the sync that proves the drop", "a sync after it"} {
		if result, err := device.mirror.Sync(t.Context()); err != nil || result.MissingCount != 0 {
			t.Fatalf("%s: %+v, %v", what, result, err)
		}
		for _, id := range device.listedOnly {
			if count, want := asked(EvsMirrorSegmentKey(id)), []int{1, 2, 2}[index]; count != want {
				t.Errorf("%s: evs was asked for a segment it dropped %d times, want %d", what, count, want)
			}
		}
		coverage, ref := device.covers(t, device.writer.world)
		if coverage.Full || ref.Mirrored || ref.DroppedLackingVersion == 0 || ref.MirroredVersion != ref.HeadVersion || len(coverage.DroppedReasons) != 1 {
			t.Errorf("%s: %+v, %v, %v", what, ref, coverage.Reasons, coverage.DroppedReasons)
		}
		headVersion = ref.HeadVersion
		// once a hash check ran, nothing is left that a person could mend
		text := evsMirrorCoverageText(coverage.Reasons, coverage.DroppedReasons)
		if checked := !coverage.CheckedAt.IsZero(); strings.HasPrefix(text, "complete, except for deleted history: ref ") != checked {
			t.Errorf("%s: checked %t, %q", what, checked, text)
		}
		if _, err := device.mirror.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		device.open(t)
		device.host.clock.advance(48 * time.Hour)
	}
	if result := device.reseeds(t); len(result.Refs) != 1 || result.Refs[0].Version != headVersion || result.Refs[0].Stopped != nil {
		t.Errorf("re-seeded to %+v, the head at %d", result.Refs[0], headVersion)
	}
}

// Content of an executed drop that a mirror lost is not asked for, though evs may still serve it, unless a version the
// drop does not list names it too, on another ref or on the drop's own.
func TestEvsMirrorAsksForNothingADropTook(t *testing.T) {
	for _, ownRef := range []bool{false, true} {
		device := newEvsTestDropDevice(t, true, nil)
		device.meets(t)
		device.sync(t, "the sync that proves the drop", 1)
		asked := device.countsAsked(t)
		world := device.writer.world
		if !ownRef {
			world = world.otherRef([]byte("a branch"))
		}
		named := device.cross(t, world)
		for _, id := range device.listedOnly {
			if err := device.mirror.Store().Remove(EvsMirrorSegmentKey(id)); err != nil {
				t.Fatal(err)
			}
		}
		state, err := device.mirror.loadState()
		if err != nil {
			t.Fatal(err)
		}
		// as a check on a clock before the drop's window leaves them
		for _, id := range device.listedOnly {
			state.keepCited([]*EvsMirrorCited{{RefId: device.writer.world.refId, Version: 1, SegmentId: hex.EncodeToString(id)}}, 256)
		}
		if err := device.mirror.saveState(state); err != nil {
			t.Fatal(err)
		}
		device.lacks(t, "a mirror that lost what a drop took", 0)
		for _, id := range device.listedOnly {
			key := EvsMirrorSegmentKey(id)
			want := 0
			if bytes.Equal(id, named.ObjectId) {
				want = 1
			}
			if count := asked(key); count != want || testDropHeld(t, device.mirror.Store(), key) != (want == 1) {
				t.Errorf("named on the drop's own ref %t: evs was asked for a segment %d times, want %d", ownRef, count, want)
			}
		}
		if coverage, ref := device.covers(t, device.writer.world); coverage.Full || ref.DroppedLackingVersion == 0 {
			t.Errorf("named on the drop's own ref %t: coverage %+v, %v", ownRef, ref, coverage.Reasons)
		}
	}
}

// A drop takes its copy of every kind of mirror, but one whose segment a queued write holds: a partial mirror keeps that
// until it is evicted, and a full one, which evicts nothing, has the drop wait for the write.
func TestRemoveDroppedLeavesWhatAQueuedWriteHolds(t *testing.T) {
	repoId := evsTestId("drop repo")
	body, id := testDropSegment("listed")
	key := EvsMirrorSegmentKey(id)
	queued := func(store *EvsMirrorStore) error {
		admission := EvsMirrorSegmentAdmission{RepoId: repoId, SegmentId: [32]byte(id), AdmissionId: evsTestId("admission")}
		return store.putCachedSegment(admission, bytes.NewReader(body))
	}
	for what, test := range map[string]struct {
		prepare func(store *EvsMirrorStore) error
		removed bool
		waits   bool
	}{
		"a partial mirror": {prepare: func(store *EvsMirrorStore) error { return nil }, removed: true},
		"a mount's":        {prepare: func(store *EvsMirrorStore) error { store.protectContents(); return nil }, removed: true},
		"a full sync's":    {prepare: func(store *EvsMirrorStore) error { store.keepFull(); return nil }, removed: true},
		"one that holds a ref": {prepare: func(store *EvsMirrorStore) error {
			return store.RaiseRef(&EvsMirrorRef{RefId: evsTestId("ref"), Version: 1})
		}, removed: true},
		"one with a queued write": {prepare: queued},
		"a full one with a queued write": {prepare: func(store *EvsMirrorStore) error {
			store.keepFull()
			return queued(store)
		}, waits: true},
	} {
		store := evsTestMirror(t, newEvsTestStore(t), repoId)
		if err := store.Put(key, bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
		if err := test.prepare(store); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		removed, err := store.RemoveDropped(key)
		if errors.Is(err, ErrEvsMirrorSegmentQueued) != test.waits || (err != nil) != test.waits || removed != test.removed || testDropHeld(t, store, key) == test.removed {
			t.Errorf("%s: removed %t, %v", what, removed, err)
		}
	}
}

// A versionless version's staged content rides in its push's record, never in the segment family: a mirror that holds
// the record lacks nothing, by its sync, its hash check and a search of its records for what it lost.
func TestEvsMirrorHoldsStagedContentInItsRecord(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	world := device.writer.world
	path := "notes/off.md"
	for version := range 2 {
		device.writer.server.know(path)
		content := []byte(strings.Repeat("kept off ", 100+version))
		if _, err := device.writer.repo.Write(t.Context(), &EvsWriteArgs{Path: path, Content: bytes.NewReader(content), Size: int64(len(content)), Versioning: EvsVersioningOff}); err != nil {
			t.Fatal(err)
		}
	}
	device.lacks(t, "a whole mirror", 0)
	stagedCount := 0
	run := &evsMirrorRun{mirror: device.mirror}
	if err := run.visitHeld(t.Context(), func(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
		for _, object := range checked.NewObjects {
			if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT {
				stagedCount += 1
			}
		}
		return nil
	}); err != nil || stagedCount != 2 {
		t.Fatalf("%d staged segments held: %v", stagedCount, err)
	}
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("the hash check: %+v, %v", check, err)
	}
	if coverage, ref := device.covers(t, world); !coverage.Full || !ref.Mirrored {
		t.Errorf("coverage: %v", coverage.Reasons)
	}
	device.mirror.settings.MissingNameCount = 1
	for _, id := range device.live[:2] {
		if err := device.mirror.Store().Remove(EvsMirrorSegmentKey(id)); err != nil {
			t.Fatal(err)
		}
	}
	if check, err := device.mirror.Check(t.Context()); err != nil || len(check.Failures) != 2 {
		t.Fatalf("the hash check of a mirror that lost two segments: %+v, %v", check, err)
	}
	device.lacks(t, "the sync after the check", 0)
}
