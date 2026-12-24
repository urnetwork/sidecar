//go:build !js

// A full mirror first made after small files' histories were dropped (evs_mirror_elided.go), against the stand-in evs,
// which zeroes the dropped entry versions in each record as evs does: the first sync finishes with everything evs still
// holds, says that the dropped content was never held, and a re-seed stops there. An entry withheld for no drop is named
// missing and asked for again, and a drop applied beside another's withheld entries waits for no proof about them.

package sidecar

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device that mirrors the writer's repo and never read it before, evs reporting each of the drops as state.
func (self *evsTestWriter) dropDevice(t *testing.T, server *evsTestDropServer, state protocol.EvsDropState, drops ...*EvsDropHistoryResult) *evsTestDropDevice {
	t.Helper()
	device := &evsTestDropDevice{writer: self, server: server}
	statuses := []*protocol.EvsDropStatus{}
	for _, drop := range drops {
		statuses = append(statuses, self.dropStatus(drop, state))
	}
	device.report(statuses...)
	device.enroll(t, "a device made after the drops")
	return device
}

// evs's word on a drop.
func (self *evsTestWriter) dropStatus(drop *EvsDropHistoryResult, state protocol.EvsDropState) *protocol.EvsDropStatus {
	pushed := drop.Pushes[0]
	return &protocol.EvsDropStatus{
		DropId: pushed.DropId.Bytes(), RefId: self.world.refId.Bytes(), PushId: pushed.PushId.Bytes(), Version: pushed.Version,
		NotBeforeMs: pushed.NotBefore.UnixMilli(), State: state,
	}
}

// Syncs the mirror whole while evs still serves every segment, as one made before the drop's job ran.
func (self *evsTestDropDevice) mirrorsBefore(t *testing.T) {
	t.Helper()
	world := self.writer.world
	world.stateLock.Lock()
	collectedIds := world.collectedIds
	world.collectedIds = nil
	world.stateLock.Unlock()
	self.sync(t, "a mirror made before the drop's job", 0)
	world.stateLock.Lock()
	world.collectedIds = collectedIds
	world.stateLock.Unlock()
}

// Deletes from evs each segment and slot that no version of path but those a drop of it lists names, as the drop's job
// does, and answers the slots with their ids.
func (self *evsTestWriter) runsDrop(t *testing.T, path string) map[string][]byte {
	t.Helper()
	world := self.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	listed, live := map[string]bool{}, map[string]bool{}
	for version, held := range world.paths[path].versions {
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(held.entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		names := listed
		if version == world.paths[path].newest {
			names = live
		}
		for _, locator := range entry.GetChain() {
			names[string(locator.GetId())] = true
		}
		for _, slotId := range entry.GetSlotIds() {
			names[string(slotId)] = true
		}
	}
	if world.collectedIds == nil {
		world.collectedIds = map[string]bool{}
	}
	slots := map[string][]byte{}
	for id := range listed {
		if live[id] {
			continue
		}
		world.collectedIds[id] = true
		if slot, ok := world.slots[id]; ok {
			slots[id] = slot
			delete(world.slots, id)
		}
	}
	return slots
}

// Holds the device's mirror to hold its ref to the head with nothing missing, to say from which version dropped content
// was never held, never as a whole one, and to stop a re-seed before that version.
func (self *evsTestDropDevice) lacksDropped(t *testing.T, what string, version uint64) {
	t.Helper()
	if check, err := self.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("%s: the hash check: %+v, %v", what, check, err)
	}
	coverage, ref := self.covers(t, self.writer.world)
	if coverage.Full || ref.Mirrored || coverage.MissingCount != 0 || ref.MissingContentCount != 0 ||
		ref.MirroredVersion != ref.HeadVersion || ref.DroppedLackingVersion != version {
		t.Errorf("%s: coverage %+v, %+v, %q", what, coverage, ref, coverage.Reasons)
	}
	if result := self.reseeds(t); len(result.Refs) != 1 || result.Refs[0].Version != version-1 || !errors.Is(result.Refs[0].Stopped, ErrEvsReseedMirrorPartial) {
		t.Errorf("%s: re-seeded to %+v", what, result.Refs[0])
	}
}

// A person makes a full copy after dropping small files' histories, one of them twice, so that the first DROP's own
// record holds zeros too. It finishes, holds every record and the content beside the dropped versions, applies each
// drop, and says the same after a restart.
func TestFullMirrorFirstMadeAfterSmallFilesWereDropped(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	writer.writeBeside(t, 0, map[string]string{"beside.md": "beside 1"})
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"notes.md": "notes " + version, "late.md": "late " + version})
	}
	first := writer.drop(t, server, "notes.md", true)
	writer.writeBeside(t, 0, map[string]string{"notes.md": "notes after a drop"})
	second := writer.drop(t, server, "notes.md", true)
	late := writer.drop(t, server, "late.md", true)
	writer.world.elides(t, "notes.md", writer.newest("notes.md"))
	writer.world.elides(t, "late.md", writer.newest("late.md"))

	device := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_DONE, first, second, late)
	result, err := device.mirror.Sync(t.Context())
	if err != nil || result.MissingCount != 0 || result.DropCount != 0 {
		t.Fatalf("the first sync: %+v, %v", result, err)
	}
	// late.md's two versions, and of notes.md its two, the kept head the first DROP wrote and the write after it
	if result.DroppedMissingCount != 6 {
		t.Errorf("%d withheld entries counted", result.DroppedMissingCount)
	}
	device.lacksDropped(t, "after the first sync", 2)
	device.sync(t, "the sync that applies the drops", 3)
	device.open(t)
	device.sync(t, "a sync after a restart", 0)
	device.lacksDropped(t, "after a restart", 2)
	if dropStates := device.states(); 0 < len(dropStates) {
		t.Errorf("raised %v for valid drops", dropStates)
	}
}

// An entry evs withholds that no executed drop explains is its loss: the version is named missing at each sync and its
// record not kept, the ref stays below it, and the copy is whole once evs serves it again. One a drop lists whose window
// still runs is the same until the window passes.
func TestFullMirrorAsksAgainForAnEntryWithheldForNoDrop(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	writer.writeBeside(t, 0, map[string]string{"beside.md": "beside 1"})
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"notes.md": "notes " + version})
	}
	pending := writer.drop(t, server, "notes.md", false)
	device := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_PENDING, pending)
	lacks := func(what string, version uint64, missingCount int) {
		t.Helper()
		device.lacks(t, what, missingCount)
		coverage, ref := device.covers(t, writer.world)
		if coverage.Full || ref.MirroredVersion != version-1 || ref.DroppedLackingVersion != 0 {
			t.Errorf("%s: coverage %+v, %q", what, ref, coverage.Reasons)
		}
		statement, ok, err := device.mirror.Store().Ref(writer.world.refId)
		if err != nil || (ok && statement.Version != version-1) {
			t.Errorf("%s: the ref at %+v, %v", what, statement, err)
		}
		pushId, err := IdFromBytes(writer.world.commits[version-1].built.Statement.Push.GetPushId())
		if err != nil {
			t.Fatal(err)
		}
		if testDropHeld(t, device.mirror.Store(), EvsMirrorRecordKey(pushId, 0)) {
			t.Errorf("%s: a record with a withheld entry is held", what)
		}
	}
	writer.world.elides(t, "beside.md", writer.newest("beside.md")+1)
	lacks("an entry withheld for no drop", 1, 1)
	lacks("the next sync", 1, 1)
	writer.world.elides(t, "beside.md", 0)
	device.lacks(t, "evs serves the entry again", 0)
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("evs serves the entry again: the hash check: %+v, %v", check, err)
	}
	if coverage, ref := device.covers(t, writer.world); !coverage.Full || !ref.Mirrored {
		t.Errorf("evs serves the entry again: %+v, %q", ref, coverage.Reasons)
	}

	// a device that never held the two versions
	writer.world.elides(t, "notes.md", writer.newest("notes.md"))
	device = writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_PENDING, pending)
	lacks("two entries withheld before their drop's window passed", 2, 2)
	device.host.clock.current = pending.Pushes[0].NotBefore.Add(time.Minute)
	device.lacks(t, "after the window", 0)
	device.lacksDropped(t, "after the window", 2)
	device.host.clock.current = pending.Pushes[0].NotBefore.Add(-time.Minute)
	if check, err := device.mirror.Check(t.Context()); err != nil || len(check.Failures) != 2 {
		t.Errorf("the hash check of withheld entries whose drop still runs by this clock: %+v, %v", check, err)
	}

	whole := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_PENDING, pending)
	writer.world.elides(t, "notes.md", 0)
	whole.lacks(t, "a mirror made while evs still serves all", 0)
	writer.world.elides(t, "notes.md", writer.newest("notes.md"))
	whole.open(t)
	whole.lacks(t, "a whole mirror after evs withheld them", 0)
	if check, err := whole.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Fatalf("the hash check of a whole mirror: %+v, %v", check, err)
	}
	if coverage, ref := whole.covers(t, writer.world); !coverage.Full || !ref.Mirrored {
		t.Errorf("a whole mirror after evs withheld them: %+v, %q", ref, coverage.Reasons)
	}
}

// The first full copy after a drop of content in segments, and of an inbox's, whose versions each have a key slot, takes
// a segment and a slot the drop's job deleted as that drop's. The same absence with no drop is named missing.
func TestFullMirrorTakesWhatADropDeletedAsDropped(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	device.writer.world.elides(t, "notes/plan.md", device.writer.newest("notes/plan.md"))
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	device.lacks(t, "a mirror whose segments' versions are withheld", 0)
	device.lacksDropped(t, "a mirror whose segments' versions are withheld", 1)

	writer, server, _ := newEvsTestDropPusher(t)
	writer.world.config.repo.Inbox = protocol.RepoInbox_REPO_INBOX_GROUP
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"message.eml": "message " + version})
	}
	drop := writer.drop(t, server, "message.eml", true)
	dropped := writer.runsDrop(t, "message.eml")
	if len(dropped) == 0 {
		t.Fatal("a drop of an inbox's message deleted no slot")
	}
	inbox := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_DONE, drop)
	inbox.lacks(t, "an inbox whose dropped message's slot is gone", 0)
	inbox.lacksDropped(t, "an inbox whose dropped message's slot is gone", 1)

	writer.world.slots = dropped
	lost := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_DONE, drop)
	result, err := lost.mirror.Sync(t.Context())
	if err != nil || result.MissingCount == 0 {
		t.Errorf("an inbox whose kept message's slot is gone: %+v, %v", result, err)
	}
}

// A withheld entry is explained by no drop whose signed list is not the history held: every one is named missing.
func TestFullMirrorTakesNoWithheldEntryOnAFalseList(t *testing.T) {
	device := newEvsTestDropDevice(t, true, func(values [][]byte) [][]byte { return values[1:] })
	device.writer.world.elides(t, "notes/plan.md", device.writer.newest("notes/plan.md"))
	device.lacks(t, "a drop with a short list", 4)
	if _, ref := device.covers(t, device.writer.world); ref.MirroredVersion != 0 || ref.DroppedLackingVersion != 0 {
		t.Errorf("a drop with a short list: %+v", ref)
	}
}

// A drop that lands while the first sync runs is met by it: the head is read again before a withheld entry is named
// missing.
func TestFullMirrorMeetsADropThatLandsDuringItsSync(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"notes.md": "notes " + version})
	}
	device := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_DONE)
	landed := false
	device.serve(func(answer http.ResponseWriter, request *http.Request) {
		if !landed && strings.HasSuffix(request.URL.Path, "/log") {
			landed = true
			drop := writer.drop(t, server, "notes.md", true)
			writer.world.elides(t, "notes.md", writer.newest("notes.md"))
			device.report(writer.dropStatus(drop, protocol.EvsDropState_EVS_DROP_DONE))
		}
		device.server.ServeHTTP(answer, request)
	})
	device.lacks(t, "a sync that a drop landed in", 0)
	device.serve(nil)
	if !landed {
		t.Fatal("the sync read no log")
	}
	device.lacksDropped(t, "a sync that a drop landed in", 1)
}

// Of a push in parts, only the parts that hold a withheld entry are left out where no drop explains it, and one that a
// drop explains is kept as evs sent it.
func TestFullMirrorTakesWithheldEntriesOfAPushInParts(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	contents := map[string]string{}
	for _, label := range []string{"a", "b"} {
		for i := range 40 {
			contents[label+string(rune('a'+i/20))+string(rune('a'+i%20))] = string(evsTestDropContent(label + string(rune(i)))[:15*1024])
		}
	}
	writer.writeBeside(t, 0, contents)
	writer.writeBeside(t, 0, map[string]string{"aaa": "aaa 2"})
	drop := writer.drop(t, server, "aaa", true)
	push := writer.world.commits[0].built.Statement.Push
	pushId, err := IdFromBytes(push.GetPushId())
	if err != nil || push.GetPartCount() < 2 {
		t.Fatalf("a push in %d parts, %v", push.GetPartCount(), err)
	}
	heldParts := func(device *evsTestDropDevice) int {
		count := 0
		for part := uint32(1); part <= push.GetPartCount(); part += 1 {
			if testDropHeld(t, device.mirror.Store(), EvsMirrorRecordKey(pushId, part)) {
				count += 1
			}
		}
		return count
	}
	device := writer.dropDevice(t, server, protocol.EvsDropState_EVS_DROP_DONE, drop)
	writer.world.elides(t, "baa", writer.newest("baa")+1)
	device.lacks(t, "an entry withheld for no drop", 1)
	if count := heldParts(device); count != int(push.GetPartCount())-1 {
		t.Errorf("%d parts of %d held beside a withheld entry's", count, push.GetPartCount())
	}
	writer.world.elides(t, "baa", 0)
	writer.world.elides(t, "aaa", writer.newest("aaa"))
	device.lacks(t, "an entry withheld for its drop", 0)
	if count := heldParts(device); count != int(push.GetPartCount()) {
		t.Errorf("%d parts of %d held", count, push.GetPartCount())
	}
	device.lacksDropped(t, "an entry withheld for its drop", 1)
}

// A drop applied beside another's withheld entries, whose names nothing here knows, waits for no proof about them, though
// evs never ends the other one: it takes the copies of what evs deleted, and leaves the one object evs still serves, which
// a withheld version may name. The other drop is counted as waiting for as long as it does, where `ur status` says so.
func TestDropBesideEntriesOfAnotherDropWaitsForNoProof(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	writer, server := device.writer, device.server
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"small.md": "small " + version})
	}
	other := writer.drop(t, server, "small.md", true)
	writer.world.elides(t, "small.md", writer.newest("small.md"))
	for _, id := range device.listedOnly[1:] {
		device.deletes(id)
	}
	device.mirrorsBefore(t)
	device.report(device.status, writer.dropStatus(other, protocol.EvsDropState_EVS_DROP_EXECUTING))
	device.sync(t, "the sync that applies the one drop", 1)
	device.holds(t, "the sync that applies the one drop", 1)
	if !testDropHeld(t, device.copies.store, EvsMirrorSegmentKey(device.listedOnly[0])) {
		t.Error("the object evs still serves went")
	}
	for _, what := range []string{"the next sync", "the one after"} {
		device.sync(t, what, 0)
		coverage, _ := device.covers(t, writer.world)
		if lines := coverage.dropLines(); coverage.WaitingDropCount != 1 || len(lines) != 2 || !strings.Contains(lines[0], "1 past their window, their content still held here") {
			t.Errorf("%s: %d drops waiting, %q", what, coverage.WaitingDropCount, lines)
		}
	}
	device.report(device.status, writer.dropStatus(other, protocol.EvsDropState_EVS_DROP_DONE))
	device.sync(t, "the other one ended", 1)
}

// A drop beside another's withheld entries takes nothing at a sync evs does not answer what it still serves, and is
// tried again at the next.
func TestDropBesideWithheldEntriesNeedsEvssAnswer(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	writer := device.writer
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"small.md": "small " + version})
	}
	writer.drop(t, device.server, "small.md", true)
	writer.world.elides(t, "small.md", writer.newest("small.md"))
	device.mirrorsBefore(t)
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	device.serve(func(answer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/read") {
			http.Error(answer, "", http.StatusForbidden)
			return
		}
		device.server.ServeHTTP(answer, request)
	})
	device.sync(t, "a sync evs answers no read of", 0)
	device.holds(t, "a sync evs answers no read of", 4)
	device.serve(nil)
	device.sync(t, "the next sync", 1)
	device.holds(t, "the next sync", 0)
}
