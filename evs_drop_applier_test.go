//go:build !sidecar_http && !ios_extension && !js

// An executed DROP on the device it reaches (§11.7's rule and states rows, §11.11's Drops; D-CORE-19, FI-27, FS-89),
// through the composition an app's member replica and ur daemon build: a host enrolled as the device and its EvsClient
// bound to it. The device keeps a full mirror, which loses what evs answers is gone there, and copies in a partial one,
// which lose all that the drop alone names. A DROP deletes a person's copies, so each test but the first says what it
// must leave.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device that mirrors a repo, one of whose paths an owner dropped.
type evsTestDropDevice struct {
	writer *evsTestWriter
	server *evsTestDropServer
	host   *searchTestSidecar
	reader *evsTestClient
	mirror *EvsMirror
	copies *evsTestDropCopies
	status *protocol.EvsDropStatus
	// the segments listed versions alone name, and those another version names
	listedOnly [][]byte
	live       [][]byte
	// what the last re-seed sent: the versions that came with a DROP's proof, and the segments by id
	provenVersions []uint64
	sentIds        [][]byte
}

// The device's copies outside its full mirror: a partial mirror, which takes each drop the device applies.
type evsTestDropCopies struct {
	store *EvsMirrorStore
}

func (self *evsTestDropCopies) ApplyExecutedDrop(ctx context.Context, drop *SidecarExecutedDrop) error {
	copied := *drop
	// a copy evs serves again is read again: only the full mirror is held to evs's answer
	copied.Mirror, copied.Served = self.store, nil
	return applyDropToMirror(ctx, &copied, &SidecarDropApplied{})
}

// Content no version's record inlines or writes as a diff, a label's own.
func evsTestDropContent(label string) []byte {
	content := []byte{}
	for sum := sha256.Sum256([]byte(label)); len(content) < 40*1024; sum = sha256.Sum256(sum[:]) {
		content = append(content, sum[:]...)
	}
	return content
}

// The world: "notes/plan.md" written four times beside "notes/kept.md" written twice and dropped, in its week's window
// unless now, relisted by a modified client where relist is set. bind makes the device's client the host's, as both
// production compositions do.
func newEvsTestDropDevice(t *testing.T, now bool, relist func(values [][]byte) [][]byte) *evsTestDropDevice {
	t.Helper()
	ctx := t.Context()
	writer, server, _ := newEvsTestDropPusher(t)
	for version := 1; version <= 4; version += 1 {
		if _, err := writer.write(t, "notes/plan.md", evsTestDropContent(fmt.Sprintf("plan %d", version))); err != nil {
			t.Fatal(err)
		}
		if version <= 2 {
			if _, err := writer.write(t, "notes/kept.md", evsTestDropContent(fmt.Sprintf("kept %d", version))); err != nil {
				t.Fatal(err)
			}
		}
	}
	server.expectPath(t, "notes/plan.md")
	preview, err := writer.repo.DropHistoryPreview(ctx, &EvsDropPreviewArgs{Paths: []string{"notes/plan.md"}})
	if err != nil {
		t.Fatal(err)
	}
	batch := preview.Batches[0]
	if relist != nil {
		lineage := batch.Lineages[0]
		values, err := lineage.Listed.Values()
		if err != nil {
			t.Fatal(err)
		}
		values = relist(values)
		if err := lineage.Relist(values); err != nil {
			t.Fatal(err)
		}
		if _, err := EvsBuildDropLists([]*protocol.EvsDropPath{lineage.DropPath}, [][][]byte{values}); err != nil {
			t.Fatal(err)
		}
	}
	pushed, err := writer.repo.dropPush(ctx, EvsMainRefName, batch, &EvsDropHistoryArgs{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	device := &evsTestDropDevice{writer: writer, server: server, status: &protocol.EvsDropStatus{
		DropId: pushed.DropId.Bytes(), RefId: writer.world.refId.Bytes(), PushId: pushed.PushId.Bytes(), Version: pushed.Version,
		NotBeforeMs: pushed.NotBefore.UnixMilli(), State: protocol.EvsDropState_EVS_DROP_DONE,
	}}
	device.report(device.status)
	device.names(t)
	device.enroll(t, "drop device")
	return device
}

// Makes the device's host and its client, bound as both production compositions bind them, and its empty mirror.
func (self *evsTestDropDevice) enroll(t *testing.T, label string) {
	t.Helper()
	device, writer, server := self, self.writer, self.server
	device.host = newSearchTestSidecar(t, nil)
	reader := writer.world.reader(t, evsTestId(label))
	identity := reader.client.args.Identity()
	identity.IdentityPublicKey = evsTestBytes("the device's identity key", 32)
	device.host.sidecar.identity = identity
	device.host.clock.current = reader.clock.Now()
	reader.client.clock, reader.client.args.Clock = device.host.clock, device.host.clock
	reader.client.args.Gkm = writer.gkm
	reader.client.args.Transport = &evsTestTransport{handler: server}
	reader.client.http.transport = wrapSidecarApiTransport(reader.client.args.Transport)
	device.reader = reader
	device.host.sidecar.BindEvs(reader.client)
	device.copies = &evsTestDropCopies{store: evsTestMirror(t, newEvsTestStore(t), writer.world.repoId)}
	for _, id := range append(slices.Clone(device.listedOnly), device.live...) {
		writer.world.stateLock.Lock()
		body := bytes.Clone(writer.world.segments[string(id)])
		writer.world.stateLock.Unlock()
		if err := device.copies.store.Put(EvsMirrorSegmentKey(id), bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := device.host.sidecar.AddDropHolder(device.copies); err != nil {
		t.Fatal(err)
	}
	device.open(t)
}

// Another device of the same person, which holds nothing yet.
func (self *evsTestDropDevice) second(t *testing.T) *evsTestDropDevice {
	t.Helper()
	second := &evsTestDropDevice{writer: self.writer, server: self.server, status: self.status, listedOnly: self.listedOnly, live: self.live}
	second.enroll(t, "the person's second drop device")
	second.host.clock.current = self.host.clock.Now()
	return second
}

// Sets evs's drop table.
func (self *evsTestDropDevice) report(statuses ...*protocol.EvsDropStatus) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.drops = statuses
}

// Sets evs's clock as its drop list gives it.
func (self *evsTestDropDevice) clock(at time.Time) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.dropsAt = at
}

// Deletes a segment from evs, as a drop's job does.
func (self *evsTestDropDevice) deletes(id []byte) {
	world := self.writer.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	if world.collectedIds == nil {
		world.collectedIds = map[string]bool{}
	}
	world.collectedIds[string(id)] = true
}

// The mirror opened from what its store holds, as after a restart.
func (self *evsTestDropDevice) open(t *testing.T) {
	t.Helper()
	mirror, err := NewEvsMirror(self.reader.client, self.writer.world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.mirror = mirror
}

// Parts the segments the drop lists alone from the ones a version it does not list names.
func (self *evsTestDropDevice) names(t *testing.T) {
	t.Helper()
	world := self.writer.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	listed, live := map[string]bool{}, map[string]bool{}
	for path, state := range world.paths {
		for version, held := range state.versions {
			entry := &protocol.EvsEntryVersion{}
			if held.entryBytes == nil {
				continue
			}
			if err := proto.Unmarshal(held.entryBytes, entry); err != nil {
				t.Fatal(err)
			}
			for _, locator := range entry.GetChain() {
				if path == "notes/plan.md" && version <= 4 {
					listed[string(locator.GetId())] = true
				} else {
					live[string(locator.GetId())] = true
				}
			}
		}
	}
	for id := range listed {
		if !live[id] {
			self.listedOnly = append(self.listedOnly, []byte(id))
		}
	}
	for id := range live {
		self.live = append(self.live, []byte(id))
	}
	if len(self.listedOnly) != 4 || len(self.live) < 3 {
		t.Fatalf("%d segments listed alone, %d live", len(self.listedOnly), len(self.live))
	}
}

// Syncs, and holds the result to the drops it applied.
func (self *evsTestDropDevice) sync(t *testing.T, what string, dropCount int) {
	t.Helper()
	result, err := self.mirror.Sync(t.Context())
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if result.DropCount != dropCount || result.MissingCount != 0 {
		t.Fatalf("%s: %+v", what, result)
	}
}

// Syncs a mirror that meets the drop, of which it could not ask before it listed the heads, so it takes nothing yet.
func (self *evsTestDropDevice) meets(t *testing.T) {
	t.Helper()
	self.sync(t, "the sync that meets the drop", 0)
	self.holds(t, "the sync that meets the drop", 4)
}

// Answers the device's requests by handle from now on, or by the server alone again where it is nil.
func (self *evsTestDropDevice) serve(handle http.HandlerFunc) {
	handler := http.Handler(self.server)
	if handle != nil {
		handler = handle
	}
	self.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: handler})
}

// Holds the device's copies to how many of the segments listed alone they have, and to every live one, and its full
// mirror, synced before, to every live one and each listed one evs still serves.
func (self *evsTestDropDevice) holds(t *testing.T, what string, listedCount int) {
	t.Helper()
	held := 0
	for _, id := range self.listedOnly {
		if testDropHeld(t, self.copies.store, EvsMirrorSegmentKey(id)) {
			held += 1
		}
		if self.isServed(id) && !testDropHeld(t, self.mirror.Store(), EvsMirrorSegmentKey(id)) {
			t.Errorf("%s: the full mirror lost a segment evs still serves", what)
		}
	}
	if held != listedCount {
		t.Errorf("%s: copies of %d of the drop's segments held, want %d", what, held, listedCount)
	}
	for _, id := range self.live {
		if !testDropHeld(t, self.copies.store, EvsMirrorSegmentKey(id)) || !testDropHeld(t, self.mirror.Store(), EvsMirrorSegmentKey(id)) {
			t.Errorf("%s: a segment another version names went", what)
		}
	}
}

// Whether evs still serves the segment.
func (self *evsTestDropDevice) isServed(id []byte) bool {
	world := self.writer.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	return !world.collectedIds[string(id)]
}

// Holds the full mirror to how many of the segments listed alone it has.
func (self *evsTestDropDevice) mirrorHolds(t *testing.T, what string, listedCount int) {
	t.Helper()
	held := 0
	for _, id := range self.listedOnly {
		if testDropHeld(t, self.mirror.Store(), EvsMirrorSegmentKey(id)) {
			held += 1
		}
	}
	if held != listedCount {
		t.Errorf("%s: the full mirror holds %d of the drop's segments, want %d", what, held, listedCount)
	}
}

// The states history_drop raised.
func (self *evsTestDropDevice) states() []SidecarDropState {
	states := []SidecarDropState{}
	for _, event := range self.reader.eventsOf(SidecarEventHistoryDrop) {
		states = append(states, event.DropState)
	}
	return states
}

// An owner's drop reaches this device: what its listed versions alone name goes from its copies, and with it nothing
// that another version of the path, another path, or another repo holding the same object names. Its full mirror loses
// the same, once evs has deleted it. A sync after it, and one after a restart, delete nothing more and miss nothing.
func TestExecutedDropDeletesItsContentFromTheDevice(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	other, err := device.reader.client.Mirror(evsTestId("another repo of the network"))
	if err != nil {
		t.Fatal(err)
	}
	device.writer.world.stateLock.Lock()
	same := bytes.Clone(device.writer.world.segments[string(device.listedOnly[0])])
	device.writer.world.stateLock.Unlock()
	if err := other.Put(EvsMirrorSegmentKey(device.listedOnly[0]), bytes.NewReader(same)); err != nil {
		t.Fatal(err)
	}
	device.meets(t)
	device.mirrorHolds(t, "before the drop", 4)
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	device.sync(t, "the sync that applies the drop", 1)
	device.holds(t, "after the drop", 0)
	device.mirrorHolds(t, "after the drop", 0)
	if !testDropHeld(t, other, EvsMirrorSegmentKey(device.listedOnly[0])) {
		t.Error("another repo's copy of the same object went")
	}
	device.sync(t, "the next sync", 0)
	device.open(t)
	device.sync(t, "a sync after a restart", 0)
	device.holds(t, "after a restart", 0)
	device.mirrorHolds(t, "after a restart", 0)
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Errorf("the hash check after the drop: %+v, %v", check, err)
	}
}

// A drop takes nothing until its window passed by this device's clock, before which evs is asked nothing, and evs, by its
// own, is done with it: a clock a year fast deletes nothing of a drop its owner can still cancel, and a list evs does
// not give waits. The device then applies it at its next sync, however late.
func TestDropWaitsForItsWindowOnBothClocks(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	pending := proto.Clone(device.status).(*protocol.EvsDropStatus)
	pending.State = protocol.EvsDropState_EVS_DROP_PENDING
	asked := 0
	device.serve(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/drops") {
			asked += 1
		}
		device.server.ServeHTTP(writer, request)
	})
	for range 2 {
		device.sync(t, "a sync inside the window by this device's clock", 0)
		device.holds(t, "inside the window by this device's clock", 4)
	}
	if asked != 0 {
		t.Errorf("a drop inside its window was asked of %d times", asked)
	}
	device.serve(nil)
	device.report(pending)
	device.host.clock.advance(365 * 24 * time.Hour)
	device.sync(t, "a sync on a clock a year fast", 0)
	device.holds(t, "on a clock a year fast", 4)
	elsewhere := proto.Clone(device.status).(*protocol.EvsDropStatus)
	elsewhere.Version += 1
	device.report(elsewhere)
	device.sync(t, "a sync where evs names another DROP by its id", 0)
	device.holds(t, "where evs names another DROP by its id", 4)
	device.report(device.status)
	device.serve(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/drops") {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		device.server.ServeHTTP(writer, request)
	})
	device.sync(t, "a sync evs gives no list", 0)
	device.holds(t, "where evs gives no list", 4)
	device.serve(nil)
	device.sync(t, "the sync after the window", 1)
	device.holds(t, "after the window", 0)
}

// evs lists no drop past 30 days after it ended: a device away longer takes one absent as done, and not sooner, by
// evs's clock and never its own, which may run fast, and not while evs serves any of its content, as it does of a drop
// it lost before its job ran.
func TestDropPastEvssListAppliesOnADeviceLongAway(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.report()
	device.sync(t, "in its window", 0)
	windowEnd := evsTime(device.status.GetNotBeforeMs())
	device.host.clock.advance(365 * 24 * time.Hour)
	for what, at := range map[string]time.Time{
		"where evs gives no clock":                       {},
		"a day after its window, on a clock a year fast": windowEnd.Add(24 * time.Hour),
		"just under a month after its window":            windowEnd.Add(device.mirror.settings.DropUnlistedAge - time.Minute),
	} {
		device.clock(at)
		device.sync(t, what, 0)
		device.holds(t, what, 4)
	}
	device.clock(windowEnd.Add(device.mirror.settings.DropUnlistedAge + time.Minute))
	for i, id := range device.listedOnly {
		what := fmt.Sprintf("a month after its window, evs serving %d of its segments", len(device.listedOnly)-i)
		device.sync(t, what, 0)
		device.holds(t, what, 4)
		device.deletes(id)
	}
	device.sync(t, "a month after its window, its content gone from evs", 1)
	device.holds(t, "a month after its window, its content gone from evs", 0)
}

// A drop evs does not list and whose content evs has not is still no drop evs ended, until a month after its window by
// evs's own clock: its entry may be lost, and what it lists gone otherwise. This device's clock, a year on, says nothing.
func TestDropPastEvssListIsHeldToEvssClock(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.report()
	device.sync(t, "in its window", 0)
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	windowEnd := evsTime(device.status.GetNotBeforeMs())
	device.host.clock.advance(365 * 24 * time.Hour)
	for what, at := range map[string]time.Time{
		"where evs gives no clock":            {},
		"a day after its window":              windowEnd.Add(24 * time.Hour),
		"just under a month after its window": windowEnd.Add(device.mirror.settings.DropUnlistedAge - time.Minute),
	} {
		device.clock(at)
		device.sync(t, what, 0)
		device.holds(t, what, 4)
	}
	device.clock(windowEnd.Add(device.mirror.settings.DropUnlistedAge + time.Minute))
	device.sync(t, "a month after its window", 1)
	device.holds(t, "a month after its window", 0)
}

// A drop evs reports cancelled or refused takes nothing, then or later, by its id and state alone.
func TestVoidDropTakesNothing(t *testing.T) {
	for _, state := range []protocol.EvsDropState{protocol.EvsDropState_EVS_DROP_CANCELLED, protocol.EvsDropState_EVS_DROP_REFUSED} {
		device := newEvsTestDropDevice(t, false, nil)
		device.sync(t, "before "+state.String(), 0)
		device.report(&protocol.EvsDropStatus{DropId: device.status.GetDropId(), State: state})
		device.host.clock.advance(60 * 24 * time.Hour)
		device.clock(device.host.clock.Now())
		device.sync(t, state.String(), 0)
		device.holds(t, state.String(), 4)
		device.report()
		device.sync(t, "after "+state.String(), 0)
		device.holds(t, "after "+state.String(), 4)
	}
}

// A drop its signer may not sign, whatever evs says of it, takes nothing and is raised invalid.
func TestDropByAnotherThanAnAdminTakesNothing(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	config := device.writer.world.config
	config.stateLock.Lock()
	config.repo.Admins = nil
	config.stateLock.Unlock()
	device.sync(t, "a non-admin's drop", 0)
	device.holds(t, "a non-admin's drop", 4)
	device.sync(t, "the next sync", 0)
	device.holds(t, "the next sync", 4)
	if states := device.states(); len(states) != 1 || states[0] != SidecarDropInvalid {
		t.Errorf("history_drop raised %v", states)
	}
}

// A drop whose signer this device can no longer judge, the state it signed at not kept, takes nothing where the signer
// may not drop now: a read takes it as evs did, a deletion does not. One whose signer may drop now applies, and one
// judged as the mirror took it, whatever is kept later.
func TestDropWaitsWhileItsSignerCannotBeJudged(t *testing.T) {
	judge := func(device *evsTestDropDevice, admin bool, err error) {
		config := device.writer.world.config
		config.stateLock.Lock()
		defer config.stateLock.Unlock()
		config.atErr, config.repo.Admins = err, nil
		if admin {
			config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: device.writer.world.signer.sidecarId.Bytes()}}
		}
	}
	device := newEvsTestDropDevice(t, true, nil)
	judge(device, false, ErrGkmAuthNotRetained)
	device.meets(t)
	device.sync(t, "a signer never judged", 0)
	device.holds(t, "a signer never judged", 4)
	if states := device.states(); len(states) != 0 {
		t.Errorf("history_drop raised %v", states)
	}
	judge(device, true, ErrGkmAuthNotRetained)
	device.sync(t, "a signer who may drop now", 1)
	device.holds(t, "a signer who may drop now", 0)

	device = newEvsTestDropDevice(t, false, nil)
	device.sync(t, "a signer judged in the window", 0)
	device.host.clock.advance(8 * 24 * time.Hour)
	judge(device, false, ErrGkmAuthNotRetained)
	device.open(t)
	device.sync(t, "after the window", 1)
	device.holds(t, "after the window", 0)
}

// A drop whose signed list is not the history this device replayed takes nothing and is raised invalid.
func TestDropWhoseListIsNotItsHistoryTakesNothing(t *testing.T) {
	device := newEvsTestDropDevice(t, true, func(values [][]byte) [][]byte { return values[1:] })
	device.meets(t)
	device.sync(t, "a drop with a short list", 0)
	device.holds(t, "a drop with a short list", 4)
	if states := device.states(); len(states) != 1 || states[0] != SidecarDropInvalid {
		t.Errorf("history_drop raised %v", states)
	}
}

// A mirror that lacks a version cannot say what it names, so a drop waits, and applies once the mirror is whole.
func TestDropWaitsWhileTheMirrorLacksAVersion(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.sync(t, "a whole mirror", 0)
	device.host.clock.advance(8 * 24 * time.Hour)
	world := device.writer.world
	world.stateLock.Lock()
	pushId := Id(world.commits[1].parsed.Push.GetPushId())
	record, _ := world.pushRecordWithLock(pushId[:], 2, 0)
	world.stateLock.Unlock()
	key := EvsMirrorRecordKey(pushId, 0)
	body := evsTestMirrorBytes(t, device.mirror.Store(), key)
	if len(record) == 0 || len(body) == 0 {
		t.Fatal("the push has no record")
	}
	if err := device.mirror.Store().Remove(key); err != nil {
		t.Fatal(err)
	}
	waiting := func(what string, count int) {
		t.Helper()
		coverage, err := device.mirror.Coverage(t.Context())
		if err != nil || coverage.WaitingDropCount != count {
			t.Errorf("%s: %+v, %v", what, coverage, err)
		}
	}
	device.sync(t, "a mirror lacking another path's record", 0)
	device.holds(t, "a mirror lacking another path's record", 4)
	waiting("a drop that waits", 1)
	if err := device.mirror.Store().Put(key, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	device.sync(t, "the mirror whole again", 1)
	device.holds(t, "the mirror whole again", 0)
	waiting("a drop applied", 0)
}

// Another ref names what the drop lists. A mirror that lacks a record of that ref cannot know it, so the drop waits;
// whole again, it keeps what the ref names.
func TestDropWaitsWhileTheMirrorLacksAnotherRefsVersion(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	branch := device.writer.world.otherRef([]byte("a branch"))
	named := device.cross(t, branch)
	device.meets(t)
	branch.stateLock.Lock()
	pushId := Id(branch.commits[0].parsed.Push.GetPushId())
	branch.stateLock.Unlock()
	key := EvsMirrorRecordKey(pushId, 0)
	body := evsTestMirrorBytes(t, device.mirror.Store(), key)
	if err := device.mirror.Store().Remove(key); err != nil {
		t.Fatal(err)
	}
	device.sync(t, "a mirror lacking another ref's record", 0)
	device.holds(t, "a mirror lacking another ref's record", 4)
	if err := device.mirror.Store().Put(key, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	device.sync(t, "the mirror whole again", 1)
	device.keeps(t, "the mirror whole again", named)
}

// A ref the mirror holds and evs lists no more still keeps what it names.
func TestDropKeepsWhatARefEvsListsNoMoreNames(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	world := device.writer.world
	branch := world.otherRef([]byte("a branch"))
	named := device.cross(t, branch)
	device.meets(t)
	world.stateLock.Lock()
	delete(world.others, branch.refId)
	world.stateLock.Unlock()
	device.sync(t, "evs done, the branch listed no more", 1)
	device.keeps(t, "evs done, the branch listed no more", named)
}

// A list of refs that comes back short shows no ref to be missing. Another ref, which the mirror has never held, names
// what the drop lists: wherever the list is cut, and where it does not come at all, the drop waits, and the whole list
// has the mirror take the ref first and keep what it names.
func TestDropWaitsForTheWholeListOfRefs(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	device.meets(t)
	named := device.cross(t, device.writer.world.otherRef([]byte("a branch")))
	listLength, refCount := 0, 0
	length, parsedCount := -1, 0
	device.serve(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") {
			device.server.ServeHTTP(writer, request)
			return
		}
		answer := httptest.NewRecorder()
		device.server.ServeHTTP(answer, request)
		reply := &protocol.EvsRefsReply{}
		if err := proto.Unmarshal(answer.Body.Bytes(), reply); err != nil {
			t.Error(err)
		}
		// evs's own fields, which this server leaves out
		reply.Format, reply.PushSequence = 2, 7
		list, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
		}
		listLength, refCount = len(list), len(reply.GetRefs())
		if length < 0 {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Write(list[:length])
	})
	if _, err := device.mirror.Sync(t.Context()); err == nil {
		t.Fatal("a sync with no list of refs succeeded")
	}
	device.holds(t, "no list of refs", 4)
	for length = range listLength {
		result, err := device.mirror.Sync(t.Context())
		if err == nil {
			parsedCount += 1
			if result.DropCount != 0 {
				t.Fatalf("a list of refs cut at byte %d applied the drop", length)
			}
		}
		device.holds(t, fmt.Sprintf("a list of refs cut at byte %d", length), 4)
	}
	// cut before its first field, and after each but `all`
	if refCount != 2 || parsedCount != 3+refCount {
		t.Errorf("%d cut lists of %d refs parsed", parsedCount, refCount)
	}
	device.serve(nil)
	device.sync(t, "the whole list of refs", 1)
	device.keeps(t, "the whole list of refs", named)
}

// A ref this device has read and its mirror never held may name what the drop lists. While evs lists it not, though it
// calls its list whole, the drop waits.
func TestDropWaitsForARefTheDeviceKnowsAndEvsDoesNotList(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	world := device.writer.world
	device.meets(t)
	branch := world.otherRef([]byte("a branch"))
	named := device.cross(t, branch)
	version, chain := branch.head()
	if err := device.reader.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: branch.refId, Version: version, Chain: chain}); err != nil {
		t.Fatal(err)
	}
	list := func(listed bool) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		if listed {
			world.others[branch.refId] = branch
		} else {
			delete(world.others, branch.refId)
		}
	}
	says := func(what string, unlisted bool) {
		t.Helper()
		coverage, _ := device.covers(t, world)
		line := strings.Join(coverage.dropLines(), "\n")
		if slices.Contains(coverage.UnlistedRefIds, branch.refId) != unlisted || strings.Contains(line, "for good unless evs lists ref "+branch.refId.String()) != unlisted {
			t.Errorf("%s: %v, %q", what, coverage.UnlistedRefIds, line)
		}
	}
	list(false)
	device.sync(t, "a pinned branch evs does not list", 0)
	device.holds(t, "a pinned branch evs does not list", 4)
	says("a pinned branch evs does not list", true)
	list(true)
	device.sync(t, "the branch listed", 1)
	device.keeps(t, "the branch listed", named)
	says("the branch listed", false)
}

// Every state and phase evs may report of a drop but done takes nothing: until then its job may still refuse or cancel
// it, or a push that crossed it may land, and observe mode ends short of it. Nor does one this build does not know.
func TestDropWaitsUntilEvsReportsItDone(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	device.meets(t)
	reported := func(state protocol.EvsDropState, phase protocol.EvsDropPhase) {
		t.Helper()
		status := proto.Clone(device.status).(*protocol.EvsDropStatus)
		status.State, status.Phase = state, phase
		device.report(status)
		device.host.clock.advance(2 * 24 * time.Hour)
		what := fmt.Sprintf("a drop evs reports %s in phase %s", state, phase)
		device.sync(t, what, 0)
		device.holds(t, what, 4)
	}
	unknown := int32(len(protocol.EvsDropPhase_name))
	for phase := range unknown + 1 {
		reported(protocol.EvsDropState_EVS_DROP_EXECUTING, protocol.EvsDropPhase(phase))
	}
	for _, state := range []protocol.EvsDropState{
		protocol.EvsDropState_EVS_DROP_STATE_UNSPECIFIED, protocol.EvsDropState_EVS_DROP_PENDING,
		protocol.EvsDropState_EVS_DROP_OBSERVED, protocol.EvsDropState(len(protocol.EvsDropState_name)),
	} {
		reported(state, protocol.EvsDropPhase_EVS_DROP_PHASE_UNSPECIFIED)
	}
	device.report(device.status)
	device.sync(t, "a drop evs reports done", 1)
	device.holds(t, "a drop evs reports done", 0)
}

// Lands a push to world's ref that names the segment of a version the drop lists, as one evs validated before the drop
// may after it, and returns the segment's key. evs refuses every later one (evsservice's TestPushDroppedRefusesAListedReuseSource and
// TestPushDroppedRefusesASealAfterTheDrop) and keeps what this one names.
func (self *evsTestDropDevice) cross(t *testing.T, world *evsTestWorld) EvsMirrorKey {
	t.Helper()
	main := self.writer.world
	crossed := &protocol.EvsEntryVersion{}
	main.stateLock.Lock()
	err := proto.Unmarshal(main.paths["notes/plan.md"].versions[2].entryBytes, crossed)
	main.stateLock.Unlock()
	if err != nil || len(crossed.GetChain()) != 1 {
		t.Fatalf("the listed version: %d records, %v", len(crossed.GetChain()), err)
	}
	world.push(&evsTestChange{path: "notes/copy.md", content: evsTestDropContent("plan 2"), segment: true, format2: func(entry *protocol.EvsEntryVersion) {
		entry.Chain, entry.SealedFields, entry.PaddedSize = crossed.GetChain(), crossed.GetSealedFields(), crossed.GetPaddedSize()
	}})
	return EvsMirrorSegmentKey(crossed.GetChain()[0].GetId())
}

// Holds the device's copies to the crossed push's segment alone of those the drop lists.
func (self *evsTestDropDevice) keeps(t *testing.T, what string, named EvsMirrorKey) {
	t.Helper()
	self.holds(t, what, 1)
	if !testDropHeld(t, self.copies.store, named) {
		t.Errorf("%s: the segment the crossing push names went", what)
	}
}

// A push that crossed the drop, its writer paused since evs validated it, lands a day later, while evs's job waits for
// its horizon: the drop waits as long, and then keeps what the push names, also on a device that meets both at once.
func TestDropKeepsWhatAPushThatCrossedItNames(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	later := device.second(t)
	waiting := proto.Clone(device.status).(*protocol.EvsDropStatus)
	waiting.State, waiting.Phase = protocol.EvsDropState_EVS_DROP_EXECUTING, protocol.EvsDropPhase_EVS_DROP_HORIZON
	device.report(waiting)
	device.meets(t)
	for range 24 {
		device.host.clock.advance(time.Hour)
		device.sync(t, "a sync while evs waits for its horizon", 0)
	}
	device.holds(t, "while evs waits for its horizon", 4)
	named := device.cross(t, device.writer.world)
	device.report(device.status)
	device.sync(t, "a sync once evs is done", 1)
	device.keeps(t, "a device the push crossed", named)
	later.host.clock.current = device.host.clock.Now()
	later.meets(t)
	later.sync(t, "a device that met both at once", 1)
	later.keeps(t, "a device that met both at once", named)
}

// evs's word on a drop is of use only to heads listed after it: where the push lands and evs is done once the sync has
// listed the heads, that sync deletes nothing, and the next finds both.
func TestDropIsAskedOfBeforeTheHeadsAreListed(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	waiting := proto.Clone(device.status).(*protocol.EvsDropStatus)
	waiting.State, waiting.Phase = protocol.EvsDropState_EVS_DROP_EXECUTING, protocol.EvsDropPhase_EVS_DROP_HORIZON
	device.report(waiting)
	device.meets(t)
	landed, named := false, EvsMirrorKey{}
	device.serve(func(writer http.ResponseWriter, request *http.Request) {
		device.server.ServeHTTP(writer, request)
		if !landed && strings.HasSuffix(request.URL.Path, "/refs") {
			landed, named = true, device.cross(t, device.writer.world)
			device.report(device.status)
		}
	})
	device.sync(t, "a sync that listed the heads before the push", 0)
	device.holds(t, "a sync that listed the heads before the push", 4)
	if !landed {
		t.Fatal("the sync listed no heads")
	}
	device.sync(t, "the next sync", 1)
	device.keeps(t, "the next sync", named)
}

// Heads another store lists say nothing of a drop this one reports done: where the client's store changes between the
// two, the drop waits for a sync one store answers whole.
func TestDropWaitsWhereAnotherStoreListsTheHeads(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	device.meets(t)
	client := device.reader.client
	swapped := false
	device.serve(func(writer http.ResponseWriter, request *http.Request) {
		device.server.ServeHTTP(writer, request)
		if !swapped && strings.HasSuffix(request.URL.Path, "/drops") {
			swapped = true
			if err := client.SetStoreEndpoint(StorageEndpoint{
				Url: client.http.baseUrl, Transport: &evsTestTransport{handler: device.server}, Token: client.http.serviceToken,
			}); err != nil {
				t.Error(err)
			}
		}
	})
	device.sync(t, "a sync two stores answered", 0)
	device.holds(t, "a sync two stores answered", 4)
	if !swapped {
		t.Fatal("the sync asked nothing of its drops")
	}
	device.sync(t, "a sync the second answered", 1)
	device.holds(t, "a sync the second answered", 0)
}

// A drop stopped part way, its process killed before the sync kept anything, is finished by the next sync.
func TestDropStoppedPartWayIsFinishedByTheNextSync(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	device.meets(t)
	stopped := errors.New("stopped part way")
	device.reader.client.SetDropApplier(func(ctx context.Context, drop *SidecarExecutedDrop) error {
		if err := device.copies.store.Remove(EvsMirrorSegmentKey(device.listedOnly[0])); err != nil {
			t.Error(err)
		}
		return stopped
	})
	device.sync(t, "the sync that stops", 0)
	device.holds(t, "stopped part way", 3)
	device.reader.client.SetDropApplier(nil)
	device.host.sidecar.BindEvs(device.reader.client)
	device.open(t)
	device.sync(t, "the sync after it", 1)
	device.holds(t, "finished", 0)
}

// A sync that fails once it took the DROP's version, on a branch it reads after it, keeps the drop for the next one, which
// applies it though it never walks that version again: the full mirror does not keep what its owner dropped.
func TestDropIsAppliedAfterASyncThatFailedPastIt(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	world := device.writer.world
	refKey, err := NewEvsRefKey(evsTestRepoKey(world.repoId, 1))
	if err != nil {
		t.Fatal(err)
	}
	// a branch that a sync reads after the main ref: refs go by id
	branch := (*evsTestWorld)(nil)
	for i := 0; branch == nil; i += 1 {
		name := fmt.Appendf(nil, "a branch %d", i)
		refId, err := EvsRefId(refKey, name)
		if err != nil {
			t.Fatal(err)
		}
		if 0 < refId.Cmp(world.refId) {
			branch = world.otherRef(name)
		}
	}
	// its segment is the push's own, as any push's is: one that no push introduced would be missing for good
	branch.omitVersion = branch.push(&evsTestChange{path: "notes/branch.md", content: evsTestDropContent("on the branch"), segment: true, introduced: true})
	for _, id := range device.listedOnly {
		device.deletes(id)
	}
	// the versions' segments were taken in before the drop's job ran
	world.stateLock.Lock()
	collectedIds := world.collectedIds
	world.collectedIds = nil
	world.stateLock.Unlock()
	if _, err := device.mirror.Sync(t.Context()); err == nil {
		t.Fatal("a sync of a branch with a version left out of its log succeeded")
	}
	world.stateLock.Lock()
	world.collectedIds = collectedIds
	world.stateLock.Unlock()
	headVersion, _ := world.head()
	if held, ok, err := device.mirror.Store().Ref(world.refId); err != nil || !ok || held.Version != headVersion {
		t.Fatalf("the sync that failed took the main ref to %+v, %v, the head at %d", held, err, headVersion)
	}
	device.mirrorHolds(t, "the sync that failed", 4)
	branch.omitVersion = 0
	device.open(t)
	device.sync(t, "the sync after it", 1)
	device.mirrorHolds(t, "the sync after it", 0)
	device.holds(t, "the sync after it", 0)
}

// Each device of a person applies a drop to what it holds itself, when it next syncs: one that was offline when the drop
// ran, and while the other applied it, keeps everything until then and nothing of it after.
func TestDropReachesEachDeviceOfItsPerson(t *testing.T) {
	first := newEvsTestDropDevice(t, false, nil)
	second := first.second(t)
	first.sync(t, "the first device, in the window", 0)
	second.sync(t, "the second device, in the window", 0)
	first.host.clock.advance(8 * 24 * time.Hour)
	first.sync(t, "the first device, after it", 1)
	first.holds(t, "the first device", 0)
	second.holds(t, "the second device, offline", 4)
	second.host.clock.advance(20 * 24 * time.Hour)
	second.open(t)
	second.sync(t, "the second device, back online", 1)
	second.holds(t, "the second device, back online", 0)
	first.sync(t, "the first device again", 0)
	first.holds(t, "the first device again", 0)
}

// A repo the person has left: this device's state no longer says who might drop there, so nothing goes, whatever evs
// answers, and it goes once the repo is theirs again.
func TestDropInARepoThePersonLeftTakesNothing(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.sync(t, "a whole mirror", 0)
	device.host.clock.advance(8 * 24 * time.Hour)
	config := device.writer.world.config
	config.stateLock.Lock()
	repo := config.repo
	config.repo = nil
	config.stateLock.Unlock()
	if result, err := device.mirror.Sync(t.Context()); err == nil && result.DropCount != 0 {
		t.Errorf("a sync of a repo left: %+v", result)
	}
	device.holds(t, "a repo left", 4)
	if states := device.states(); len(states) != 0 {
		t.Errorf("history_drop raised %v", states)
	}
	config.stateLock.Lock()
	config.repo = repo
	config.stateLock.Unlock()
	device.sync(t, "the repo joined again", 1)
	device.holds(t, "the repo joined again", 0)
}

// A drop applies through the host its client is enrolled as and no other: a host of another device, or one that
// closed, takes nothing, and the drop waits for the device's own.
func TestDropAppliesThroughItsOwnHostAlone(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	client := device.reader.client
	client.SetDropApplier(nil)
	another := newSearchTestSidecar(t, nil)
	identity := *device.host.sidecar.identity
	identity.SidecarId = evsTestId("another device")
	another.sidecar.identity = &identity
	another.sidecar.BindEvs(client)
	device.meets(t)
	device.sync(t, "bound to another device's host", 0)
	device.holds(t, "bound to another device's host", 4)
	own := newSearchTestSidecar(t, nil)
	own.sidecar.identity, own.clock.current = device.host.sidecar.identity, device.host.clock.Now()
	ctx, cancel := context.WithCancel(t.Context())
	own.sidecar.ctx = ctx
	own.sidecar.BindEvs(client)
	cancel()
	device.sync(t, "on a closed host", 0)
	device.holds(t, "on a closed host", 4)
	client.SetDropApplier(nil)
	device.host.sidecar.BindEvs(client)
	device.sync(t, "on its own host", 1)
	device.holds(t, "on its own host", 0)
}

// An app's member replica hands what its evs client reads to the app's own Sidecar, whose refusal of a call naming no
// drop shows it was reached: with none bound the client answers that nothing here applies drops.
func TestMemberReplicaAppliesDropsThroughItsDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		instance, enrollment := newTestEnrolledInstance(t)
		anchor := [32]byte{1}
		if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
			t.Fatal(err)
		}
		policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
		local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
		awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
		local.sidecarApi.setTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}))
		replica, err := local.OpenMemberReplica(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer replica.Close()
		if err := replica.evs.ApplyExecutedDrop(t.Context(), nil); !errors.Is(err, ErrSidecarDropArgs) {
			t.Errorf("a drop the app's evs client reads: %v", err)
		}
	})
}
