//go:build !sidecar_http && !ios_extension && !js

// An executed DROP on the device it reaches (§11.7's rule and states rows, §11.11's Drops; D-CORE-19, FI-27, FS-89),
// through the composition an app's member replica and ur daemon build: a host enrolled as the device and its EvsClient
// bound to it. A DROP deletes a person's copies, so each test but the first says what it must leave.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	status *protocol.EvsDropStatus
	// the segments listed versions alone name, and those another version names
	listedOnly [][]byte
	live       [][]byte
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
	pushed, err := writer.repo.dropPush(ctx, EvsMainRefName, batch, now)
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
	device.host.sidecar.BindEvsFormat2(reader.client)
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

// Holds the mirror to how many of the segments listed alone it has, and to every live one.
func (self *evsTestDropDevice) holds(t *testing.T, what string, listedCount int) {
	t.Helper()
	held := 0
	for _, id := range self.listedOnly {
		if testDropHeld(t, self.mirror.Store(), EvsMirrorSegmentKey(id)) {
			held += 1
		}
	}
	if held != listedCount {
		t.Errorf("%s: %d of the drop's segments held, want %d", what, held, listedCount)
	}
	for _, id := range self.live {
		if !testDropHeld(t, self.mirror.Store(), EvsMirrorSegmentKey(id)) {
			t.Errorf("%s: a segment another version names went", what)
		}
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

// An owner's drop reaches this device: what its listed versions alone name goes from the mirror, and with it nothing
// that another version of the path, another path, or another repo holding the same object names. A sync after it, and
// one after a restart, delete nothing more and miss nothing.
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
	device.sync(t, "the sync that meets the drop", 1)
	device.holds(t, "after the drop", 0)
	if !testDropHeld(t, other, EvsMirrorSegmentKey(device.listedOnly[0])) {
		t.Error("another repo's copy of the same object went")
	}
	device.sync(t, "the next sync", 0)
	device.open(t)
	device.sync(t, "a sync after a restart", 0)
	device.holds(t, "after a restart", 0)
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Errorf("the hash check after the drop: %+v, %v", check, err)
	}
}

// A drop takes nothing until its window passed by this device's clock and evs, by its own, started it: a clock a year
// fast deletes nothing of a drop its owner can still cancel, and a list evs does not give waits. The device then
// applies it at its next sync, however late.
func TestDropWaitsForItsWindowOnBothClocks(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	pending := proto.Clone(device.status).(*protocol.EvsDropStatus)
	pending.State = protocol.EvsDropState_EVS_DROP_PENDING
	device.sync(t, "a sync inside the window by this device's clock", 0)
	device.holds(t, "inside the window by this device's clock", 4)
	device.report(pending)
	device.host.clock.advance(365 * 24 * time.Hour)
	device.sync(t, "a sync on a clock a year fast", 0)
	device.holds(t, "on a clock a year fast", 4)
	elsewhere := proto.Clone(device.status).(*protocol.EvsDropStatus)
	elsewhere.Version += 1
	device.report(elsewhere)
	device.sync(t, "a sync where evs names another DROP by its id", 0)
	device.holds(t, "where evs names another DROP by its id", 4)
	listed := device.reader.client.http.transport
	device.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/drops") {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		device.server.ServeHTTP(writer, request)
	})})
	device.sync(t, "a sync evs gives no list", 0)
	device.holds(t, "where evs gives no list", 4)
	device.reader.client.http.transport = listed
	device.report(device.status)
	device.sync(t, "the sync after the window", 1)
	device.holds(t, "after the window", 0)
}

// evs lists no drop past 30 days after it ended: a device away longer takes one absent as executed, and not sooner.
func TestDropPastEvssListAppliesOnADeviceLongAway(t *testing.T) {
	device := newEvsTestDropDevice(t, false, nil)
	device.report()
	device.host.clock.advance(8 * 24 * time.Hour)
	device.sync(t, "a day after its window", 0)
	device.holds(t, "a day after its window", 4)
	device.host.clock.advance(30 * 24 * time.Hour)
	device.sync(t, "a month after its window", 1)
	device.holds(t, "a month after its window", 0)
}

// A drop evs reports cancelled or refused takes nothing, then or later, by its id and state alone.
func TestVoidDropTakesNothing(t *testing.T) {
	for _, state := range []protocol.EvsDropState{protocol.EvsDropState_EVS_DROP_CANCELLED, protocol.EvsDropState_EVS_DROP_REFUSED} {
		device := newEvsTestDropDevice(t, false, nil)
		device.report(&protocol.EvsDropStatus{DropId: device.status.GetDropId(), State: state})
		device.host.clock.advance(60 * 24 * time.Hour)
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
	waiting("a drop that applied", 0)
}

// A push validated just before an owner's drop may commit after it, naming a version the drop lists: evs refuses every
// later one (evsservice's TestPushDroppedRefusesAListedReuseSource and TestPushDroppedRefusesASealAfterTheDrop) and keeps
// what this one names. One that commits after a sync listed its heads is not known to that sync, whose drop takes the
// segment; the next sync reads it again from evs, and no later one takes it. A device that syncs with the push listed
// never takes it.
func TestDropKeepsWhatAPushThatCrossedItNames(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	later := device.second(t)
	world := device.writer.world
	crossed := &protocol.EvsEntryVersion{}
	world.stateLock.Lock()
	err := proto.Unmarshal(world.paths["notes/plan.md"].versions[2].entryBytes, crossed)
	world.stateLock.Unlock()
	if err != nil || len(crossed.GetChain()) != 1 {
		t.Fatalf("the listed version: %d records, %v", len(crossed.GetChain()), err)
	}
	named := EvsMirrorSegmentKey(crossed.GetChain()[0].GetId())
	pushed := false
	device.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/drops") && !pushed {
			pushed = true
			world.push(&evsTestChange{path: "notes/copy.md", content: evsTestDropContent("plan 2"), segment: true, format2: func(entry *protocol.EvsEntryVersion) {
				entry.Chain, entry.SealedFields, entry.PaddedSize = crossed.GetChain(), crossed.GetSealedFields(), crossed.GetPaddedSize()
			}})
		}
		device.server.ServeHTTP(writer, request)
	})})
	device.sync(t, "the sync the push crossed", 1)
	if !pushed || testDropHeld(t, device.mirror.Store(), named) {
		t.Fatalf("the push crossed: %t, and its segment stayed", pushed)
	}
	for _, what := range []string{"the next sync", "the one after it"} {
		device.sync(t, what, 0)
		device.holds(t, what, 1)
		if !testDropHeld(t, device.mirror.Store(), named) {
			t.Errorf("%s: the segment the push names is not held", what)
		}
	}
	if check, err := device.mirror.Check(t.Context()); err != nil || 0 < len(check.Failures) {
		t.Errorf("the hash check: %+v, %v", check, err)
	}
	later.sync(t, "a device that lists the push", 1)
	later.holds(t, "a device that lists the push", 1)
	if !testDropHeld(t, later.mirror.Store(), named) {
		t.Error("a device that lists the push took the segment it names")
	}
}

// A drop stopped part way, its process killed before the sync kept anything, is finished by the next sync.
func TestDropStoppedPartWayIsFinishedByTheNextSync(t *testing.T) {
	device := newEvsTestDropDevice(t, true, nil)
	stopped := errors.New("stopped part way")
	device.reader.client.SetDropApplier(func(ctx context.Context, drop *SidecarExecutedDrop) error {
		if err := drop.Mirror.Remove(EvsMirrorSegmentKey(device.listedOnly[0])); err != nil {
			t.Error(err)
		}
		return stopped
	})
	device.sync(t, "the sync that stops", 0)
	device.holds(t, "stopped part way", 3)
	device.reader.client.SetDropApplier(nil)
	device.host.sidecar.BindEvsFormat2(device.reader.client)
	device.open(t)
	device.sync(t, "the sync after it", 1)
	device.holds(t, "finished", 0)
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
	another.sidecar.BindEvsFormat2(client)
	device.sync(t, "bound to another device's host", 0)
	device.holds(t, "bound to another device's host", 4)
	own := newSearchTestSidecar(t, nil)
	own.sidecar.identity, own.clock.current = device.host.sidecar.identity, device.host.clock.Now()
	ctx, cancel := context.WithCancel(t.Context())
	own.sidecar.ctx = ctx
	own.sidecar.BindEvsFormat2(client)
	cancel()
	device.sync(t, "on a closed host", 0)
	device.holds(t, "on a closed host", 4)
	client.SetDropApplier(nil)
	device.host.sidecar.BindEvsFormat2(client)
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
		if err := replica.Evs().ApplyExecutedDrop(t.Context(), nil); !errors.Is(err, ErrSidecarDropArgs) {
			t.Errorf("a drop the app's evs client reads: %v", err)
		}
	})
}
