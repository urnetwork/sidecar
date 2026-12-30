//go:build !sidecar_http && !ios_extension

// A repo's key records and the log they are of (gkm_log.go), as a join leaves them: the device follows another store's
// log and keeps its keychain.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Moves the world to another log of versionCount positions, which retains those from retainedFrom on, and starts every
// client again there with the keychain it had.
func (self *gkmFlowWorld) followOtherLog(versionCount int, retainedFrom uint64) *sidecartest.FakeGkmAuthView {
	self.t.Helper()
	return self.followLogOf("another gkm auth log genesis", versionCount, retainedFrom)
}

// followOtherLog with the log of genesis.
func (self *gkmFlowWorld) followLogOf(genesis string, versionCount int, retainedFrom uint64) *sidecartest.FakeGkmAuthView {
	self.t.Helper()
	self.log = sidecartest.NewFakeGkmAuthLogOf(genesis)
	var view *sidecartest.FakeGkmAuthView
	for range versionCount {
		view = self.state()
	}
	self.log.Retain(retainedFrom)
	for _, flow := range self.flows {
		flow.restart()
	}
	return view
}

// A device hands a repo's key on, rotates past it and writes under it only at a state of the log its records are of,
// however much of its own past that log still retains; it reads by the keys it kept at any.
func TestRepoKeysLeaveOnlyInTheirOwnLog(t *testing.T) {
	for _, c := range []struct {
		name string
		// the log the clients follow then: another one, or the same further on
		other bool
		// its length and the oldest position it retains; the newest generation's pin is position 3
		versionCount int
		retainedFrom uint64
		// whether a flow at the records' own log ran before, which names it
		named bool
		// whether the device knows the log it enrolled in
		enrolled bool
		delivers bool
	}{
		{name: "another log that retains the pin's position", other: true, versionCount: 6, retainedFrom: 1},
		{name: "another log past the pin's position, the records' named", other: true, versionCount: 6, retainedFrom: 5, named: true},
		{name: "another log past the pin's position, the enrolment's known", other: true, versionCount: 6, retainedFrom: 5, enrolled: true},
		{name: "another log before the pin's position, the records' named", other: true, versionCount: 2, retainedFrom: 1, named: true},
		{name: "another log before the pin's position", other: true, versionCount: 2, retainedFrom: 1},
		{name: "its own log", versionCount: 6, retainedFrom: 1, delivers: true},
		{name: "its own log past the pin's position", versionCount: 6, retainedFrom: 5, delivers: true},
		{name: "its own log past the pin's position, named", versionCount: 6, retainedFrom: 5, named: true, enrolled: true, delivers: true},
	} {
		t.Log(c.name)
		func() {
			world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
			world.holdAll()
			a := world.flows[world.a]
			own := world.log.GenesisSha256()
			world.stateFor()
			world.stateFor()
			if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
				t.Fatal(err)
			}
			commitments := [][]byte{}
			for generation := uint64(1); generation <= 2; generation += 1 {
				key, err := a.client.RepoKey(world.ctx, world.repoId, generation)
				if err != nil {
					t.Fatal(err)
				}
				commitments = append(commitments, key.Commitment())
			}
			if pin := world.storedGeneration(world.log.Tip(), 2).Rotate.GetAuth(); pin.GetVersion() != 3 {
				t.Fatalf("the newest generation's pin is position %d", pin.GetVersion())
			}
			if c.enrolled {
				a.enrolledLog = own
			}
			// the rotation named the log; records kept before any flow did so have no name
			if !c.named {
				if err := a.secrets.Delete(hex.EncodeToString(world.repoId.Bytes()) + "/log"); err != nil {
					t.Fatal(err)
				}
			}
			if log, err := a.client.TestRecordsLog(world.repoId); err != nil || (log != nil) != c.named {
				t.Fatalf("the log of the records before: %x %v", log, err)
			}

			agent := world.admit("agent", sidecar.NewId())
			world.grant(false, agent)
			world.flow(agent)
			var view *sidecartest.FakeGkmAuthView
			if c.other {
				view = world.followOtherLog(c.versionCount, c.retainedFrom)
			} else {
				for world.log.Tip().Pin().GetVersion() < uint64(c.versionCount) {
					view = world.stateFor()
				}
				world.log.Retain(c.retainedFrom)
				a.restart()
			}

			err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(agent))
			if err != nil && (c.delivers || !errors.Is(err, sidecar.ErrGkmAuthAhead)) {
				t.Errorf("the late delivery: %v", err)
			}
			if deliveries := world.deliveriesTo(view, 2, agent); (len(deliveries) == 1) != c.delivers || 1 < len(deliveries) {
				t.Errorf("%d late deliveries", len(deliveries))
			}
			if c.delivers {
				if log, err := a.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, own) {
					t.Errorf("the log of the records: %x %v", log, err)
				}
				return
			}

			refused := func(err error) bool {
				return errors.Is(err, sidecar.ErrGkmAuthOffChain) || !c.named && errors.Is(err, sidecar.ErrGkmAuthAhead)
			}
			if _, err := a.client.RotateRepo(world.ctx, world.repoId); !refused(err) {
				t.Errorf("a rotation: %v", err)
			}
			if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !refused(err) {
				t.Errorf("a write: %v", err)
			}
			if count := len(world.store.groupGenerations[world.groupId]); count != 2 {
				t.Errorf("gkm holds %d generations", count)
			}
			// it says so once, unless the state may only lag the records' own log
			wantAlarms := 1
			if !c.named && uint64(c.versionCount) < 3 {
				wantAlarms = 0
			}
			if count := otherLogAlarms(a); count != wantAlarms {
				t.Errorf("%d alarms for records of another log: %+v", count, a.alarms)
			}
			for index, commitment := range commitments {
				key, err := a.client.RepoKey(world.ctx, world.repoId, uint64(index+1))
				if err != nil || !bytes.Equal(key.Commitment(), commitment) {
					t.Errorf("a read under generation %d: %v", index+1, err)
				}
			}
		}()
	}
}

// The new store's log names a repo before the keys come that its own device brings there, and with that store full the
// keys may not come for days. The device uses the repo no more than any other of another log, and raises no alarm about
// its own move. Records that are still of the other log once the move is over are alarmed.
func TestARepoOnItsWayRaisesNoAlarm(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	world.stateFor()
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	a.ownMove = true
	world.followOtherLog(6, 1)
	for _, c := range []struct {
		moving bool
		alarms int
	}{{moving: true, alarms: 0}, {moving: false, alarms: 1}} {
		a.ownMove = c.moving
		for range 2 {
			if _, err := a.client.RotateRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a rotation, on its way %t: %v", c.moving, err)
			}
			if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a write, on its way %t: %v", c.moving, err)
			}
		}
		if count := otherLogAlarms(a); count != c.alarms || len(a.alarms) != count {
			t.Errorf("on its way %t: %d alarms for records of another log: %+v", c.moving, count, a.alarms)
		}
	}
	if count := len(world.store.groupGenerations[world.groupId]); count != 2 {
		t.Errorf("gkm holds %d generations", count)
	}
}

// The alarms a device raised for records of another log than its state's.
func otherLogAlarms(device *gkmFlowDevice) int {
	count := 0
	for _, alarm := range device.alarms {
		if alarm.Kind == sidecar.GkmAlarmRefused && alarm.Reason == sidecar.GkmRefusalLog {
			count += 1
		}
	}
	return count
}

// A world whose first device holds a repo's keys of another log than the one it follows, and those records name their log.
func newGkmComingRepoWorld(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
	t.Helper()
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	device := world.flows[world.a]
	world.stateFor()
	// the rotation names the log of the records
	if _, err := device.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.followOtherLog(6, 5)
	return world, device
}

// A sync of the repo, which is refused, and the alarms of another log's records that stand after it.
func (self *gkmFlowDevice) syncRefused(when string) int {
	self.world.t.Helper()
	if err := self.client.SyncRepo(self.world.ctx, self.world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
		self.world.t.Errorf("a sync %s: %v", when, err)
	}
	return otherLogAlarms(self)
}

// What gkm may answer for a repo that a merge is still bringing: none of it verifies.
var gkmComingRepoAnswers = []struct {
	name   string
	answer func(t *testing.T, world *gkmFlowWorld, device *gkmFlowDevice)
}{
	{name: "no group", answer: func(t *testing.T, world *gkmFlowWorld, device *gkmFlowDevice) {
		delete(world.store.repoForms, world.repoId)
	}},
	{name: "no answer", answer: func(t *testing.T, world *gkmFlowWorld, device *gkmFlowDevice) {
		device.groupApi = &gkmUnplacedApi{gkmFakeApi: device.api, refusal: sidecar.ErrGkmUnavailable}
		device.restart()
	}},
	{name: "a form that only says it carries the keys", answer: func(t *testing.T, world *gkmFlowWorld, device *gkmFlowDevice) {
		forms := world.store.repoForms[world.repoId]
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(forms[len(forms)-1].GetBody(), form); err != nil {
			t.Fatal(err)
		}
		form.Moved = []byte{1}
		body, err := proto.Marshal(form)
		if err != nil {
			t.Fatal(err)
		}
		unsigned := proto.CloneOf(forms[len(forms)-1])
		unsigned.Body = body
		world.store.repoForms[world.repoId] = []*bridge.Signed{unsigned}
	}},
}

// No answer of gkm keeps the alarm away for longer than the wait that the first refusal began: a restart, or several,
// begins no new one, and the alarm comes once.
func TestAComingReposAlarmWaitsNoLongerThanItsTime(t *testing.T) {
	wait := sidecar.DefaultGkmSettings().OtherLogWait
	for _, c := range gkmComingRepoAnswers {
		t.Log(c.name)
		world, device := newGkmComingRepoWorld(t)
		c.answer(t, world, device)
		if count := device.syncRefused("at first"); count != 0 {
			t.Errorf("%d alarms at the first refusal", count)
		}
		for _, step := range []struct {
			passed  time.Duration
			restart bool
		}{{passed: wait / 2}, {passed: wait / 4, restart: true}, {passed: wait/4 - time.Second, restart: true}} {
			world.advance(step.passed)
			if step.restart {
				device.restart()
			}
			if count := device.syncRefused("within the time"); count != 0 || len(device.alarms) != 0 {
				t.Errorf("alarms within the time: %+v", device.alarms)
			}
		}
		world.advance(time.Second)
		if count := device.syncRefused("at the end of the time"); count != 1 {
			t.Errorf("%d alarms at the end of the time", count)
		}
		world.advance(wait)
		if count := device.syncRefused("after it"); count != 1 || len(device.alarms) != 1 {
			t.Errorf("the alarms after it: %+v", device.alarms)
		}
	}
}

// A restart alone may meet the end: the alarm comes at its first refusal.
func TestAComingReposAlarmComesAfterARestartPastItsTime(t *testing.T) {
	world, device := newGkmComingRepoWorld(t)
	delete(world.store.repoForms, world.repoId)
	if count := device.syncRefused("at first"); count != 0 {
		t.Errorf("%d alarms at the first refusal", count)
	}
	world.advance(sidecar.DefaultGkmSettings().OtherLogWait)
	device.restart()
	if count := device.syncRefused("after the restart"); count != 1 {
		t.Errorf("%d alarms after a restart past the time", count)
	}
}

// A device whose clock was set back while it was off doesn't know how much of the time has passed: the wait is over.
func TestAClockSetBackEndsTheWaitForAComingRepo(t *testing.T) {
	wait := sidecar.DefaultGkmSettings().OtherLogWait
	for _, back := range []time.Duration{time.Minute, wait / 2, 365 * 24 * time.Hour} {
		world, device := newGkmComingRepoWorld(t)
		delete(world.store.repoForms, world.repoId)
		device.syncRefused("at first")
		world.advance(wait / 2)
		if count := device.syncRefused("half way"); count != 0 {
			t.Errorf("%d alarms half way", count)
		}
		device.clock = world.clock.WithOffset(-back)
		device.restart()
		if count := device.syncRefused("with the clock set back"); count != 1 {
			t.Errorf("%d alarms with the clock set back by %s", count, back)
		}
	}
}

// Another log that names the repo gives it a time of its own, whatever became of the first.
func TestAComingRepoOfAnotherLogHasItsOwnTime(t *testing.T) {
	wait := sidecar.DefaultGkmSettings().OtherLogWait
	for _, alarmed := range []int{0, 1} {
		world, device := newGkmComingRepoWorld(t)
		delete(world.store.repoForms, world.repoId)
		device.syncRefused("at first")
		world.advance(wait/2 + time.Duration(alarmed)*wait/2)
		if count := device.syncRefused("in the first log"); count != alarmed {
			t.Errorf("%d alarms in the first log, not %d", count, alarmed)
		}
		world.followLogOf("a third gkm auth log genesis", 6, 5)
		if count := device.syncRefused("as the other log names the repo"); count != alarmed {
			t.Errorf("%d alarms as the other log names the repo", count)
		}
		world.advance(wait - time.Second)
		if count := device.syncRefused("within the other log's time"); count != alarmed {
			t.Errorf("%d alarms within the other log's time", count)
		}
		world.advance(time.Second)
		if count := device.syncRefused("at the end of the other log's time"); count != alarmed+1 {
			t.Errorf("%d alarms at the end of the other log's time", count)
		}
	}
}

// The alarm at the end needs no flow of the device's person or of a hint.
func TestAComingReposAlarmComesByItself(t *testing.T) {
	wait := sidecar.DefaultGkmSettings().OtherLogWait
	for _, c := range gkmComingRepoAnswers {
		t.Log(c.name)
		func() {
			world, device := newGkmComingRepoWorld(t)
			c.answer(t, world, device)
			raised := make(chan *sidecar.GkmAlarm, 4)
			device.alarmed = func(alarm *sidecar.GkmAlarm) { raised <- alarm }
			ctx, cancel := context.WithCancel(world.ctx)
			defer cancel()
			hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
			if err != nil {
				t.Fatal(err)
			}
			defer hints.Close()
			device.client.AttachHints(ctx, hints)
			begun := world.clock.Now()
			if err := device.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a sync at first: %v", err)
			}
			awaitGkmUnplacedRetry(t, world, begun.Add(wait-wait/10))
			world.advance(wait - wait/10)
			awaitGkmUnplacedRetry(t, world, begun.Add(wait))
			select {
			case alarm := <-raised:
				t.Fatalf("an alarm within the time: %+v", alarm)
			default:
			}
			world.advance(wait / 10)
			select {
			case alarm := <-raised:
				if alarm.Reason != sidecar.GkmRefusalLog {
					t.Errorf("the alarm at the end of the time: %+v", alarm)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no alarm at the end of the time")
			}
			if err := device.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a sync after it: %v", err)
			}
			select {
			case alarm := <-raised:
				t.Errorf("one more alarm: %+v", alarm)
			default:
			}
		}()
	}
}

// A merge names a repo in its new log before gkm has a group of it there. A device with the old log's keys takes no step
// with them meanwhile, and raises no alarm of a repo that is only on its way. Once a group is there that didn't take the
// keys along, it says so, once.
func TestAComingReposKeysOfAnotherLogRaiseNoAlarm(t *testing.T) {
	world, a := newGkmComingRepoWorld(t)
	refused := func(when string) {
		t.Helper()
		for range 2 {
			if err := a.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a sync %s: %v", when, err)
			}
			if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a write %s: %v", when, err)
			}
			if _, err := a.client.RotateRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a rotation %s: %v", when, err)
			}
		}
	}

	forms := world.store.repoForms[world.repoId]
	delete(world.store.repoForms, world.repoId)
	refused("before gkm has a group")
	if len(a.alarms) != 0 {
		t.Errorf("a repo on its way raised %+v", a.alarms)
	}

	world.store.repoForms[world.repoId] = forms
	refused("at a group without the keys")
	if len(a.alarms) != 1 || otherLogAlarms(a) != 1 {
		t.Errorf("the alarms once gkm has a group: %+v", a.alarms)
	}
	if count := len(world.store.groupGenerations[world.groupId]); count != 2 {
		t.Errorf("gkm holds %d generations", count)
	}
}

// Moves the world's log so far on that it retains no pin up to now, and gives every client its tip.
func (self *gkmFlowWorld) retainNoEarlierPin() *sidecartest.FakeGkmAuthView {
	self.t.Helper()
	self.stateFor()
	view := self.stateFor()
	self.log.Retain(view.Pin().GetVersion())
	for _, flow := range self.flows {
		flow.client.AuthAdvanced(view)
	}
	return view
}

// A device that enrolled in another store follows the repos it takes in this one, its config repo among them, also
// where their newest generation was made before what its state retains.
func TestAJoinedStoresReposAreFollowed(t *testing.T) {
	enrolled := sha256.Sum256([]byte("the genesis of the log it enrolled in"))
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_CONFIG} {
		t.Log(kind.String())
		world := newGkmEngineWorld(t, kind)
		a := world.flows[world.a]
		joined := world.flow(world.admit("joined"))
		later := world.flow(world.admit("later"))
		world.grant(true, joined.gkmWorldDevice)
		world.grant(false, later.gkmWorldDevice)
		joined.enrolledLog = enrolled[:]
		joined.restart()
		view := world.retainNoEarlierPin()
		newest := func() uint64 { return uint64(len(world.store.groupGenerations[world.groupId])) }

		// the first key
		if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(joined.gkmWorldDevice)); err != nil {
			t.Fatal(err)
		}
		if key, err := joined.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
			t.Fatalf("the first key: %v %v", key, err)
		}
		if log, err := joined.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, world.log.GenesisSha256()) {
			t.Errorf("the log of the records: %x %v", log, err)
		}

		// it hands it on, writes under it, takes the next one and makes the one after
		if err := joined.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(later.gkmWorldDevice)); err != nil {
			t.Errorf("a late delivery: %v", err)
		}
		if deliveries := world.deliveriesTo(view, 1, later.gkmWorldDevice); len(deliveries) != 1 {
			t.Errorf("%d late deliveries", len(deliveries))
		}
		if key, err := joined.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != newest() {
			t.Errorf("a write: %v %v", key, err)
		}
		world.advance(time.Minute)
		if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
		world.retainNoEarlierPin()
		// a second holder's late delivery finds the rotation's own standing
		if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(joined.gkmWorldDevice)); err != nil {
			t.Errorf("the next key's late delivery: %v", err)
		}
		if err := joined.client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Errorf("the refresh: %v", err)
		}
		if key, err := joined.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != newest() {
			t.Errorf("a write after the next key: %v %v", key, err)
		}
		if kind == protocol.RepoKind_REPO_KIND_MAILBOX {
			if dropKey, err := joined.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != newest() {
				t.Errorf("a deposit: %v", err)
			}
		}
		world.advance(time.Minute)
		before := newest()
		if key, err := joined.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != before+1 {
			t.Errorf("a rotation: %v %v", key, err)
		}
		if len(joined.alarms) != 0 {
			t.Errorf("it alarmed: %+v", joined.alarms[0])
		}
	}
}

// Each way to a repo's first generation names the log before the generation is kept: no cut leaves one without it.
func TestTheFirstGenerationOfARepoNamesItsLog(t *testing.T) {
	enrolled := sha256.Sum256([]byte("the genesis of the log it enrolled in"))
	for _, c := range []struct {
		name string
		// a world and the device that is to take its first generation, by take
		world func(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice)
		take  func(world *gkmFlowWorld, device *gkmFlowDevice) error
	}{
		{
			name: "a group it forms",
			world: func(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
				world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
				return world, world.flows[world.a]
			},
			take: func(world *gkmFlowWorld, device *gkmFlowDevice) error {
				_, err := device.client.CreateGroup(world.ctx, world.createArgs())
				return err
			},
		},
		{
			name: "a drop key",
			world: func(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
				return newGkmDropWorld(t)
			},
			take: func(world *gkmFlowWorld, device *gkmFlowDevice) error {
				_, err := device.client.DropKey(world.ctx, world.repoId)
				return err
			},
		},
		{
			name: "a first wrap",
			world: func(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
				world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
				joiner := world.admitReader("joiner")
				world.stateFor()
				if err := world.flows[world.a].client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(joiner)); err != nil {
					t.Fatal(err)
				}
				return world, world.flows[joiner]
			},
			take: func(world *gkmFlowWorld, device *gkmFlowDevice) error {
				_, err := device.client.CurrentRepoKey(world.ctx, world.repoId)
				return err
			},
		},
		{
			name: "a recovery wrap",
			world: func(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
				world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
				world.stateFor()
				return world.gkmFlowWorld, world.r
			},
			take: func(world *gkmFlowWorld, device *gkmFlowDevice) error {
				binding := &sidecar.GkmRecoveryBinding{MemberId: sidecar.Id(device.row.MemberId)}
				var keySha256 []byte
				binding.PrivateKey, keySha256 = gkmTestRecoveryKey(world.t, "n")
				binding.KeySha256 = keySha256
				if _, err := device.client.FetchRecoveryWraps(world.ctx, binding, false); err != nil {
					return err
				}
				return device.client.AnchorRecovery(world.ctx, &sidecar.GkmRecoverArgs{
					Binding: binding, ConfigRepoId: world.repoId,
					Anchor: func(ctx context.Context, key *sidecar.EvsRepoKey) error { return nil },
				})
			},
		},
	} {
		t.Log(c.name)
		world, device := c.world(t)
		device.enrolledLog = enrolled[:]
		device.restart()
		repo := hex.EncodeToString(world.repoId.Bytes())
		kept := false
		device.secrets.beforePut = func(name string) error {
			if !strings.HasPrefix(name, repo+"/gen/") || kept {
				return nil
			}
			kept = true
			// beforePut runs under the fake's own lock
			if log := device.secrets.nameValues[repo+"/log"]; len(log) == 0 || !bytes.Equal(log[1:], world.log.GenesisSha256()) {
				t.Errorf("the log named as the first generation is kept: %x", log)
			}
			return nil
		}
		if err := c.take(world, device); err != nil {
			t.Fatal(err)
		}
		if !kept {
			t.Error("no generation was kept")
		}
		if otherLogAlarms(device) != 0 {
			t.Errorf("it alarmed: %+v", device.alarms)
		}
	}
}

// A depositor whose generation is of another log than its state's is told so. Nothing forked, so no fork is reported
// where the other log serves another statement at its number.
func TestADepositorsGenerationStaysInItsLog(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	second := world.log.Tip()
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.followOtherLog(6, 5)
	other := world.generation(second, world.a, world.gen1, sidecar.GkmCauseRequest, nil)
	generations := world.store.groupGenerations[world.groupId]
	world.store.groupGenerations[world.groupId] = append(generations[:1:1], other.signed)
	for range 2 {
		if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
			t.Errorf("a deposit in the other log: %v", err)
		}
	}
	if len(depositor.forks) != 0 || len(depositor.alarms) != 1 || otherLogAlarms(depositor) != 1 {
		t.Errorf("the forks and alarms: %+v %+v", depositor.forks, depositor.alarms)
	}
}

// A first generation that failed its checks leaves its key and pins nothing: it tells the log of records that name none
// as a pinned one does, so no rotation at another log is made past it.
func TestAPoisonedFirstGenerationTellsItsLog(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	a.enrolledLog = world.log.GenesisSha256()
	if err := a.client.TestHoldPoisonedFirst(world.repoId, world.groupId, world.gen1.generation, world.gen1.key); err != nil {
		t.Fatal(err)
	}
	world.followOtherLog(6, 5)
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
		t.Errorf("a rotation: %v", err)
	}
	if count := len(world.store.groupGenerations[world.groupId]); count != 1 {
		t.Errorf("gkm holds %d generations", count)
	}
	if log, err := a.client.TestRecordsLog(world.repoId); err != nil || log != nil {
		t.Errorf("the log of the records: %x %v", log, err)
	}
	if otherLogAlarms(a) != 1 {
		t.Errorf("the alarms: %+v", a.alarms)
	}
}

// A first generation that failed its checks is no key to read the repo by: one is on its way. A flow at a state of the
// log it came by names that log beside it, as it does beside a pinned one.
func TestAPoisonedFirstGenerationIsNoCurrentKey(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	a.enrolledLog = world.log.GenesisSha256()
	if err := a.client.TestHoldPoisonedFirst(world.repoId, world.groupId, world.gen1.generation, world.gen1.key); err != nil {
		t.Fatal(err)
	}
	if _, err := a.client.CurrentRepoKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("the current key where the only one held was refused: %v", err)
	}
	if log, err := a.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, world.log.GenesisSha256()) {
		t.Errorf("the log of the records: %x %v", log, err)
	}
}

// An enrolment that can't be read says nothing of a log: the flow ends with its error and names none.
func TestAnUnreadEnrolmentNamesNoLog(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	world.retainNoEarlierPin()
	a.enrolledLogErr = errors.New("the keychain is closed")
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); !errors.Is(err, a.enrolledLogErr) {
		t.Errorf("a rotation: %v", err)
	}
	if log, err := a.client.TestRecordsLog(world.repoId); err != nil || log != nil {
		t.Errorf("the log of the records: %x %v", log, err)
	}
	a.enrolledLogErr = nil
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Errorf("a rotation once it can be read: %v", err)
	}
	if log, err := a.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, world.log.GenesisSha256()) {
		t.Errorf("the log of the records then: %x %v", log, err)
	}
}

// A statement joins the record of a generation only where it is that generation's: one that names the same C_g at
// another log's pin or in another group takes neither the record's place nor its key.
func TestAGenerationsKeyStaysWithItsStatement(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	other := sidecartest.NewFakeGkmAuthLogOf("another gkm auth log genesis").Append(&sidecartest.FakeGkmAuthFixture{Rows: &bridge.ProjectionRows{}})
	rotate := proto.Clone(world.gen1.rotate).(*protocol.GenRotate)
	rotate.Auth = other.Pin()
	copied := world.signGeneration(world.first, world.b, world.gen1.key, rotate)
	if !bytes.Equal(copied.rotate.GetCommitment(), world.gen1.key.Commitment()) {
		t.Fatal("the copied statement needs the same commitment")
	}
	for _, key := range []*sidecar.EvsRepoKey{nil, world.gen1.key} {
		if err := a.client.TestHoldGeneration(world.repoId, world.groupId, copied.generation, key); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
			t.Errorf("a copied statement: %v", err)
		}
	}
	if len(a.alarms) != 2 || a.alarms[0].Reason != sidecar.GkmRefusalFork {
		t.Errorf("the alarms for the copied statements: %+v", a.alarms)
	}
	// the record stands as it was, and the generation's own statement still joins it
	if err := a.client.TestHoldGeneration(world.repoId, world.groupId, world.gen1.generation, nil); err != nil {
		t.Errorf("the generation's own statement: %v", err)
	}
	key, poisoned, found, err := a.client.TestHeldGeneration(world.repoId, 1)
	if err != nil || !found || poisoned || key == nil || !bytes.Equal(key.Commitment(), world.gen1.key.Commitment()) {
		t.Errorf("the generation after them: %v %t %t %v", key, poisoned, found, err)
	}
}

// A form that carries a ladder takes this device's records along only where it names the log they are of; from then on
// they are of the log the form is in.
func TestACarriedFormTakesTheRecordsOfTheLogItNames(t *testing.T) {
	source := sha256.Sum256([]byte(gkmMovedSourceGenesis))
	third := sha256.Sum256([]byte("a third log's Genesis"))
	for _, c := range []struct {
		name  string
		log   []byte
		takes bool
	}{
		{name: "the records' own log", log: source[:], takes: true},
		{name: "another log", log: third[:]},
		{name: "records with no log named", takes: true},
	} {
		t.Log(c.name)
		world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
		driver, writer := world.flows[world.a], world.flows[world.b]
		source := newGkmMovedSource(t, world)
		source.admitAlso(driver.gkmWorldDevice)
		previousGroupId := world.holdCarried(source, driver, writer)
		writer.sourceAuth = func([]byte) sidecar.GkmAuthView { return source.log.Tip() }
		if c.log != nil {
			if err := writer.client.TestNameRecordsLog(world.repoId, c.log); err != nil {
				t.Fatal(err)
			}
		}
		if c.takes && c.log != nil {
			// a write that comes before the sync which follows the form is refused, and tells nobody of a refused repo
			if _, err := writer.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a write before the form is followed: %v", err)
			}
			if len(writer.alarms) != 0 {
				t.Errorf("a repo whose keys are on their way raised %+v", writer.alarms)
			}
		}

		adopted, err := writer.client.AdoptReform(world.ctx, world.repoId)
		if adopted != c.takes || !c.takes && !errors.Is(err, sidecar.ErrGkmAuthOffChain) || c.takes && err != nil {
			t.Fatalf("adopted %t: %v", adopted, err)
		}
		groupId, _, err := writer.client.TestPins(world.repoId)
		if err != nil || (groupId == world.groupId) != c.takes || (groupId == previousGroupId) == c.takes {
			t.Errorf("the pinned group after the form: %v", err)
		}
		wantLog := c.log
		if c.takes {
			wantLog = world.log.GenesisSha256()
		}
		if log, err := writer.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, wantLog) {
			t.Errorf("the log of the records after the form: %x %v", log, err)
		}
		key, err := writer.client.EnsureWritable(world.ctx, world.repoId)
		if c.takes != (err == nil && key != nil && key.Generation() == 2) {
			t.Errorf("a write after the form: %v %v", key, err)
		}
		if c.takes && c.log != nil {
			// the wait that the refused write began is gone with it, so its end tells nobody anything
			if _, err := writer.secrets.Get(hex.EncodeToString(world.repoId.Bytes()) + "/log-wait"); !errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
				t.Errorf("the wait after the form: %v", err)
			}
			world.advance(2 * sidecar.DefaultGkmSettings().OtherLogWait)
			for range 2 {
				if _, err := writer.client.EnsureWritable(world.ctx, world.repoId); err != nil {
					t.Errorf("a write long after the form: %v", err)
				}
				writer.restart()
			}
			if len(writer.alarms) != 0 {
				t.Errorf("a merge that ended in time raised %+v", writer.alarms)
			}
		}
	}
}

// Admits another world's device here too, under the same id and key, a device of this world's first member.
func (self *gkmWorld) admitAlso(device *gkmWorldDevice) *gkmWorldDevice {
	self.t.Helper()
	also := self.admit(device.label)
	also.id, also.signer = device.id, device.signer
	also.row.SidecarId = device.id.Bytes()
	also.row.IdentityKeySha256 = testRowKeyHash(device.signer.PublicKey())
	return also
}

// Stages driver's carry of the repo from source's log, where writer, a key client, holds the source's generation 1 as
// it did there. The answer is the source's group.
func (self *gkmFlowWorld) holdCarried(source *gkmWorld, driver *gkmFlowDevice, writer *gkmFlowDevice) sidecar.Id {
	self.t.Helper()
	previousGroupId := source.groupId
	carried, _ := stageMovedGkmGroupFrom(self.t, source, self, self.stateFor(), driver, false, writer)
	if err := writer.client.TestHoldGeneration(self.repoId, previousGroupId, carried.generation, carried.key); err != nil {
		self.t.Fatal(err)
	}
	return previousGroupId
}

// Owner decision 1259: a carried form moves this device's keys on the word of a device that may form the repo's group
// in the log they come from too, as this device knows that log now, or on its own word. The new log's word isn't
// enough, and neither is an earlier statement of a device removed since. Owner decision 1263: from a log this device
// keeps no state of it takes its own word alone.
func TestKeysFollowAFormOnlyOnTheirOwnLogsWord(t *testing.T) {
	for _, c := range []struct {
		name string
		// the form's signer is this device itself
		own bool
		// the new log names another key as this device's, and that key signed the form
		forged bool
		// the source log doesn't hold it
		notAdmitted bool
		// changes the source log before the carry; signer is the form's signer there
		before func(source *gkmWorld, signer *gkmWorldDevice)
		// changes it after the form was signed
		after func(source *gkmWorld, signer *gkmWorldDevice)
		// what this device knows of the source log: its tip, its first state, or nothing
		knowsFirst   bool
		knowsNothing bool
		want         error
	}{
		{name: "a device that may form the group there"},
		{name: "a device that log never admitted", notAdmitted: true, want: sidecar.ErrGkmReformRefused},
		{name: "a device admitted there under another key", want: sidecar.ErrGkmReformRefused, before: func(source *gkmWorld, signer *gkmWorldDevice) {
			signer.signer = sidecartest.NewFakeGkmSigner()
			signer.row.IdentityKeySha256 = testRowKeyHash(signer.signer.PublicKey())
		}},
		{name: "a device that may not form the group there", want: sidecar.ErrGkmReformRefused, before: demoteGkmMovedSigner},
		{name: "a device removed there after it signed", want: sidecar.ErrGkmReformRefused, after: func(source *gkmWorld, signer *gkmWorldDevice) {
			source.revoke(signer)
			source.state()
		}},
		{name: "a log this device holds no state of", knowsNothing: true, want: sidecar.ErrGkmReformRefused},
		{name: "a log this device holds no state of, by this device itself", own: true, knowsNothing: true},
		{name: "a log this device holds no state of, in this device's name", own: true, forged: true, notAdmitted: true, knowsNothing: true, want: sidecar.ErrGkmReformRefused},
		{name: "in this device's name", own: true, forged: true, notAdmitted: true, want: sidecar.ErrGkmReformRefused},
		{name: "a log this device knows only from before the ladder's end", knowsFirst: true, want: sidecar.ErrGkmAuthAhead},
		{name: "this device itself", own: true, before: demoteGkmMovedSigner},
		{name: "this device itself, removed there", own: true, want: sidecar.ErrGkmReformRefused, after: func(source *gkmWorld, signer *gkmWorldDevice) {
			source.revoke(signer)
			source.state()
		}},
	} {
		t.Log(c.name)
		func() {
			world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
			driver, writer := world.flows[world.a], world.flows[world.b]
			if c.own {
				driver = writer
			}
			source := newGkmMovedSource(t, world)
			if c.forged {
				source.admitAlso(driver.gkmWorldDevice)
				driver.identityPublicKey = driver.signer.PublicKey()
				driver.signer = sidecartest.NewFakeGkmSigner()
				driver.signer.SidecarId = driver.id
				driver.row.IdentityKeySha256 = testRowKeyHash(driver.signer.PublicKey())
			}
			var signer *gkmWorldDevice
			if !c.notAdmitted {
				signer = source.admitAlso(driver.gkmWorldDevice)
			}
			if c.before != nil {
				c.before(source, signer)
			}
			first := source.state()
			previousGroupId := world.holdCarried(source, driver, writer)
			if c.after != nil {
				c.after(source, signer)
			}
			writer.sourceAuth = func(genesisSha256 []byte) sidecar.GkmAuthView {
				switch {
				case c.knowsNothing || !bytes.Equal(genesisSha256, source.log.GenesisSha256()):
					return nil
				case c.knowsFirst:
					return first
				}
				return source.log.Tip()
			}

			adopted, err := writer.client.AdoptReform(world.ctx, world.repoId)
			if adopted != (c.want == nil) || !errors.Is(err, c.want) {
				t.Fatalf("adopted %t: %v", adopted, err)
			}
			groupId, _, err := writer.client.TestPins(world.repoId)
			if err != nil || (groupId == world.groupId) != (c.want == nil) || (groupId == previousGroupId) == (c.want == nil) {
				t.Errorf("the pinned group after the form: %v", err)
			}
			if c.want == nil {
				return
			}
			if errors.Is(c.want, sidecar.ErrGkmReformRefused) && len(writer.alarms) == 0 {
				t.Error("a refusal raised no alarm")
			}
			// and nobody of the new log gets the key
			agent := world.admit("agent", sidecar.NewId())
			world.grant(false, agent)
			world.flow(agent)
			view := world.stateFor()
			if err := writer.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(agent)); err != nil && !errors.Is(err, sidecar.ErrGkmAuthAhead) {
				t.Errorf("the late delivery: %v", err)
			}
			if deliveries := world.deliveriesTo(view, 1, agent); len(deliveries) != 0 {
				t.Errorf("%d late deliveries", len(deliveries))
			}
		}()
	}
}

// A carried form is kept for a repo whose keys this device holds only as one that moves them is taken, however it meets
// it. A device that holds none of them learns the repo from the form.
func TestAServedCarriedFormIsKeptOnlyWhereItMayMoveTheKeys(t *testing.T) {
	for _, c := range []struct {
		name  string
		holds bool
		keeps bool
	}{
		{name: "a device that holds the ladder's keys", holds: true},
		{name: "a device that holds none", keeps: true},
	} {
		t.Log(c.name)
		func() {
			world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
			driver, writer := world.flows[world.a], world.flows[world.b]
			carried, _ := stageMovedGkmGroup(t, world, world.stateFor(), driver, false)
			signed := world.store.repoForms[world.repoId][0]
			hold := func() {
				if err := writer.client.TestHoldGeneration(world.repoId, world.groupId, carried.generation, carried.key); err != nil {
					t.Fatal(err)
				}
			}
			if c.holds {
				hold()
			}
			err := writer.client.TestVerifyServedForm(world.repoId, signed)
			if c.keeps != (err == nil) || !c.keeps && !errors.Is(err, sidecar.ErrGkmReformRefused) {
				t.Errorf("the served form: %v", err)
			}
			if _, kept, err := writer.client.TestAdoptedForm(world.repoId); err != nil || kept != c.keeps {
				t.Errorf("the form is kept %t: %v", kept, err)
			}
			if (len(writer.alarms) == 0) != c.keeps {
				t.Errorf("the alarms: %+v", writer.alarms)
			}
			if !c.keeps {
				return
			}
			// the form it kept stays its own once it holds the keys
			hold()
			if err := writer.client.TestVerifyServedForm(world.repoId, signed); err != nil {
				t.Errorf("the kept form again: %v", err)
			}
		}()
	}
}

// Leaves signer a device of a member with no say over the repo, with an owner beside it.
func demoteGkmMovedSigner(source *gkmWorld, signer *gkmWorldDevice) {
	memberId := sidecar.NewId()
	source.members = append(source.members, &bridge.MemberRow{MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
	signer.row.MemberId = memberId.Bytes()
}
