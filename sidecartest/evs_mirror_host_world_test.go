// The mirror host end to end (§11.13; evs_mirror_host.go) on the epoch world: a planned repo is mirrored and hashed with
// nobody asking, kept current by its interval and sooner by a change its lease brings, an ERASE taken out at the next
// round; a mirror the plan left stays while its fate is unknown or evs is away, and goes once its designation ended and
// evs holds what it held, or at once when this device reads the repo no longer, a restart in between included.

package sidecartest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A mirror host of one device on the epoch world, its plan the test's to change.
type mirrorHostWorld struct {
	t      *testing.T
	world  *epochWorld
	device *epochDevice
	host   *sidecar.EvsMirrorHost

	stateLock sync.Mutex
	repoIds   []sidecar.Id
	fate      sidecar.EvsMirrorFate
	// When each round read the plan, on the world's clock: a round's first act, so its place here is its count.
	begunAt []time.Time
}

func newMirrorHostWorld(t *testing.T, world *epochWorld, device *epochDevice) *mirrorHostWorld {
	t.Helper()
	self := &mirrorHostWorld{t: t, world: world, device: device, repoIds: []sidecar.Id{world.repoId}}
	host, err := sidecar.NewEvsMirrorHost(world.ctx, &sidecar.EvsMirrorHostArgs{
		Client: func() (*sidecar.EvsClient, error) { return device.client, nil },
		Plan: func() *sidecar.EvsMirrorHostPlan {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			fate := self.fate
			self.begunAt = append(self.begunAt, world.clock.Now())
			return &sidecar.EvsMirrorHostPlan{RepoIds: self.repoIds, Fate: func(repoId sidecar.Id) sidecar.EvsMirrorFate { return fate }}
		},
		Clock: world.clock,
		Log:   sidecar.NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	self.host = host
	return self
}

// Takes the repo out of the plan with fate for the mirror kept of it.
func (self *mirrorHostWorld) leavePlan(fate sidecar.EvsMirrorFate) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIds, self.fate = nil, fate
}

// Waits until the host has ended more rounds than past.
func (self *mirrorHostWorld) awaitRound(past int) {
	self.t.Helper()
	for {
		count, changed := self.host.Rounds()
		if past < count {
			return
		}
		select {
		case <-changed:
		case <-self.world.ctx.Done():
			self.t.Fatal("the test ended before the host's round")
		}
	}
}

// Moves the world's clock on and waits until a round that began after the move has ended. A change of the mirror's own
// lease can wake the host as the clock moves, and the round it brings began before the move.
func (self *mirrorHostWorld) advance(timeout time.Duration) {
	self.t.Helper()
	self.world.clock.Advance(timeout)
	moved := self.world.clock.Now()
	for past := 0; ; past += 1 {
		self.awaitRound(past)
		begunAt := func() time.Time {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.begunAt[past]
		}()
		if !begunAt.Before(moved) {
			return
		}
	}
}

// The version the device's sealed store holds of the repo's main ref, 0 for none.
func (self *mirrorHostWorld) heldVersion() uint64 {
	self.t.Helper()
	store, err := self.device.client.Mirror(self.world.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	ref, ok, err := store.Ref(self.world.mainRefId(self.device))
	if err != nil {
		self.t.Fatal(err)
	}
	if !ok {
		return 0
	}
	return ref.Version
}

// How many objects of every family the device's sealed store holds of the repo.
func (self *mirrorHostWorld) heldCount() int {
	self.t.Helper()
	store, err := self.device.client.Mirror(self.world.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	count := 0
	for _, family := range []sidecar.EvsMirrorFamily{sidecar.EvsMirrorStatements, sidecar.EvsMirrorRecords, sidecar.EvsMirrorSegments, sidecar.EvsMirrorSlots} {
		keys, err := store.List(family, nil)
		if err != nil {
			self.t.Fatal(err)
		}
		count += len(keys)
	}
	return count
}

func TestEvsMirrorHostKeepsAPlannedRepoFull(t *testing.T) {
	world, writer, _ := newMirrorWorld(t)
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	if hosted.host.Mirror(world.repoId) != nil {
		t.Fatal("a mirror before the first round")
	}
	hosted.host.Start()
	hosted.awaitRound(0)
	mirror := hosted.host.Mirror(world.repoId)
	if mirror == nil {
		t.Fatal("the planned repo has no mirror")
	}
	coverage, err := mirror.Coverage(world.ctx)
	if err != nil || !coverage.Full {
		t.Fatalf("after the first round: %+v %v", coverage, err)
	}
	// a push nothing hinted is held by the interval, inside §11.13's hour
	if _, err := writer.write("ledger/c", []byte("one more entry")); err != nil {
		t.Fatal(err)
	}
	refId := world.mainRefId(reader)
	head := world.head(refId).GetVersion()
	if held := hosted.heldVersion(); held != head-1 {
		t.Fatalf("held at %d before the interval, the head at %d", held, head)
	}
	hosted.advance(sidecar.DefaultEvsMirrorHostSettings().SyncInterval)
	if held := hosted.heldVersion(); held != head {
		t.Fatalf("held at %d after the interval, the head at %d", held, head)
	}
	// and what is held is hashed again before §11.13's 7 days are out
	hosted.advance(sidecar.DefaultEvsMirrorHostSettings().CheckInterval)
	coverage, err = mirror.Coverage(world.ctx)
	if err != nil || !coverage.Full || !coverage.CheckedAt.Equal(world.clock.Now().Truncate(time.Millisecond)) {
		t.Fatalf("after the check interval: %+v %v", coverage, err)
	}
}

func TestEvsMirrorHostTakesAHintedErasureOut(t *testing.T) {
	world, writer, smallSlot := newMirrorWorld(t)
	mirrorWorldAdmin(world, "w")
	world.deviceClock = world.clock
	// a network with no limits set may hold no lease, and an unleased mirror waits for its interval
	world.host.Quota.SetLimits(connect.Id(world.networkId), &sidecar.QuotaLimits{Limits: map[string]int64{"evs_subscribers_per_repo": -1, "evs_repos_per_client": -1}})
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	leased := make(chan struct{})
	var once sync.Once
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == reader && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/subscriptions") {
			once.Do(func() { close(leased) })
		}
		return nil
	})
	hosted.host.Start()
	hosted.awaitRound(0)
	<-leased
	key := sidecar.EvsMirrorSlotKey(smallSlot.Bytes())
	store := hosted.host.Mirror(world.repoId).Store()
	if held, err := store.Has(key); err != nil || !held {
		t.Fatalf("the slot before its erasure: %v %v", held, err)
	}
	// the lease's own first reread may find the erasure before the hint does, so the wait counts from before it
	count, _ := hosted.host.Rounds()
	erased := []*sidecar.EvsErasedKey{{SlotId: smallSlot, KeyIndex: 0}}
	erasureId := sidecar.NewId()
	if _, err := writer.repo.Closure(world.ctx, &sidecar.EvsClosureArgs{
		ErasureId: erasureId, Writes: []*sidecar.EvsPathWrite{{Path: "ledger/a", Content: bytes.NewReader([]byte("the ledger with the entry gone"))}}, Erased: erased,
	}); err != nil {
		t.Fatalf("the CLOSURE: %v", err)
	}
	if _, err := writer.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: erasureId, Keys: erased, Complete: true}); err != nil {
		t.Fatalf("the ERASE: %v", err)
	}
	erasureRefId := sidecar.EvsErasureRefId(world.repoId)
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: erasureRefId.Bytes(), Version: world.head(erasureRefId).GetVersion()})
	if err != nil {
		t.Fatal(err)
	}
	reader.client.ReceiveHint(world.repoId, 1, delta)
	// the change wakes the host, which waits HintWait for those that follow it
	hosted.awaitRound(count)
	hosted.advance(sidecar.DefaultEvsMirrorHostSettings().HintWait)
	if held, err := store.Has(key); err != nil || held {
		t.Fatalf("the erased slot %s after its hint: %v %v", world.clock.Now(), held, err)
	}
	if at, ok := hosted.host.SeenAt(world.signers["w"].SidecarId); !ok || at.IsZero() {
		t.Error("the change's signer has no newest sign")
	}
}

func TestEvsMirrorHostJudgesAMirrorItsPlanLeft(t *testing.T) {
	world, writer, _ := newMirrorWorld(t)
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	hosted.host.Start()
	hosted.awaitRound(0)
	held := hosted.heldCount()
	if held == 0 {
		t.Fatal("nothing mirrored")
	}
	settings := sidecar.DefaultEvsMirrorHostSettings()

	// a fate nothing says keeps it as it is, synced no longer and named by no status
	hosted.leavePlan(sidecar.EvsMirrorPaused)
	if _, err := writer.write("ledger/c", []byte("one more entry")); err != nil {
		t.Fatal(err)
	}
	hosted.advance(settings.SyncInterval)
	hosted.advance(settings.SyncInterval)
	if now := hosted.heldCount(); now != held {
		t.Fatalf("a paused mirror holds %d objects, had %d", now, held)
	}
	if hosted.host.Mirror(world.repoId) != nil {
		t.Error("a paused mirror counts as kept")
	}

	// a restarted host still knows it, and an ended one stays while evs cannot be asked
	hosted.host.Close()
	restarted := newMirrorHostWorld(t, world, reader)
	restarted.leavePlan(sidecar.EvsMirrorEnded)
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == reader {
			return errors.New("evs is away")
		}
		return nil
	})
	restarted.host.Start()
	restarted.awaitRound(0)
	if now := restarted.heldCount(); now != held {
		t.Fatalf("an ended mirror holds %d objects with evs away, had %d", now, held)
	}
	world.setIntercept(nil)
	restarted.advance(settings.RetryMinWait)
	if now := restarted.heldCount(); now != 0 || restarted.heldVersion() != 0 {
		t.Fatalf("an ended mirror still holds %d objects at version %d", now, restarted.heldVersion())
	}
}

func TestEvsMirrorHostDropsAMirrorItMayNotRead(t *testing.T) {
	world, _, _ := newMirrorWorld(t)
	// what the planned mirror's lease has the device do later comes on its own clock, which stands
	world.deviceClock = NewFakeClock(world.clock.Now())
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	asksForLease := func(request *http.Request) bool {
		return request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/subscriptions")
	}
	leased := make(chan struct{})
	var once sync.Once
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == reader && asksForLease(request) {
			once.Do(func() { close(leased) })
		}
		return nil
	})
	hosted.host.Start()
	hosted.awaitRound(0)
	if hosted.heldCount() == 0 {
		t.Fatal("nothing mirrored")
	}
	// the lease is asked for beside the first round, after what it reads for that, and now and then twice
	<-leased
	// a gone mirror asks evs for nothing first, which refuses this device
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device != reader {
			return nil
		}
		if !asksForLease(request) {
			t.Errorf("a gone mirror asked %s", request.URL.Path)
		}
		return errors.New("evs refuses this device")
	})
	hosted.leavePlan(sidecar.EvsMirrorGone)
	hosted.advance(sidecar.DefaultEvsMirrorHostSettings().PlanInterval)
	if held := hosted.heldCount(); held != 0 || hosted.heldVersion() != 0 {
		t.Fatalf("a gone mirror still holds %d objects", held)
	}
}

// What evs lost, put back to an earlier day or replaced by another history is on this device alone, so an ended mirror
// stays, and goes once evs answers what it holds again.
func TestEvsMirrorHostKeepsTheLastCopyOfWhatEvsLost(t *testing.T) {
	world, writer, _ := newMirrorWorld(t)
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	hosted.host.Start()
	hosted.awaitRound(0)
	held, mainRefId := hosted.heldCount(), world.mainRefId(reader)
	if held == 0 {
		t.Fatal("nothing mirrored")
	}
	settings := sidecar.DefaultEvsMirrorHostSettings()
	for _, lost := range []struct {
		what string
		// what evs commits past what the mirror holds, which is synced no more
		writeCount int
		change     func(reply *protocol.EvsRefsReply, head *protocol.EvsHeadSummary)
	}{
		{what: "an earlier head", change: func(reply *protocol.EvsRefsReply, head *protocol.EvsHeadSummary) { head.Version -= 1 }},
		{what: "another history", change: func(reply *protocol.EvsRefsReply, head *protocol.EvsHeadSummary) {
			head.Chain = bytes.Repeat([]byte{1}, len(head.GetChain()))
		}},
		{what: "no such ref", change: func(reply *protocol.EvsRefsReply, head *protocol.EvsHeadSummary) { reply.Refs = nil }},
		{what: "another history that went on", writeCount: 2, change: func(reply *protocol.EvsRefsReply, head *protocol.EvsHeadSummary) {
			// the first of the two, whose statement the log serves and chains to another head
			head.Version -= 1
			head.Chain = bytes.Repeat([]byte{1}, len(head.GetChain()))
		}},
		{what: "a later head whose history it does not serve", change: func(reply *protocol.EvsRefsReply, head *protocol.EvsHeadSummary) { head.Version += 1 }},
	} {
		for i := range lost.writeCount {
			if _, err := writer.write(fmt.Sprintf("ledger/later-%d", i), []byte("one more entry")); err != nil {
				t.Fatal(err)
			}
		}
		listed := 0
		world.setAnswered(func(device *epochDevice, request *http.Request, response *http.Response) {
			if device != reader || !strings.HasSuffix(request.URL.Path, "/refs") {
				return
			}
			body, err := io.ReadAll(response.Body)
			reply := &protocol.EvsRefsReply{}
			if err := errors.Join(err, proto.Unmarshal(body, reply)); err != nil {
				t.Error(err)
			}
			for _, head := range reply.GetRefs() {
				if bytes.Equal(head.GetRefId(), mainRefId.Bytes()) {
					lost.change(reply, head)
					listed += 1
				}
			}
			if body, err = proto.Marshal(reply); err != nil {
				t.Error(err)
			}
			response.Body = io.NopCloser(bytes.NewReader(body))
		})
		hosted.leavePlan(sidecar.EvsMirrorEnded)
		hosted.advance(settings.SyncInterval)
		if listed == 0 {
			t.Fatalf("%s: the host asked evs for no heads", lost.what)
		}
		if now := hosted.heldCount(); now != held {
			t.Fatalf("with %s at evs the mirror holds %d objects, had %d", lost.what, now, held)
		}
	}
	// the head is past the mirror's own, and its history goes on from it
	world.setAnswered(nil)
	hosted.advance(settings.SyncInterval)
	if now := hosted.heldCount(); now != 0 {
		t.Fatalf("with evs whole again the ended mirror still holds %d objects", now)
	}
}

// A mirror the plan left of a repo mounted here keeps the objects the mount reads, and goes with the mount: it is not
// forgotten while its objects stay, a restart in between included.
func TestEvsMirrorHostKeepsAMountedReposMirrorUntilItsMountGoes(t *testing.T) {
	world, _, _ := newMirrorWorld(t)
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	hosted.host.Start()
	hosted.awaitRound(0)
	held := hosted.heldCount()
	if held == 0 {
		t.Fatal("nothing mirrored")
	}
	// the mount's record, as EvsRepo.Mount leaves it
	mountName := "mounts/" + world.repoId.String()
	writer, err := reader.store.Create(mountName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultEvsMirrorHostSettings()
	for _, fate := range []sidecar.EvsMirrorFate{sidecar.EvsMirrorEnded, sidecar.EvsMirrorGone} {
		hosted.leavePlan(fate)
		hosted.advance(settings.SyncInterval)
		if now := hosted.heldCount(); now != held {
			t.Fatalf("under its mount the mirror holds %d objects, had %d", now, held)
		}
	}

	hosted.host.Close()
	restarted := newMirrorHostWorld(t, world, reader)
	restarted.leavePlan(sidecar.EvsMirrorGone)
	restarted.host.Start()
	restarted.awaitRound(0)
	if now := restarted.heldCount(); now != held {
		t.Fatalf("a start under the mount leaves %d objects, had %d", now, held)
	}
	if err := reader.store.Remove(mountName); err != nil {
		t.Fatal(err)
	}
	restarted.advance(settings.SyncInterval)
	if now := restarted.heldCount(); now != 0 {
		t.Fatalf("with its mount gone the mirror still holds %d objects", now)
	}
}

// A store lost, seeded again from an older copy and written on holds another history past the ended mirror's head: the
// mirror keeps what only it still has, and says nothing of a tampered log however often it looks.
func TestEvsMirrorHostKeepsWhatASeededStoreLostWithoutAnAlarm(t *testing.T) {
	world, writer, _ := newMirrorWorld(t)
	mirrorWorldAdmin(world, "w")
	if _, err := newWorldMirror(t, world, writer).Sync(world.ctx); err != nil {
		t.Fatal(err)
	}
	refId := world.mainRefId(writer)
	older := world.head(refId).GetVersion()
	if _, err := world.device("v", nil).write("ledger/c", []byte("an entry the older copy lacks")); err != nil {
		t.Fatal(err)
	}
	reader := world.device("r", nil)
	hosted := newMirrorHostWorld(t, world, reader)
	hosted.host.Start()
	hosted.awaitRound(0)
	held := hosted.heldCount()
	if version := hosted.heldVersion(); version != older+1 {
		t.Fatalf("the mirror is at version %d, not %d", version, older+1)
	}

	world.loseSite()
	if _, err := world.reseed(writer, &sidecar.EvsReseedArgs{IncidentId: []byte("incident 42"), SignReseed: true}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if _, err := writer.write(fmt.Sprintf("ledger/after-%d", i), []byte("written since")); err != nil {
			t.Fatal(err)
		}
	}
	if version := world.head(refId).GetVersion(); version != older+2 {
		t.Fatalf("the store is at version %d, not %d", version, older+2)
	}
	hosted.leavePlan(sidecar.EvsMirrorEnded)
	for range 2 {
		hosted.advance(sidecar.DefaultEvsMirrorHostSettings().SyncInterval)
	}
	if now := hosted.heldCount(); now != held {
		t.Errorf("the mirror holds %d objects, had %d", now, held)
	}
	if alarms := reader.raised(); len(alarms) != 0 {
		t.Errorf("the mirror's device raised %v", alarms)
	}
	// the question hides nothing: the device's own pin still tells of the lost history wherever it reads the ref
	if _, _, err := reader.read("ledger/after-0"); err == nil || len(reader.raised()) == 0 {
		t.Errorf("a read past a history that is gone: %v, alarms %v", err, reader.raised())
	}
}
