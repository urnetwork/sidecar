//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A mount that goes on past a site loss (evs_local_reseeded.go).

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Has the device take main's EvsReseed to version with chain, as its read of the shorter history does
// (EvsVerifier.AcceptReseed), and answers when it did.
func evsLocalReseededTestTake(t *testing.T, device *evsTestDevice, version uint64, chain [32]byte) time.Time {
	t.Helper()
	at := device.test.client.clock.Now()
	evsLocalReseededTestTakeAt(t, device, version, chain, at)
	return at
}

// evsLocalReseededTestTake at a time of the device's clock.
func evsLocalReseededTestTakeAt(t *testing.T, device *evsTestDevice, version uint64, chain [32]byte, at time.Time) {
	t.Helper()
	pin := &EvsPin{RepoId: device.publisher.writer.world.repoId, RefId: device.publisher.ref("main").refId, Version: version, Chain: chain, PinnedAt: at}
	if err := device.test.client.pins.lowerByReseed(pin, []byte("incident"), at, 1); err != nil {
		t.Fatal(err)
	}
}

// The world as a site loss leaves it, and the publisher as another device, which goes on from main's tip there.
func evsLocalReseededTestLose(t *testing.T, publisher *evsTestPublisher, survived *evsTestWorldSnapshot, tip EvsGitOid) {
	t.Helper()
	publisher.writer.world.restore(survived)
	evsLocalImportedTestPublisher(t, publisher)
	publisher.state = &evsTestSourceState{refs: map[Id]*EvsGitSourceRef{}}
	version, _ := publisher.writer.world.head()
	publisher.apply("main", version, &tip)
}

// Publishes main to a commit of content on parents.
func evsLocalReseededTestPublish(t *testing.T, publisher *evsTestPublisher, content string, parents ...EvsGitOid) EvsGitOid {
	t.Helper()
	oid := publisher.commit(map[string]string{"plan.md": content}, parents...)
	if _, err := publisher.publish("main", &oid); err != nil {
		t.Fatal(err)
	}
	return oid
}

// The device's main stands at tip and version as evs's head, with nothing alarmed.
func evsLocalReseededTestStands(t *testing.T, device *evsTestDevice, label string, version uint64, tip EvsGitOid) {
	t.Helper()
	if local := device.local("refs/heads/main"); local == nil || *local != tip {
		t.Errorf("%s: main is %v, want %v", label, local, tip)
	}
	if ref := device.ref("main"); ref.Version != version || !evsOidEqual(ref.AppliedTip, &tip) || ref.StuckAt != 0 {
		t.Errorf("%s: the record: %+v", label, ref)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("%s: alarms %+v", label, alarms)
	}
}

// A mount that applied versions a site loss took goes on with what evs holds: its branch stands at the re-seeded tip,
// and the commits evs lost are on a conflict branch, queued to be published. The loss starts it again once.
func TestEvsLocalSyncGoesOnPastASiteLoss(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	survived := world.snapshot()
	version, chain := world.head()
	c2 := publisher.commit(map[string]string{"plan.md": "plan evs lost\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	if local := device.local("refs/heads/main"); local == nil || *local != c2 {
		t.Fatalf("main before the loss is %v", local)
	}

	world.restore(survived)
	at, mainId := evsLocalReseededTestTake(t, device, version, chain), publisher.ref("main").refId
	for range 2 {
		device.replay("main")
		if local := device.local("refs/heads/main"); local == nil || *local != c1 {
			t.Fatalf("main after the loss is %v", local)
		}
	}
	if ref := device.ref("main"); ref.Version != version || !evsOidEqual(ref.Tip, &c1) || !evsOidEqual(ref.AppliedTip, &c1) || ref.StuckAt != 0 {
		t.Errorf("the record after the loss: %+v", ref)
	}
	branches, err := device.engine.ConflictBranches(t.Context())
	if err != nil || len(branches) != 1 {
		t.Fatalf("the conflict branches %q %v", branches, err)
	}
	if kept := device.local(evsGitBranchPrefix + string(branches[0])); kept == nil || *kept != c2 {
		t.Errorf("the commits evs lost are at %v", kept)
	}
	branchId, err := device.engine.repo.resolveRefId(t.Context(), branches[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if journal, err := device.engine.state.journal(branchId); err != nil || len(journal.Updates) != 1 ||
		journal.Updates[0].State != EvsJournalLocal || journal.Updates[0].New != c2.String() {
		t.Errorf("the queue of the commits evs lost: %+v %v", journal, err)
	}
	if kept := device.local(evsLocalLostRef(at.UnixMilli(), mainId)); kept == nil || *kept != c2 {
		t.Errorf("the tip evs lost is kept at %v", kept)
	}
	if held := device.local(evsLocalEvsRefPrefix + evsUrlId(mainId)); held == nil || *held != c1 {
		t.Errorf("the mount says evs holds %v", held)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("a site loss alarmed: %+v", alarms)
	}
}

// A device with a mount of the publisher's repo, which reads evs through handler.
func evsLocalReseededTestDevice(t *testing.T, publisher *evsTestPublisher, handler http.Handler, name string) *evsTestDevice {
	t.Helper()
	world := publisher.writer.world
	test := evsTestReaderThrough(t, world, handler, newEvsTestStore(t), world.gkm, evsTestId(name))
	mounts, err := NewEvsMounts(test.client, t.TempDir(), evsTestGitRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	mount, err := mounts.Add(t.Context(), world.repoId, &EvsMountArgs{AgentLabel: name})
	if err != nil {
		t.Fatal(err)
	}
	return &evsTestDevice{t: t, publisher: publisher, test: test, mounts: mounts, mount: mount, engine: mount.Sync()}
}

// Replays main to version, below evs's head: the mount stands there, and the device's pin where it stood.
func (self *evsTestDevice) replayMainTo(version uint64) {
	self.t.Helper()
	repoId, refId, pins := self.publisher.writer.world.repoId, self.publisher.ref("main").refId, self.test.client.pins
	before, _, err := pins.Pin(repoId, refId)
	if err != nil {
		self.t.Fatal(err)
	}
	release, err := self.engine.takeReplaySlot(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	defer release()
	if _, err := self.engine.replayWithSlot(self.t.Context(), refId, version, map[Id]bool{}); err != nil {
		self.t.Fatal(err)
	}
	if pin, _, err := pins.Pin(repoId, refId); err != nil || pin.Version != before.Version || self.ref("main").Version != version {
		self.t.Fatalf("the mount stands at %+v with the pin %+v, %v", self.ref("main"), pin, err)
	}
}

// A mount whose replay stopped part way applied more than the device has pinned. A site loss between the two lowers no
// pin, and the mount goes on past it all the same, once evs serves the ref's EvsReseed; with none, or one another device
// than a repo admin's signed, evs's head stays refused.
func TestEvsLocalSyncGoesOnPastASiteLossBelowWhatItApplied(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	world.config.repo.Admins = append(world.config.repo.Admins, &protocol.AclRepoAdminRow{SidecarId: world.signer.sidecarId.Bytes()})
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	c2 := publisher.commit(map[string]string{"plan.md": "plan evs lost\n"}, c1)
	c3 := publisher.commit(map[string]string{"plan.md": "plan evs lost, again\n"}, c2)
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	survived := world.snapshot()
	version, chain := world.head()
	site := &evsTestReseededWorld{world: world}
	device := evsLocalReseededTestDevice(t, publisher, site, "device b")
	device.replay("main")
	for _, tip := range []EvsGitOid{c2, c3} {
		if _, err := publisher.publish("main", &tip); err != nil {
			t.Fatal(err)
		}
	}
	device.replayMainTo(version + 1)

	world.restore(survived)
	mainId := publisher.ref("main").refId
	for _, sign := range []EvsSignFunction{nil, newEvsTestSigner("a stranger").sign} {
		if sign != nil {
			statement, err := SignEvsReseed(sign, world.repoId, mainId, version, chain, []byte("incident"))
			if err != nil {
				t.Fatal(err)
			}
			site.serve(statement)
		}
		if err := device.engine.Replay(t.Context(), mainId); !errors.Is(err, ErrEvsHeadForked) {
			t.Fatalf("a head below what the mount applied, with no statement of an admin's: %v", err)
		}
	}
	statement, err := SignEvsReseed(world.signer.sign, world.repoId, mainId, version, chain, []byte("incident"))
	if err != nil {
		t.Fatal(err)
	}
	site.serve(statement)
	for range 2 {
		device.replay("main")
		if local := device.local("refs/heads/main"); local == nil || *local != c1 {
			t.Fatalf("main after the loss is %v", local)
		}
	}
	if ref := device.ref("main"); ref.Version != version || !evsOidEqual(ref.Tip, &c1) || ref.PastLossMs == 0 {
		t.Errorf("the record after the loss: %+v", ref)
	} else if kept := device.local(evsLocalLostRef(ref.PastLossMs, mainId)); kept == nil || *kept != c2 {
		t.Errorf("the tip evs lost is kept at %v", kept)
	}
	if pin, _, err := device.test.client.pins.Pin(world.repoId, mainId); err != nil || pin.Version != version || pin.Loss != nil {
		t.Errorf("the pin after the loss: %+v %v", pin, err)
	}
}

// Where another device pushed the lost commits again before the mount came back, and more after them, its branch
// follows: no version on the way to evs's head is taken for a divergence, though the mount applies one at a time.
func TestEvsLocalSyncFollowsLostCommitsPushedAgain(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	survived := world.snapshot()
	version, chain := world.head()
	c2 := publisher.commit(map[string]string{"plan.md": "plan evs lost\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.test.client.settings.ReplayBatchVersionCount = 1
	device.replay("main")

	world.restore(survived)
	evsLocalImportedTestPublisher(t, publisher)
	publisher.state = &evsTestSourceState{refs: map[Id]*EvsGitSourceRef{}}
	publisher.apply("main", version, &c1)
	evsLocalReseededTestTake(t, device, version, chain)
	c3 := publisher.commit(map[string]string{"plan.md": "plan three\n"}, c2)
	for _, tip := range []EvsGitOid{c2, c3} {
		if _, err := publisher.publish("main", &tip); err != nil {
			t.Fatal(err)
		}
	}
	device.replay("main")
	if local := device.local("refs/heads/main"); local == nil || *local != c3 {
		t.Fatalf("main after the lost commits came again is %v", local)
	}
	if conflicts := device.test.eventsOf(SidecarEventEvsConflict); len(conflicts) != 0 {
		t.Errorf("conflicts %+v", conflicts)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %+v", alarms)
	}
}

// A push this device sent on a version a site loss took is dead at once, whatever evs's head is since, so what waits
// behind it goes on; one sent on the history that stands is still waited for.
func TestEvsLocalResolveEndsAPushWhoseBaseASiteLossTook(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	survived := world.snapshot()
	version, chain := world.head()
	c2 := publisher.commit(map[string]string{"plan.md": "plan evs lost\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	lostVersion, lostChain := world.head()
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	receiver, refId := device.mount.receiver, publisher.ref("main").refId
	sent := device.test.client.clock.Now()
	attempt := &EvsJournalAttempt{
		Through: 1, PushId: evsTestId("a push with no answer"), BaseVersion: lostVersion, BaseChain: evsStatementHashText(lostChain),
		TimeMs: sent.UnixMilli(),
	}

	world.restore(survived)
	at := evsLocalReseededTestTake(t, device, version, chain)
	head, err := device.engine.repo.pinnedHead(t.Context(), refId)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := receiver.judgeAttempt(t.Context(), refId, head, attempt, at); err != nil || outcome != evsJournalDead {
		t.Fatalf("a push on a lost version: %v %v", outcome, err)
	}
	after := &EvsJournalAttempt{
		Through: 1, PushId: evsTestId("a push after the loss"), BaseVersion: version, BaseChain: evsStatementHashText(chain),
		TimeMs: at.UnixMilli() + 1,
	}
	if outcome, err := receiver.judgeAttempt(t.Context(), refId, head, after, at); err != nil || outcome != evsJournalPending {
		t.Fatalf("a push on the history that stands: %v %v", outcome, err)
	}

	// the head goes on past the lost version
	evsLocalImportedTestPublisher(t, publisher)
	publisher.state = &evsTestSourceState{refs: map[Id]*EvsGitSourceRef{}}
	publisher.apply("main", version, &c1)
	tip := c1
	for _, content := range []string{"plan two\n", "plan three\n"} {
		tip = publisher.commit(map[string]string{"plan.md": content}, tip)
		if _, err := publisher.publish("main", &tip); err != nil {
			t.Fatal(err)
		}
	}
	if head, err = device.engine.repo.pinnedHead(t.Context(), refId); err != nil || head.Version <= lostVersion {
		t.Fatalf("the head after the loss: %+v %v", head, err)
	}
	if outcome, err := receiver.judgeAttempt(t.Context(), refId, head, attempt, at); err != nil || outcome != evsJournalDead {
		t.Fatalf("a push on a lost version, evs's head past it: %v %v", outcome, err)
	}
}

// A second loss starts the record again though the device's clock was set back between the two, so that the second is
// the older by its time.
func TestEvsLocalSyncGoesOnPastALossWhoseClockWasSetBack(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	c1 := evsLocalReseededTestPublish(t, publisher, "plan one\n")
	first := world.snapshot()
	firstVersion, firstChain := world.head()
	c2 := evsLocalReseededTestPublish(t, publisher, "plan two\n", c1)
	second := world.snapshot()
	secondVersion, secondChain := world.head()
	evsLocalReseededTestPublish(t, publisher, "plan three\n", c2)
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")

	at := device.test.client.clock.Now()
	world.restore(second)
	evsLocalReseededTestTakeAt(t, device, secondVersion, secondChain, at)
	device.replay("main")
	evsLocalReseededTestStands(t, device, "the first loss", secondVersion, c2)

	world.restore(first)
	evsLocalReseededTestTakeAt(t, device, firstVersion, firstChain, at.Add(-time.Hour))
	for range 2 {
		device.replay("main")
	}
	evsLocalReseededTestStands(t, device, "the second loss", firstVersion, c1)
	if kept := device.local(evsLocalLostRef(at.Add(-time.Hour).UnixMilli(), publisher.ref("main").refId)); kept == nil || *kept != c2 {
		t.Errorf("the tip the second loss took is kept at %v", kept)
	}
}

// Two losses came while the mount ran nothing, and the pin keeps the second alone, which left standing the version the
// mount had applied, by another push than the one the first took. The record starts again all the same, and a push made
// on the lost one is dead, whether evs's head is that version or past it.
func TestEvsLocalSyncGoesOnPastALossALaterOneHides(t *testing.T) {
	for _, c := range []struct {
		label string
		// pushes after the second loss
		moreCount int
	}{
		{label: "evs's head is the version applied"},
		{label: "evs's head is past it", moreCount: 1},
	} {
		publisher := newEvsTestPublisher(t)
		world := publisher.writer.world
		c1 := evsLocalReseededTestPublish(t, publisher, "plan one\n")
		first := world.snapshot()
		firstVersion, firstChain := world.head()
		lost := evsLocalReseededTestPublish(t, publisher, "plan evs lost\n", c1)
		lostVersion, lostChain := world.head()
		device := newEvsTestDevice(t, publisher, "device b")
		device.replay("main")
		sent := device.test.client.clock.Now()
		mainId, pins := publisher.ref("main").refId, device.test.client.pins

		evsLocalReseededTestLose(t, publisher, first, c1)
		evsLocalReseededTestTakeAt(t, device, firstVersion, firstChain, sent.Add(time.Minute))
		tip := evsLocalReseededTestPublish(t, publisher, "plan two\n", c1)
		second := world.snapshot()
		secondVersion, secondChain := world.head()
		if secondVersion != lostVersion {
			t.Fatalf("%s: the second loss leaves version %d, the first took %d", c.label, secondVersion, lostVersion)
		}
		evsLocalReseededTestPublish(t, publisher, "plan the second loss took\n", tip)
		// a read of the repo outside the mount
		from, fromChain := world.head()
		if err := pins.Raise(&EvsPin{RepoId: world.repoId, RefId: mainId, Version: from, Chain: fromChain}); err != nil {
			t.Fatal(err)
		}
		evsLocalReseededTestLose(t, publisher, second, tip)
		at := sent.Add(2 * time.Minute)
		evsLocalReseededTestTakeAt(t, device, secondVersion, secondChain, at)
		for range c.moreCount {
			tip = evsLocalReseededTestPublish(t, publisher, "plan after the second loss\n", tip)
		}

		head, err := device.engine.repo.pinnedHead(t.Context(), mainId)
		if err != nil {
			t.Fatal(err)
		}
		for _, attempt := range []struct {
			chain [32]byte
			want  evsJournalOutcome
		}{{chain: lostChain, want: evsJournalDead}, {chain: secondChain, want: evsJournalPending}} {
			if attempt.want == evsJournalPending && c.moreCount != 0 {
				// another push has its version
				attempt.want = evsJournalDead
			}
			outcome, err := device.mount.receiver.judgeAttempt(t.Context(), mainId, head, &EvsJournalAttempt{
				Through: 1, PushId: evsTestId("a push with no answer"), BaseVersion: lostVersion, BaseChain: evsStatementHashText(attempt.chain),
				TimeMs: sent.UnixMilli(),
			}, sent.Add(3*time.Minute))
			if err != nil || outcome != attempt.want {
				t.Errorf("%s: a push on the chain %x: %v %v, want %v", c.label, attempt.chain[:4], outcome, err, attempt.want)
			}
		}

		for range 2 {
			device.replay("main")
		}
		evsLocalReseededTestStands(t, device, c.label, secondVersion+uint64(c.moreCount), tip)
		if kept := device.local(evsLocalLostRef(at.UnixMilli(), mainId)); kept == nil || *kept != lost {
			t.Errorf("%s: the tip evs lost is kept at %v", c.label, kept)
		}
	}
}

// A mount stopped on its way to the head a first loss left, which a second loss took, settles at the head this one left:
// its branch goes on, and does not wait for evs to pass a head it no longer has. So it does where the device's pin had
// not reached the head taken, which leaves it no loss to go on past.
func TestEvsLocalSyncSettlesAtTheHeadALaterLossLeft(t *testing.T) {
	for _, pinned := range []bool{true, false} {
		publisher := newEvsTestPublisher(t)
		world := publisher.writer.world
		c1 := evsLocalReseededTestPublish(t, publisher, "plan one\n")
		first := world.snapshot()
		firstVersion, firstChain := world.head()
		evsLocalReseededTestPublish(t, publisher, "plan evs lost, again\n", evsLocalReseededTestPublish(t, publisher, "plan evs lost\n", c1))
		device := newEvsTestDevice(t, publisher, "device b")
		device.replay("main")
		mainId, at := publisher.ref("main").refId, device.test.client.clock.Now()

		evsLocalReseededTestLose(t, publisher, first, c1)
		evsLocalReseededTestTakeAt(t, device, firstVersion, firstChain, at)
		tip := evsLocalReseededTestPublish(t, publisher, "plan three\n", evsLocalReseededTestPublish(t, publisher, "plan two\n", c1))
		second := world.snapshot()
		secondVersion, secondChain := world.head()
		evsLocalReseededTestPublish(t, publisher, "plan the second loss took\n", tip)
		lastVersion, lastChain := world.head()
		func() {
			release, err := device.engine.takeReplaySlot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if _, err := device.engine.replayWithSlot(t.Context(), mainId, firstVersion+1, map[Id]bool{}); err != nil {
				t.Fatal(err)
			}
		}()
		if ref := device.ref("main"); ref.Version != firstVersion+1 || ref.SettleFrom != lastVersion {
			t.Fatalf("pinned %t: the record of the stopped replay: %+v", pinned, ref)
		}

		if pinned {
			if err := device.test.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: mainId, Version: lastVersion, Chain: lastChain}); err != nil {
				t.Fatal(err)
			}
		}
		world.restore(second)
		if pinned {
			evsLocalReseededTestTakeAt(t, device, secondVersion, secondChain, at.Add(time.Minute))
		}
		device.replay("main")
		evsLocalReseededTestStands(t, device, fmt.Sprintf("the second loss, pinned %t", pinned), secondVersion, tip)
	}
}
