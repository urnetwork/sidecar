//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A mount that goes on past a site loss (evs_local_reseeded.go).

import (
	"fmt"
	"testing"
	"time"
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
