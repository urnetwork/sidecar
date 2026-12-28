//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The erasures of repoId as client reads them, in order, true for one that is unchecked.
func testEvsErasuresUnchecked(t *testing.T, client *sidecar.EvsClient, repoId sidecar.Id) []bool {
	t.Helper()
	erasures, err := client.Repo(repoId).ReadErasures(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	unchecked := []bool{}
	for _, erasure := range erasures {
		unchecked = append(unchecked, erasure.Unchecked)
	}
	return unchecked
}

// A repo of three keys whose owner's laptop and a phone are its admins, over the real engine.
type testErasureJudgedWorld struct {
	*recordEvsWorld
	repoId  sidecar.Id
	phoneId sidecar.Id
	slotId  sidecar.Id
}

func newTestErasureJudgedWorld(t *testing.T) *testErasureJudgedWorld {
	t.Helper()
	world := &testErasureJudgedWorld{recordEvsWorld: newRecordEvsWorld(t), phoneId: sidecar.NewId()}
	var err error
	if world.repoId, err = world.NewRepo(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.Grant(world.repoId, world.phoneId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		t.Fatal(err)
	}
	push := recordEvsWorldPush(world.recordEvsWorld, world.ownerId, "e/1", "e/2", "e/3")
	if _, err := world.For(world.ownerId).Append(t.Context(), world.repoId, push); err != nil {
		t.Fatal(err)
	}
	world.slotId = push.SlotId
	return world
}

// An ERASE of the key at keyIndex, signed by sidecarId now.
func (self *testErasureJudgedWorld) erase(sidecarId sidecar.Id, keyIndex uint32) {
	self.t.Helper()
	self.eraseKeys(sidecarId, &sidecar.RecordSlotKey{SlotId: self.slotId, KeyIndex: keyIndex})
}

func (self *testErasureJudgedWorld) eraseKeys(sidecarId sidecar.Id, keys ...*sidecar.RecordSlotKey) {
	self.t.Helper()
	if _, err := self.For(sidecarId).Erase(self.t.Context(), self.repoId, &sidecar.RecordStreamErase{
		PushId: sidecar.NewEvsPushId(), ErasureId: sidecar.NewId(), Complete: true, Keys: keys,
	}); err != nil {
		self.t.Fatal(err)
	}
}

// Whether each ERASE is unchecked as client reads it.
func (self *testErasureJudgedWorld) want(name string, client *sidecar.EvsClient, unchecked ...bool) {
	self.t.Helper()
	erasures, err := client.Repo(self.repoId).ReadErasures(self.t.Context(), 0)
	if err != nil || len(erasures) != len(unchecked) {
		self.t.Fatalf("%s reads %d erasures, not %d: %v", name, len(erasures), len(unchecked), err)
	}
	for index, erasure := range erasures {
		if erasure.Unchecked != unchecked[index] {
			self.t.Errorf("%s: erasure %d reads unchecked %t", name, index+1, erasure.Unchecked)
		}
	}
}

// Removes the phone as compromised since a position.
func (self *testErasureJudgedWorld) removeCompromised(since uint64) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.compromisedSince[self.phoneId] = since
	}()
	self.remove(self.phoneId)
}

// What this device judged at an ERASE's pin counts from then on, also after a restart; one it reads for the first time
// past the states it was signed at counts by its signer's right today; and a device set up anew, or one whose file is
// gone, older or another chain's, judged less.
func TestEvsErasureCountsByWhatThisDeviceJudged(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	laptopStore, freshStore := sidecartest.NewFakeStore().Root(), sidecartest.NewFakeStore().Root()
	name := "erasures-judged/" + world.repoId.String()
	held := func() []byte {
		reader, err := laptopStore.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	put := func(content []byte) {
		writer, err := laptopStore.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	laptop := world.newClient(world.ownerId, laptopStore)
	world.erase(world.phoneId, 0)
	world.want("the laptop at once", laptop, false)
	older := held()
	world.erase(world.phoneId, 1)
	world.want("the laptop at once", laptop, false, false)
	newer := held()
	world.erase(world.ownerId, 2)
	world.remove(world.phoneId)
	world.authLog.Retain(world.Pin().GetVersion())
	world.want("the laptop past the base", laptop, false, false, false)
	world.want("the laptop restarted", world.newClient(world.ownerId, laptopStore), false, false, false)
	world.want("a device set up anew", world.newClient(world.ownerId, freshStore), true, true, false)
	world.want("that device restarted", world.newClient(world.ownerId, freshStore), true, true, false)
	put(older)
	world.want("the laptop with an older file", world.newClient(world.ownerId, laptopStore), false, true, false)
	put(newer)
	world.want("the laptop with its file again", world.newClient(world.ownerId, laptopStore), false, false, false)
	for _, content := range []string{"", "{", `{"through":2,"chain":"00"}`} {
		put([]byte(content))
		world.want("the laptop with the file "+content, world.newClient(world.ownerId, laptopStore), true, true, false)
	}
}

// A device removed as compromised picks the pin of what it signs afterwards, so a pin from before the compromise says
// nothing, though the state there is still kept: only what a device judged before it learned of the removal counts.
func TestEvsErasureOfACompromisedDeviceCountsOnlyWhereItWasJudgedBefore(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	laptopStore, awayStore := sidecartest.NewFakeStore().Root(), sidecartest.NewFakeStore().Root()
	laptop, away := world.newClient(world.ownerId, laptopStore), world.newClient(world.ownerId, awayStore)
	world.erase(world.phoneId, 0)
	world.want("the laptop before", laptop, false)
	since := world.Pin().GetVersion() + 1
	// from here on the devices learn of an ERASE only with the removal
	world.erase(world.phoneId, 1)
	world.removeCompromised(since)
	world.erase(world.ownerId, 2)
	world.want("the laptop that judged up to the removal", laptop, false, true, false)
	world.want("the laptop restarted", world.newClient(world.ownerId, laptopStore), false, true, false)
	world.want("a device that was away", away, true, true, false)
	world.want("a device set up anew", world.newClient(world.ownerId, sidecartest.NewFakeStore().Root()), true, true, false)
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.compromisedSince[world.phoneId] = 1
		world.publishWithLock(true)
	}()
	world.want("the laptop once the compromise reaches the first", laptop, true, true, false)
}

// The same phone removed without a compromise: what it signs afterwards at a pin whose state is still kept counts, as
// its entries do (decision 706). Written down so that a change of it is seen.
func TestEvsErasureOfARemovedDeviceCountsWhileItsStateIsKept(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	laptop := world.newClient(world.ownerId, sidecartest.NewFakeStore().Root())
	world.erase(world.phoneId, 0)
	world.remove(world.phoneId)
	world.want("the laptop", laptop, false)
}
