//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// An ERASE of a device removed since, at a position no state retains any more, over the real client and the real engine:
// evs takes one when it helps whoever holds the removed device's key, and a reader can't tell it from one signed in
// time.

package sidecar_test

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The world's vault with its owner's laptop and a phone, each a consented admin, until the phone is removed.
type testEraseUncheckedWorld struct {
	*recordEvsWorld
	repoId  sidecar.Id
	phoneId sidecar.Id
	auth    *sidecartest.FakeRecordAuth
	// the record's states, each from the position of the world's log it was made at
	views []*testEraseUncheckedAuth
}

// The record's state at a position of the world's log, whose pins its entries name.
type testEraseUncheckedAuth struct {
	sidecar.RecordAuthView
	world *testEraseUncheckedWorld
	pin   *bridge.AuthPin
}

func (self *testEraseUncheckedAuth) Pin() *bridge.AuthPin {
	return self.pin
}

func (self *testEraseUncheckedAuth) At(pin *bridge.AuthPin) (sidecar.RecordAuthView, error) {
	_, err := self.world.authLog.Tip().At(pin)
	switch {
	case errors.Is(err, sidecar.ErrGkmAuthNotRetained):
		return nil, sidecar.ErrRecordAuthNotRetained
	case errors.Is(err, sidecar.ErrGkmAuthAhead):
		return nil, sidecar.ErrRecordAuthAhead
	case err != nil:
		return nil, sidecar.ErrRecordAuthOffChain
	}
	return self.world.authAt(pin), nil
}

// No entry of these tests was ingested, whose declared position alone is asked for here.
func (self *testEraseUncheckedAuth) AtPosition(version uint64) (sidecar.RecordAuthView, error) {
	return nil, sidecar.ErrRecordAuthNotRetained
}

func newTestEraseUncheckedWorld(t *testing.T) *testEraseUncheckedWorld {
	t.Helper()
	world := &testEraseUncheckedWorld{recordEvsWorld: newRecordEvsWorld(t), phoneId: sidecar.NewId(), auth: sidecartest.NewFakeRecordAuth()}
	var err error
	if world.repoId, err = world.NewRepo(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.Grant(world.repoId, world.phoneId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		t.Fatal(err)
	}
	world.admit(world.ownerId, world.phoneId)
	return world
}

// The record's state with deviceIds the vault's devices.
func (self *testEraseUncheckedWorld) admit(deviceIds ...sidecar.Id) {
	fixture := &sidecartest.FakeRecordAuthFixture{
		IdentityKeys: map[sidecar.Id][]byte{}, Members: map[sidecar.Id]sidecar.Id{}, Vaults: map[sidecar.Id]sidecar.Id{self.memberId: self.repoId},
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{
			self.repoId: {Readers: deviceIds, Writers: deviceIds, Admins: deviceIds, Consented: deviceIds},
		},
	}
	for _, sidecarId := range []sidecar.Id{self.ownerId, self.phoneId} {
		fixture.IdentityKeys[sidecarId], fixture.Members[sidecarId] = self.signer(sidecarId).PublicKey(), self.memberId
	}
	self.views = append(self.views, &testEraseUncheckedAuth{RecordAuthView: self.auth.Append(fixture), world: self, pin: self.Pin()})
}

// The record's state at pin: the newest made at it or before.
func (self *testEraseUncheckedWorld) authAt(pin *bridge.AuthPin) *testEraseUncheckedAuth {
	view := self.views[0]
	for _, made := range self.views {
		if made.pin.GetVersion() <= pin.GetVersion() {
			view = made
		}
	}
	return &testEraseUncheckedAuth{RecordAuthView: view.RecordAuthView, world: self, pin: pin}
}

// A device's record over its own evs client.
func (self *testEraseUncheckedWorld) open(sidecarId sidecar.Id) *sidecar.SidecarRecord {
	self.t.Helper()
	signer, store := self.signer(sidecarId), sidecartest.NewFakeStore().Root()
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId: sidecarId, IdentityPublicKey: signer.PublicKey(), Sign: signer.Sign, Store: store, Spool: newTestRecordSpool(), Clock: self.clock,
		Streams: self.streamsOn(sidecarId, self.newClient(sidecarId, sidecartest.NewFakeStore().Root()), store),
		Auth: func() sidecar.RecordAuthView {
			return self.authAt(self.Pin())
		},
		Settings: sidecar.DefaultSidecarSettings().Record,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return record
}

// How many of the entries' keys evs still holds.
func (self *testEraseUncheckedWorld) keyCount(entries []*sidecar.RecordReadEntry) int {
	self.t.Helper()
	keyCount := 0
	for _, entry := range entries {
		for _, entryCopy := range entry.Copies {
			slot, err := self.For(self.ownerId).ReadSlot(self.t.Context(), self.repoId, entryCopy.SlotId)
			if code, ok := sidecar.RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
				// a slot none of whose keys is left
				continue
			}
			if err != nil {
				self.t.Fatal(err)
			}
			for _, row := range slot.Rows {
				if row.KeyIndex == entryCopy.KeyIndex {
					keyCount += 1
				}
			}
		}
	}
	return keyCount
}

// The phone's ERASE destroys one key and its note names the whole vault. The laptop, in good standing, learns of it
// after the phone's removal, and its own passes must not destroy the rest for it.
func TestRecordEraseOfARemovedDeviceIsNotCarriedOn(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseUncheckedWorld(t)
	laptop := world.open(world.ownerId)
	for _, text := range []string{"first", "second", "third"} {
		testRecordAppend(t, laptop, testRecordNote(nil, text))
	}
	if err := laptop.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := laptop.Reader().Sync(ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	entries := laptop.Reader().Entries(world.repoId)
	if len(entries) != 3 || world.keyCount(entries) != 3 {
		t.Fatalf("%d entries with %d keys before the ERASE", len(entries), world.keyCount(entries))
	}
	erasureId := sidecar.NewId()
	body := &protocol.ErasureBody{ErasureId: erasureId.Bytes(), Reason: uint32(sidecar.RecordErasureReasonPerson)}
	for _, entry := range entries {
		body.EntryIds = append(body.EntryIds, entry.EntryId.Bytes())
	}
	note, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.For(world.phoneId).Erase(ctx, world.repoId, &sidecar.RecordStreamErase{
		PushId: sidecar.NewEvsPushId(), ErasureId: erasureId, Complete: true, SealedNote: note,
		Keys: []*sidecar.RecordSlotKey{{SlotId: entries[0].Copies[0].SlotId, KeyIndex: entries[0].Copies[0].KeyIndex}},
	}); err != nil {
		t.Fatal(err)
	}
	world.remove(world.phoneId)
	world.admit(world.ownerId)
	world.authLog.Retain(world.Pin().GetVersion())
	if results, err := laptop.Eraser().EraseLateCopies(ctx, world.repoId); err != nil || len(results) != 0 {
		t.Errorf("the laptop carried on %d erasures of the removed phone: %v", len(results), err)
	}
	if keyCount := world.keyCount(entries); keyCount != 2 {
		t.Errorf("%d of the two keys the phone's ERASE left still stand", keyCount)
	}
}

// A BASE takes entry files out of a stream for good where they have expired. The phone's takes two whose keys stand, and
// is then no more to be told from one signed in time: a device that reads the vault for the first time finds them all
// the same. The laptop's own, an admin still, takes its file.
func TestRecordBaseOfARemovedDeviceTakesNothingFromAReader(t *testing.T) {
	ctx := t.Context()
	for _, c := range []struct {
		name  string
		phone bool
		seqs  []uint64
		reads int
	}{
		{name: "the removed phone's", phone: true, seqs: []uint64{1, 3}, reads: 3},
		{name: "the laptop's", seqs: []uint64{3}, reads: 2},
	} {
		world := newTestEraseUncheckedWorld(t)
		laptop := world.open(world.ownerId)
		for _, text := range []string{"first", "second", "third"} {
			testRecordAppend(t, laptop, testRecordNote(nil, text))
		}
		if err := laptop.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		signerId := world.ownerId
		if c.phone {
			signerId = world.phoneId
		}
		paths := []string{}
		for _, n := range c.seqs {
			path, err := sidecar.RecordStreamPath(n)
			if err != nil {
				t.Fatal(err)
			}
			paths = append(paths, path)
		}
		client := world.newClient(signerId, sidecartest.NewFakeStore().Root())
		if _, err := client.Repo(world.repoId).Base(ctx, &sidecar.EvsBaseArgs{RefName: sidecar.RecordStreamRefName(world.ownerId), Paths: paths}); err != nil {
			t.Fatalf("%s BASE: %v", c.name, err)
		}
		world.remove(world.phoneId)
		world.admit(world.ownerId)
		world.authLog.Retain(world.Pin().GetVersion())

		fresh := world.open(world.ownerId)
		if err := fresh.Reader().Sync(ctx, world.repoId); err != nil {
			t.Fatalf("%s BASE: %v", c.name, err)
		}
		entries := fresh.Reader().Entries(world.repoId)
		live := 0
		for _, entry := range entries {
			if entry.State == sidecar.RecordEntryLive {
				live += 1
			}
		}
		if live != c.reads {
			t.Errorf("%s BASE leaves %d of %d entries to read, not %d", c.name, live, len(entries), c.reads)
			for _, entry := range fresh.Reader().EntriesApart(world.repoId) {
				t.Logf("apart: seq %d %s, right %v", entry.Seq, entry.State, entry.Right)
			}
			for _, count := range fresh.Reader().UnshownCounts(world.repoId) {
				t.Logf("not shown: %+v", *count)
			}
			streams, isKnown := fresh.Reader().Streams(world.repoId)
			for _, stream := range streams {
				t.Logf("stream: %+v, %t", *stream, isKnown)
			}
		}
	}
}
