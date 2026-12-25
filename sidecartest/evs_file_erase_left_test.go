// File erasures whose device cannot end them, on the real engine (§11.12's file and reconcile rows;
// evs_file_erase_journal.go's stalled, held and erased rows): what a gone device left is ended by another admin's that
// lists it, whatever stands at the path; every key its ERASEs named goes, an index file's too; an erasure whose content
// something else deleted ends; and one of a file whose drop waits is not made to wait.

package sidecartest

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
)

// The label w names m's sidecar from now on, which administers the repo in w's place: w's device has lost its right, and
// a new device of the label is another admin's.
func (self *epochWorld) replaceAdmin() {
	self.signers["w"], self.signers["m"] = self.signers["m"], self.signers["w"]
	self.advance([]string{"w", "v", "m", "r", "d"}, 0, nil)
}

// The state of each erasure device lists of path, oldest first.
func (self *epochDevice) erasureStates(path string) string {
	self.world.t.Helper()
	erasures, err := self.repo.Erasures(self.world.ctx)
	if err != nil {
		self.world.t.Fatal(err)
	}
	states := []string{}
	for _, erasure := range erasures {
		if erasure.Path == path {
			states = append(states, erasure.State)
		}
	}
	return fmt.Sprint(states)
}

// How many unfinished erasures device keeps a record of.
func (self *epochDevice) fileEraseRecordCount() int {
	self.world.t.Helper()
	entries, err := self.store.List("file-erases/")
	if err != nil {
		self.world.t.Fatal(err)
	}
	return len(entries)
}

// w's ERASE has committed and w never comes back, and v's new file at the path is one to keep. An admin who lists the
// repo's erasures once it is stalled has their device end it, and the file stays. A device that may not erase takes up
// nothing, nor does w's own once it lost its right, whose record goes with the erasure.
func TestEvsFileEraseStalledIsTakenUpWhereItIsListedEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	world.replaceAdmin()
	admin := world.format2Device("w")
	if states := admin.erasureStates(path); states != "[rewriting]" || admin.fileEraseRecordCount() != 0 {
		t.Errorf("while its own device may be at it: %s, %d records", states, admin.fileEraseRecordCount())
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	if states := v.erasureStates(path); states != "[stalled]" || v.fileEraseRecordCount() != 0 {
		t.Errorf("on a device that may not erase: %s, %d records", states, v.fileEraseRecordCount())
	}
	admin.erasureStates(path)
	if next, err := admin.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("taken up: due %s, %v", next, err)
	}
	v.requireErased("taken up", 1)
	world.requireReads("taken up", path, []byte("newer"))
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
		t.Errorf("the first device, with no right: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}

	// a later erasure of the path is complete, so the path cannot be erased again, and the device that ran it is gone too
	world = newFileEraseWorld(t)
	w, v = world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if erased, err := world.format2Device("w").eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the new file's erasure: %+v, %v", erased, err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	third := world.format2Device("w")
	if _, err := third.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileErased) {
		t.Fatalf("a path whose newest erasure is complete: %v", err)
	}
	if states := v.erasureStates(path); states != "[stalled done]" {
		t.Fatalf("before it is taken up: %s", states)
	}
	third.erasureStates(path)
	if next, err := third.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("under a complete one: due %s, %v", next, err)
	}
	v.requireErased("under a complete one", 2)
}

// Two devices are gone, each with an erasure of the path whose ERASE has committed. The one that erases the path again
// carries the newest on, and takes up the one before it.
func TestEvsFileEraseTakesUpTheEarlierOfTwoLeftEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	world.format2Device("w").eraseFileCutOff(path)
	third := world.format2Device("w")
	if erased, err := third.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the path erased again: %+v, %v", erased, err)
	}
	// evs holds a push back while it keeps all the refusals of the ref it may: it just refused to destroy gone keys again
	world.clock.Advance(time.Minute)
	if next, err := third.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("the earlier one: due %s, %v", next, err)
	}
	v.requireErased("both", 2)
}

// An ERASE whose note names a file, under an id that is not that file's erasure's, is no erasure a person confirmed of
// it: nobody takes it up, and the removed file it names keeps its versions.
func TestEvsFileEraseTakesUpNoNoteOfAnotherIdEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	path, other := "team/kept.txt", "team/other.txt"
	if _, err := w.write(path, []byte("kept")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.write(other, []byte("other")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.write(path, nil); err != nil {
		t.Fatal(err)
	}
	keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{other})
	if err != nil {
		t.Fatal(err)
	}
	note := fmt.Sprintf("ur-file-erasure\n%s\n1 3\n%s", world.mainRefId(w), path)
	if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: sidecar.NewId(), Keys: keys, Note: []byte(note)}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	if states := w.erasureStates(path); states != "[stalled]" {
		t.Fatalf("the note's file is listed %s", states)
	}
	if _, err := w.client.ResumeFileErasures(world.ctx); err != nil {
		t.Fatal(err)
	}
	keys, err = w.repo.SlotKeysOf(world.ctx, nil, []string{path})
	if err != nil || len(keys) != 1 || world.slotKeyCount(keys[0].SlotId) == 0 {
		t.Fatalf("the removed file's keys are gone: %v, %v", keys, err)
	}
}

// An erasure's later ERASEs destroy the old keys of the index files that held the file. One whose slot evs could not
// rewrite after the commit leaves such a key: the erasure's next try names it to evs again, as it does the file's own.
func TestEvsFileEraseFinishesEachEraseItCommittedEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	for _, complete := range []bool{false, true} {
		t.Logf("Case the last ERASE complete: %t", complete)
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		if _, err := w.write(path, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		// stands for an index file's old version
		if _, err := w.write("team/index.bin", []byte("postings")); err != nil {
			t.Fatal(err)
		}
		keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{"team/index.bin"})
		if err != nil || len(keys) != 1 {
			t.Fatalf("%d keys: %v", len(keys), err)
		}
		w.eraseFileCutOff(path)
		if _, err := world.host.Blobs.Faults().Add(&FaultPlan{
			Op: FaultOpPut, KeyPrefix: evsservice.SlotKey(world.repoId, keys[0].SlotId), Result: FailBeforeApply, Repeat: -1,
		}); err != nil {
			t.Fatal(err)
		}
		erasureId := v.onlyErasure().ErasureId
		if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: erasureId, Keys: keys, Complete: complete}); err == nil || world.slotKeyCount(keys[0].SlotId) == 0 {
			t.Fatalf("an ERASE whose slot was not rewritten: %v", err)
		}
		world.host.Blobs.Faults().Clear()
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || 0 < world.slotKeyCount(keys[0].SlotId) {
			t.Errorf("the next try: due %s, %v, %d keys left", next, err, world.slotKeyCount(keys[0].SlotId))
		}
		v.requireErased("after the next try", 1)
	}
}
