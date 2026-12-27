//go:build !js

// What a hold leaves on this device goes once the hold ends, with no later entry to carry it (record_batch.go): in the
// order of its headers, in a push of its own, once, over a restart, a store that is away and an answer that was lost; and
// while the hold stands nothing of it goes, whatever else happens. A test steps the loop with Flush, so nothing here waits
// for a clock.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// The body path of each counter.
func testRecordBodyPaths(t *testing.T, counters ...uint64) []string {
	t.Helper()
	paths := []string{}
	for _, counter := range counters {
		path, err := RecordBodyPath(counter)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	return paths
}

// A record on store, as at a start, whose hold answers held from before its first pass.
func (self *testRecordBodyWorld) recordHolding(t *testing.T, store SidecarStore, held *bool) (*SidecarRecord, error) {
	t.Helper()
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId:         self.writerId,
		IdentityPublicKey: testIdentityPublicKey(self.key),
		Store:             store,
		Sign:              testRecordSigner(self.writerId, self.key),
		Streams:           self.streams,
		Auth:              func() RecordAuthView { return self.auth },
		Settings:          defaultSidecarRecordSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	record.SetBodyHold(func(Id) bool { return *held })
	return record, errors.Join(record.PrepareDirectWrites(t.Context()), record.Flush(t.Context()))
}

// recordHolding's record with one session body of each size pushed as its header alone.
func (self *testRecordBodyWorld) heldRecord(t *testing.T, store SidecarStore, held *bool, sizes ...int) *SidecarRecord {
	t.Helper()
	record, err := self.recordHolding(t, store, held)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range sizes {
		if _, err := record.Writer().Append(testRecordBodyDraft(BlobOf(make([]byte, size)))); err != nil {
			t.Fatal(err)
		}
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	self.checkHeld(t, record, len(sizes))
	for _, push := range self.streams.pushes {
		if len(push.bodies) != 0 {
			t.Fatalf("a held body left at %v", push.bodyPaths)
		}
	}
	return record
}

// Fails t unless record holds count bodies.
func (self *testRecordBodyWorld) checkHeld(t *testing.T, record *SidecarRecord, count int) {
	t.Helper()
	if seqs, err := record.HeldBodies(self.auth.logId); err != nil || len(seqs) != count {
		t.Fatalf("the bodies held: %v, %v, want %d", seqs, err, count)
	}
}

// Fails t unless push carries the bodies of counters alone, in that order, each the one its header commits to.
func testRecordBodiesAlone(t *testing.T, push *testRecordBodyPush, counters ...uint64) {
	t.Helper()
	if len(push.entries) != 0 || push.slotted || !slices.Equal(push.bodyPaths, testRecordBodyPaths(t, counters...)) {
		t.Fatalf("a push of %d entries, a slot %t, the bodies at %v, want those of %v alone", len(push.entries), push.slotted, push.bodyPaths, counters)
	}
	for path, checked := range push.bodies {
		if checked.err != nil {
			t.Fatalf("the body at %s: %v", path, checked.err)
		}
	}
}

// Held while the hold stands, however often the loop runs; gone in one push, in order, the first time it runs after.
func TestRecordHeldBodiesLeaveAloneOnceTheHoldEnds(t *testing.T) {
	world, store, held := newTestRecordBodyWorld(), testRecordStore(t), true
	record := world.heldRecord(t, store, &held, 4096, 1024, 2048)
	headers := len(world.streams.pushes)
	for range 3 {
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	world.checkHeld(t, record, 3)
	if _, ok := record.writer.nextWake(); ok {
		t.Fatal("a held body asks the clock to wake the loop")
	}
	if len(world.streams.attempts) != headers {
		t.Fatalf("%d pushes were tried while the hold stood", len(world.streams.attempts)-headers)
	}

	held = false
	for range 2 {
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(world.streams.pushes) != headers+1 || len(world.streams.attempts) != headers+1 {
		t.Fatalf("%d pushes for what was held, want one", len(world.streams.attempts)-headers)
	}
	testRecordBodiesAlone(t, world.streams.pushes[headers], 1, 2, 3)
	world.checkHeld(t, record, 0)
	testRecordBodyFilesGone(t, store, recordHeldBodyDirectory, recordHeldBodyFileDirectory, recordPlanDirectory)

	// the counter went on: the next entry stands after those whose bodies went
	if _, err := record.Writer().Append(testRecordBodyNote()); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	next, err := RecordStreamPath(4)
	if err != nil {
		t.Fatal(err)
	}
	if last := world.streams.pushes[len(world.streams.pushes)-1]; !slices.Equal(last.entries, []string{next}) || len(last.bodies) != 0 {
		t.Fatalf("the next entry's push: %v and bodies at %v, want %s alone", last.entries, last.bodyPaths, next)
	}
}

// The device stops with a body held, comes back to a store that is away, then to one whose answer is lost: the same push
// every time, committed once.
func TestRecordHeldBodiesLeaveOnceOverRestarts(t *testing.T) {
	world, store, held := newTestRecordBodyWorld(), testRecordStore(t), true
	world.heldRecord(t, store, &held, 4096, 1024)
	headers := len(world.streams.pushes)

	// started again under the same hold, nothing goes
	record, err := world.recordHolding(t, store, &held)
	if err != nil {
		t.Fatal(err)
	}
	world.checkHeld(t, record, 2)

	// away twice and then an answer that is lost, over as many starts as that takes, and one more
	held = false
	world.streams.fails = []error{errors.New("the store is away"), errors.New("the store is away still")}
	world.streams.lost = []error{errors.New("the answer was lost")}
	answers := []error{}
	for range 6 {
		if record, err = world.recordHolding(t, store, &held); err == nil {
			break
		}
		answers = append(answers, err)
	}
	if err != nil || len(answers) == 0 || len(world.streams.fails) != 0 || len(world.streams.lost) != 0 {
		t.Fatalf("the starts answered %v", answers)
	}
	if record, err = world.recordHolding(t, store, &held); err != nil {
		t.Fatal(err)
	}
	attempts := world.streams.attempts[headers:]
	if len(attempts) != 4 || len(slices.Compact(slices.Clone(attempts))) != 1 {
		t.Fatalf("the push ids tried: %v, want one of them four times; the starts answered %v", attempts, answers)
	}
	if len(world.streams.pushes) != headers+1 {
		t.Fatalf("%d pushes committed for what was held", len(world.streams.pushes)-headers)
	}
	testRecordBodiesAlone(t, world.streams.pushes[headers], 1, 2)
	world.checkHeld(t, record, 0)
}

// The device stops as it puts away what a committed push carried: the first body is gone here and the plan is not. The
// next start finishes that and sends nothing again.
func TestRecordHeldBodiesCutShortAreNotSentAgain(t *testing.T) {
	world, store, held := newTestRecordBodyWorld(), testRecordStore(t), true
	record := world.heldRecord(t, store, &held, 4096, 1024)
	held = false
	lost := errors.New("the answer was lost")
	world.streams.lost = []error{lost}
	if err := record.Flush(t.Context()); !errors.Is(err, lost) {
		t.Fatalf("the push answered %v", err)
	}
	attempts := len(world.streams.attempts)
	if err := record.writer.chain.removeFiles(recordHeldBodyName(world.auth.logId, 1)); err != nil {
		t.Fatal(err)
	}

	record, err := world.recordHolding(t, store, &held)
	if err != nil {
		t.Fatal(err)
	}
	if len(world.streams.attempts) != attempts {
		t.Fatalf("%d more pushes for bodies the store has", len(world.streams.attempts)-attempts)
	}
	world.checkHeld(t, record, 0)
	testRecordBodyFilesGone(t, store, recordHeldBodyDirectory, recordHeldBodyFileDirectory, recordPlanDirectory)
}
