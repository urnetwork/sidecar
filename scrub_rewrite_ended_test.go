//go:build !ios_extension && !sidecar_http && !js

// How a redaction ends where the search index's part of its erasure waits (DESIGN-COMPUTE §37.9; RECORD.md section 6.4):
// whoever ends that part, every holder confirms the erasure; what takes the same entry meanwhile leaves none of it open for
// good; and the person reads what is waited for. Every value is made up.

package sidecar_test

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device's streams that stop an erasure before its first push while stopped, count its ERASEs, and name keys again in
// the next ERASE, as an older build does where the entry it erases was erased before.
type testShareIndexTap struct {
	sidecar.RecordStreams

	stateLock sync.Mutex
	stopped   bool
	again     []*sidecar.RecordSlotKey
	erases    []*sidecar.RecordStreamErase
}

func (self *testShareIndexTap) DepositRefs(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	self.stateLock.Lock()
	stopped := self.stopped
	self.stateLock.Unlock()
	if stopped {
		return nil, sidecar.ErrRedactionVaultUnavailable
	}
	return self.RecordStreams.DepositRefs(ctx, repoId)
}

func (self *testShareIndexTap) Erase(ctx context.Context, repoId sidecar.Id, erase *sidecar.RecordStreamErase) (*sidecar.RecordStreamCommit, error) {
	named := *erase
	self.stateLock.Lock()
	named.Keys = slices.Concat(erase.Keys, self.again)
	self.again = nil
	self.stateLock.Unlock()
	commit, err := self.RecordStreams.Erase(ctx, repoId, &named)
	if err == nil {
		self.stateLock.Lock()
		self.erases = append(self.erases, &named)
		self.stateLock.Unlock()
	}
	return commit, err
}

func (self *testShareIndexTap) stop(stopped bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopped = stopped
}

// Two devices of a person that may erase in the vault, whose search index both write, with one list's keys.
func testShareIndexed(t *testing.T) (*testRecordWorld, *sidecar.RecordEraseTestIndex, []*testShareDevice, []*testShareIndexTap) {
	t.Helper()
	world := newTestRecordWorld(t)
	laptop, _ := world.eraserDevice()
	desktop, _ := world.eraserDevice()
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, laptop.sidecarId, desktop.sidecarId)
	devices, taps := []*testShareDevice{}, []*testShareIndexTap{}
	for _, device := range []*testRecordDevice{laptop, desktop} {
		testEraseIndexTapOn(device, index)
		tap := &testShareIndexTap{RecordStreams: device.tap.RecordStreams}
		device.tap.RecordStreams = tap
		list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		shares := &testShareDevice{testRecordDevice: device, list: list, record: testEraseIndexOpen(device, index)}
		shares.share = sidecar.NewScrubShareForTest(shares.record, list, func() error { return nil })
		devices, taps = append(devices, shares), append(taps, tap)
		if err := list.JoinKeysForTest(devices[0].list); err != nil {
			t.Fatal(err)
		}
	}
	return world, index, devices, taps
}

// Has the person's network hold device no more.
func (self *testRecordWorld) dismiss(device *testRecordDevice) {
	self.t.Helper()
	repo := self.fixture.Repos[self.vaultId]
	for _, ids := range []*[]sidecar.Id{&repo.Consented, &repo.Admins, &repo.Readers, &repo.Writers} {
		*ids = removeTestId(*ids, device.sidecarId)
	}
	self.publish()
}

// While the index's part of a redaction's erasure waits, the person erases the same entry. The redaction ends all the
// same: their erasure names no key that is gone already, which would leave the redaction's none to say complete with; and
// where an older build's did name it, that erasure's own end, which listed the same entry, stands for both.
func TestRedactionEndsWhereThePersonErasesTheEntryMeanwhile(t *testing.T) {
	for _, older := range []bool{false, true} {
		world, index, devices, taps := testShareIndexed(t)
		laptop, desktop := devices[0], devices[1]
		ref := laptop.write(testRecordNote(nil, "the violet key"))[0]
		laptop.redact("violet key")
		index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
		for range 4 {
			laptop.attempt(1)
			desktop.attempt(1)
		}
		if len(taps[0].erases) != 1 || !slices.Equal(index.Calls(), []string{"cut"}) || laptop.done() {
			t.Fatalf("the laptop made %d ERASEs and asked the index for %v", len(taps[0].erases), index.Calls())
		}
		redaction := taps[0].erases[0]
		if older {
			taps[0].again = redaction.Keys
		}
		if _, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		}); err != nil {
			t.Fatal(err)
		}
		if again := testEraseIndexSameKeys(taps[0].erases[1].Keys, redaction.Keys) || slices.ContainsFunc(taps[0].erases[1].Keys, func(key *sidecar.RecordSlotKey) bool {
			return *key == *redaction.Keys[0]
		}); again != older {
			t.Fatalf("older %t: the person's erasure names a key that was gone: %t", older, again)
		}
		// the index has room again
		if err := laptop.record.Eraser().Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 6 {
			laptop.attempt(1)
			desktop.attempt(1)
		}
		if !laptop.done() || !desktop.done() {
			t.Fatalf("older %t: the redaction ends as %+v", older, desktop.progress())
		}
		world.requireGone("violet key", laptop, desktop)
		testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
	}
}
