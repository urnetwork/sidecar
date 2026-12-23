//go:build !sidecar_http

// record_verify_ahead.go through RecordReader.Sync: a sync that checks signatures ahead on several goroutines gives
// what one that checks each entry as it takes it does, at every kind of damage to an entry of the stream; it checks no
// more at once than its setting; and one that stops early leaves the rest of the stream unchecked. External, as
// record_reader_test.go.

package sidecar_test

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The world's streams, each read handed to change before the reader has it.
type testRecordChangedStreams struct {
	sidecar.RecordStreams
	change func(versions []*sidecar.RecordStreamVersion)
}

func (self *testRecordChangedStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions, err := self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
	if err == nil && self.change != nil {
		self.change(versions)
	}
	return versions, err
}

// The world's state, each identity key asked of it counted. A sync judges an entry at its push's pin, so only a check
// ahead asks the state itself.
type testRecordCountedAuth struct {
	sidecar.RecordAuthView
	// closed once gateCount calls stand at once, which the first of them wait for; 0 waits for none
	gateCount int
	gate      chan struct{}

	stateLock    sync.Mutex
	callCount    int
	runningCount int
	mostCount    int
}

func (self *testRecordCountedAuth) IdentityKey(sidecarId sidecar.Id) []byte {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.callCount += 1
		self.runningCount += 1
		self.mostCount = max(self.mostCount, self.runningCount)
		if self.callCount == self.gateCount {
			close(self.gate)
		}
	}()
	if 0 < self.gateCount {
		<-self.gate
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.runningCount -= 1
	}()
	return self.RecordAuthView.IdentityKey(sidecarId)
}

// A device's stream of pushCount pushes of three notes.
func testRecordNotePushes(t *testing.T, world *testRecordWorld, pushCount int) {
	t.Helper()
	device := world.device(true)
	hand := device.handChain()
	for push := range pushCount {
		counters := []uint64{}
		notes := []*sidecar.RecordSealedEntry{}
		for index := range 3 {
			counters = append(counters, uint64(push*3+index+1))
			notes = append(notes, hand.seal(fmt.Sprintf("note %d", push*3+index+1)))
		}
		device.pushHand(counters, notes, nil)
	}
}

// What one sync of the world's vault by a fresh reader checking checkCount signatures at once gives, as text.
func testRecordSyncOutcome(t *testing.T, world *testRecordWorld, checkCount int, auth sidecar.RecordAuthView, change func(versions []*sidecar.RecordStreamVersion)) (string, []*sidecar.RecordReadEntry) {
	t.Helper()
	store, err := sidecartest.NewFakeStore().Root().Directory("record", "record")
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultSidecarSettings().Record
	settings.SignatureCheckCount = checkCount
	streams := &testRecordChangedStreams{RecordStreams: world.streams.For(world.readerId), change: change}
	alarms := []sidecar.SidecarRecordAlarm{}
	reader := sidecar.NewRecordReader(&sidecar.RecordReaderArgs{
		SidecarId: world.readerId, Store: store, Clock: world.clock, Settings: settings,
		Streams: func() sidecar.RecordStreams { return streams },
		Auth:    func() sidecar.RecordAuthView { return auth },
		Alarm:   func(alarm *sidecar.RecordAlarm) { alarms = append(alarms, alarm.Reason) },
	})
	syncErr := reader.Sync(t.Context(), world.vaultId)
	entries := reader.Entries(world.vaultId)
	outcome := fmt.Sprintf("error %v, alarms %v", syncErr, alarms)
	for _, entry := range entries {
		outcome += fmt.Sprintf("\n%x %s %s invalid %t", entry.Leaf[:8], entry.State, entry.Copies[0].Path, entry.BodyInvalid)
	}
	return outcome, entries
}

// Damage at the first entry, inside the first block, at a block's edge and at the last: the same entries, states,
// alarms and error whether the signatures are checked ahead or not.
func TestRecordReaderChecksAheadAsInOrder(t *testing.T) {
	world := newTestRecordWorld(t)
	const pushCount = 14
	testRecordNotePushes(t, world, pushCount)
	flip := func(offset int) func(version *sidecar.RecordStreamVersion, index int) {
		return func(version *sidecar.RecordStreamVersion, index int) {
			entryBytes, err := sidecar.RecordStreamBytes(version.Entries[index].Entry)
			if err != nil {
				t.Fatal(err)
			}
			entryBytes = slices.Clone(entryBytes)
			entryBytes[(offset+len(entryBytes))%len(entryBytes)] ^= 1
			version.Entries[index].Entry = sidecar.BlobOf(entryBytes)
		}
	}
	damages := map[string]func(version *sidecar.RecordStreamVersion, index int){
		"nothing":   func(version *sidecar.RecordStreamVersion, index int) {},
		"framing":   flip(0),
		"header":    flip(40),
		"signature": flip(1000),
		"body":      flip(-1),
		"cut": func(version *sidecar.RecordStreamVersion, index int) {
			version.Entries[index].Entry = sidecar.BlobOf([]byte{0x0a, 0x7f, 0x01})
		},
		"empty": func(version *sidecar.RecordStreamVersion, index int) {
			version.Entries[index].Entry = sidecar.BlobOf(nil)
		},
		"closed": func(version *sidecar.RecordStreamVersion, index int) {
			version.Entries[index].Entry.Close()
		},
		"pin ahead": func(version *sidecar.RecordStreamVersion, index int) { version.AuthPin.Version = 1 << 40 },
		"no pin":    func(version *sidecar.RecordStreamVersion, index int) { version.AuthPin = nil },
	}
	for name, damage := range damages {
		// two checks at once make blocks of 32 entries
		for _, place := range []int{0, 7, 31, 32, pushCount*3 - 1} {
			change := func(versions []*sidecar.RecordStreamVersion) { damage(versions[place/3], place%3) }
			inOrder, entries := testRecordSyncOutcome(t, world, 1, world.auth.Tip(), change)
			ahead, _ := testRecordSyncOutcome(t, world, 2, world.auth.Tip(), change)
			if inOrder != ahead {
				t.Errorf("%s at entry %d: checked in order\n%s\nchecked ahead\n%s", name, place, inOrder, ahead)
			}
			want := pushCount * 3
			if name == "signature" {
				want -= 1
			}
			if (name == "nothing" || name == "signature") && len(entries) != want {
				t.Errorf("%s at entry %d: %d entries of %d", name, place, len(entries), want)
			}
		}
	}
}

// Four checks run at once, and never a fifth.
func TestRecordReaderChecksNoMoreAtOnceThanItsSetting(t *testing.T) {
	world := newTestRecordWorld(t)
	testRecordNotePushes(t, world, 8)
	auth := &testRecordCountedAuth{RecordAuthView: world.auth.Tip(), gateCount: 4, gate: make(chan struct{})}
	outcome, entries := testRecordSyncOutcome(t, world, 4, auth, nil)
	if len(entries) != 24 {
		t.Fatalf("%d entries of 24: %s", len(entries), outcome)
	}
	if auth.mostCount != 4 || auth.callCount != 24 {
		t.Errorf("%d checks at once and %d in all", auth.mostCount, auth.callCount)
	}
}

// A push pinned ahead of this device's state stops the read of its stream, and the checks with it: at most the block
// being read and the one after are spent.
func TestRecordReaderStopsItsChecksWithTheStream(t *testing.T) {
	world := newTestRecordWorld(t)
	testRecordNotePushes(t, world, 40)
	auth := &testRecordCountedAuth{RecordAuthView: world.auth.Tip()}
	outcome, entries := testRecordSyncOutcome(t, world, 2, auth, func(versions []*sidecar.RecordStreamVersion) {
		versions[1].AuthPin.Version = 1 << 40
	})
	if len(entries) != 3 {
		t.Fatalf("%d entries before the pin: %s", len(entries), outcome)
	}
	if 64 < auth.callCount {
		t.Errorf("%d signatures checked past a stream that stopped at its fourth entry", auth.callCount)
	}
}
