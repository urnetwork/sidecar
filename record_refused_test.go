//go:build !sidecar_http

// What an ingest refused, kept on the device that refused it (record_refused.go). External, as record_writer_test.go.

package sidecar_test

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An entry of text that ingest refuses from depositor: another sidecar's, dressed as its own. It answers the entry's id.
func (self *testRecordWorld) depositRefused(depositor *testRecordDevice, text string) sidecar.Id {
	self.t.Helper()
	sealed := self.device(false).handChain().seal(text)
	self.depositHand(depositor, []*sidecar.RecordSealedEntry{sealed})
	header, err := sealed.Header()
	if err != nil {
		self.t.Fatal(err)
	}
	entryId, err := sidecar.IdFromBytes(header.Header.GetEntryId())
	if err != nil {
		self.t.Fatal(err)
	}
	return entryId
}

// The texts of what a device keeps, oldest first.
func testRecordRefusedTexts(t *testing.T, record *sidecar.SidecarRecord, logId sidecar.Id) []string {
	t.Helper()
	kept, err := record.Ingester().Refused(logId)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, entry := range kept {
		_, body, err := record.Ingester().OpenRefused(logId, entry.DepositorSidecarId, entry.EntryId)
		if err != nil {
			t.Fatal(err)
		}
		note := &protocol.CoordinationBody{}
		if err := proto.Unmarshal(body, note); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, note.GetText())
	}
	return texts
}

func testRecordRefusedAre(t *testing.T, when string, record *sidecar.SidecarRecord, logId sidecar.Id, wants ...string) {
	t.Helper()
	texts := testRecordRefusedTexts(t, record, logId)
	if len(texts) != len(wants) {
		t.Fatalf("%s: %q is kept, not %q", when, texts, wants)
	}
	for i, want := range wants {
		if texts[i] != want {
			t.Fatalf("%s: %q is kept, not %q", when, texts, wants)
		}
	}
}

// A refused entry goes from the server with its deposit and stays on the device that refused it, readable after a
// restart, until a person drops it, an erasure names it or its time is over. No reader of the log shows it.
func TestRecordIngestKeepsWhatItRefused(t *testing.T) {
	world := newTestRecordWorld(t)
	ingester, depositor := world.device(true), world.device(false)
	// an admin of the vault, whose erasures alone count
	laptop, _ := world.eraserDevice()
	record := ingester.open()
	world.depositRefused(depositor, "first")
	testRecordIngestThrough(t, record, world)
	world.clock.Advance(time.Hour)
	secondId := world.depositRefused(depositor, "second")
	testRecordIngestThrough(t, record, world)
	if waiting := world.waitingIds(ingester, depositor); len(waiting) != 0 {
		t.Fatalf("%d refused deposits still stand", len(waiting))
	}
	record = ingester.open()
	testRecordRefusedAre(t, "after a restart", record, world.vaultId, "first", "second")
	counts, err := record.Ingester().RefusedCounts(world.vaultId)
	if err != nil || len(counts) != 1 || counts[0].DepositorSidecarId != depositor.sidecarId || counts[0].EntryCount != 2 ||
		counts[0].NewestTimeMillis != world.clock.Now().UnixMilli() {
		t.Errorf("counted as %+v %v", counts, err)
	}
	if entries := world.newReader(nil, nil).sync(t, world); len(entries) != 0 {
		t.Errorf("a reader shows %d refused entries", len(entries))
	}
	header, fields, err := record.Ingester().RefusedFields(world.vaultId, depositor.sidecarId, secondId)
	if err != nil || header == nil || fields["text"] != "second" {
		t.Errorf("the second's fields for a person: %v %v", fields, err)
	}

	laptop.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{laptop.handChain().sealErasure(secondId)}, nil)
	testRecordIngest(t, record, world)
	testRecordRefusedAre(t, "after an erasure of the second", record, world.vaultId, "first")
	if _, _, err := record.Ingester().OpenRefused(world.vaultId, depositor.sidecarId, secondId); !errors.Is(err, sidecar.ErrRecordRefusedAbsent) {
		t.Errorf("the erased one opens: %v", err)
	}

	world.clock.Advance(ingester.settings.RefusedAge - time.Hour + time.Second)
	testRecordRefusedAre(t, "after its time", record, world.vaultId)
	world.depositRefused(depositor, "third")
	testRecordIngestThrough(t, record, world)
	if err := record.Ingester().ForgetRefused(world.vaultId, depositor.sidecarId); err != nil {
		t.Fatal(err)
	}
	testRecordRefusedAre(t, "after the person dropped them", record, world.vaultId)
}

// A depositor that floods the log with refused entries pushes out its own, never another's.
func TestRecordIngestKeepsAnotherDevicesRefusedEntriesThroughAFlood(t *testing.T) {
	world := newTestRecordWorld(t)
	ingester, flooding, agent := world.device(true), world.device(false), world.device(false)
	settings := *ingester.settings
	settings.RefusedEntryCount = 3
	ingester.settings = &settings
	record := ingester.open()
	world.depositRefused(agent, "an honest one")
	testRecordIngestThrough(t, record, world)
	for _, text := range []string{"flood 1", "flood 2", "flood 3", "flood 4"} {
		world.clock.Advance(time.Second)
		world.depositRefused(flooding, text)
		testRecordIngestThrough(t, record, world)
	}
	testRecordRefusedAre(t, "after the flood", record, world.vaultId, "an honest one", "flood 3", "flood 4")
}

// Wherever the device's store fails while it takes deposits in, a refused one is kept or its deposit stands, and the next
// pass keeps it. No alarm is raised for one that isn't kept.
func TestRecordIngestLeavesADepositItCannotKeep(t *testing.T) {
	standCount := 0
	for writeCount := 0; ; writeCount += 1 {
		world := newTestRecordWorld(t)
		ingester, depositor := world.device(true), world.device(false)
		record := ingester.open()
		testRecordIngest(t, record, world)
		world.depositRefused(depositor, "not to be lost")
		ingester.files.FailWritesAfter(writeCount)
		err := record.Ingester().Ingest(t.Context(), world.vaultId)
		ingester.files.FailWritesAfter(-1)
		if len(world.waitingIds(ingester, depositor)) == 0 {
			testRecordRefusedAre(t, "consumed", record, world.vaultId, "not to be lost")
			if err == nil {
				if standCount == 0 {
					t.Fatal("no write failed with the deposit still standing")
				}
				return
			}
			continue
		}
		standCount += 1
		kept, err := record.Ingester().Refused(world.vaultId)
		if err != nil {
			t.Fatal(err)
		}
		if len(kept) == 0 && len(ingester.alarmReasons()) != 0 {
			t.Errorf("after %d writes a deposit that stands raised %v", writeCount, ingester.alarmReasons())
		}
		testRecordIngestThrough(t, record, world)
		if waiting := world.waitingIds(ingester, depositor); len(waiting) != 0 {
			t.Fatalf("after %d writes %d deposits stand once it could be kept", writeCount, len(waiting))
		}
		testRecordRefusedAre(t, "once it could be kept", record, world.vaultId, "not to be lost")
	}
}
