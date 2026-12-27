//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Force spill and one-row runs in the production path on small fixtures.
func (self *testRecordMerge) transferArgs() *sidecar.RecordVaultMergeArgs {
	limits := sidecar.DefaultRecordMergeSettings()
	limits.MemoryByteCount = 0
	limits.OrderRunEntryCount = 1
	return &sidecar.RecordVaultMergeArgs{
		MigrationId:         self.migrationId,
		SidecarId:           self.driver.sidecarId,
		SourceLogId:         self.source.vaultId,
		Source:              self.source.streams.For(self.driver.sidecarId),
		SourceAuth:          func() sidecar.RecordAuthView { return self.source.auth.Tip() },
		SourceRecord:        self.sourceRecord,
		DestinationLogId:    self.destination.vaultId,
		Destination:         self.destination.streams.For(self.driver.sidecarId),
		DestinationAuth:     func() sidecar.RecordAuthView { return self.destination.auth.Tip() },
		SourceGenesisSha256: self.genesis,
		Sign:                self.driver.sign,
		Store:               self.store,
		Settings:            sidecar.DefaultSidecarSettings().Record,
		Clock:               self.destination.clock,
		Merge:               limits,
	}
}

// Verify that the second read still uses the original place and the current slot.
type testRecordMergeReread struct {
	sidecar.RecordStreams
	reads int
	slots int
	mode  string
}

func (self *testRecordMergeReread) ReadStream(ctx context.Context, logId sidecar.Id, writer sidecar.Id, after uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions, err := self.RecordStreams.ReadStream(ctx, logId, writer, after)
	self.reads += 1
	if err == nil && self.reads == 2 && len(versions) == 1 && len(versions[0].Entries) == 2 {
		entries := versions[0].Entries
		switch self.mode {
		case "missing":
			entries[0].Path += "-other"
		case "swapped":
			entries[0].Entry, entries[1].Entry = entries[1].Entry, entries[0].Entry
		}
	}
	return versions, err
}

func (self *testRecordMergeReread) ReadSlot(ctx context.Context, logId sidecar.Id, slotId sidecar.Id) (*sidecar.RecordSlot, error) {
	slot, err := self.RecordStreams.ReadSlot(ctx, logId, slotId)
	self.slots += 1
	if err == nil && self.slots == 2 && self.mode == "removed" && len(slot.Rows) == 2 {
		slot.Rows = slot.Rows[1:]
	}
	return slot, err
}

func TestRecordMergeTransferReread(t *testing.T) {
	for _, mode := range []string{"missing", "swapped", "removed"} {
		func(t *testing.T) {
			t.Logf("case %v", mode)
			merge := newTestRecordMerge(t)
			writer := merge.source.device(true)
			merge.know(writer)
			record := writer.open()
			testRecordAppend(t, record, testRecordNote(nil, "left"))
			testRecordAppend(t, record, testRecordNote(nil, "right"))
			if err := record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			args := merge.transferArgs()
			source := &testRecordMergeReread{RecordStreams: args.Source, mode: mode}
			args.Source = source
			result, err := sidecar.RecordMergeVault(t.Context(), args)
			if source.reads != 2 {
				t.Fatalf("stream reads %d", source.reads)
			}
			if mode != "removed" {
				if result != nil || !errors.Is(err, sidecar.ErrStorageMergeRefused) || merge.head() != nil || merge.standing() != 0 {
					t.Fatalf("changed source: %+v %v", result, err)
				}
				return
			}
			if err != nil || result.Deposited != 2 || result.HeaderOnly != 1 || result.Filed != 2 || source.slots != 2 {
				t.Fatalf("slot removal: %+v %v, slots %d", result, err, source.slots)
			}
			entries := testRecordMerged(merge.destination.newReader(nil, nil).sync(t, merge.destination), merge.source.vaultId)
			if len(entries) != 2 || entries[0].State != sidecar.RecordEntryErased || entries[0].Body != nil ||
				entries[1].State != sidecar.RecordEntryLive || testRecordMergeText(t, entries[1]) != "right" {
				t.Fatal("a removed key was resurrected or its neighbor lost")
			}
		}(t)
	}
}

// Present each lent deposit twice, with an optional failure only after its last visit.
type testRecordMergeDuplicate struct {
	sidecar.RecordStreams
	fail bool
}

func (self *testRecordMergeDuplicate) ReadDeposits(ctx context.Context, logId sidecar.Id, writer sidecar.Id, opens func(*sidecar.RecordStreamDepositVersion) bool, visit func(*sidecar.RecordStreamDepositVersion) error) error {
	return self.RecordStreams.ReadDeposits(ctx, logId, writer, opens, func(deposit *sidecar.RecordStreamDepositVersion) error {
		for range 2 {
			if err := visit(deposit); err != nil {
				return err
			}
		}
		if self.fail {
			return errTestRecordMergeKilled
		}
		return nil
	})
}

// Lose the acknowledgement of the first successful deposit.
type testRecordMergeLostReply struct {
	*testRecordMergeTap
	writes int
}

func (self *testRecordMergeLostReply) MergeDeposit(ctx context.Context, logId sidecar.Id, migrationId sidecar.Id, deposit *sidecar.RecordStreamDeposit) (*sidecar.RecordStreamCommit, error) {
	commit, err := self.RecordMergeStreams.MergeDeposit(ctx, logId, migrationId, deposit)
	if err == nil {
		self.writes += 1
		if self.writes == 1 {
			return nil, errTestRecordMergeKilled
		}
	}
	return commit, err
}

func TestRecordMergeTransferRetry(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	writer := merge.source.device(true)
	depositor := merge.source.device(false)
	record := writer.open()
	pending := depositor.open()
	write := func(record *sidecar.SidecarRecord, text string) {
		t.Helper()
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		merge.advance(time.Second)
	}
	write(record, "left")
	write(pending, "middle")
	write(record, "right")
	args := merge.transferArgs()
	source := &testRecordMergeDuplicate{RecordStreams: args.Source, fail: true}
	destination := &testRecordMergeLostReply{testRecordMergeTap: newTestRecordMergeTap(args.Destination)}
	args.Source, args.Destination = source, destination
	// One keyed entry per batch, including the single pending deposit.
	args.Settings.DepositByteCount = 1
	args.Merge.EntryCount = 2
	if result, err := sidecar.RecordMergeVault(ctx, args); !errors.Is(err, errTestRecordMergeKilled) || result != nil || destination.writes != 0 {
		t.Fatalf("the late source error must precede count and destination checks: %+v %v", result, err)
	}
	source.fail = false
	if result, err := sidecar.RecordMergeVault(ctx, args); !errors.Is(err, sidecar.ErrStorageMergeRefused) || !strings.Contains(err.Error(), "3 entries, past 2") || result != nil || destination.writes != 0 {
		t.Fatalf("count after deduplication: %+v %v", result, err)
	}
	args.Merge.EntryCount = 3
	if result, err := sidecar.RecordMergeVault(ctx, args); !errors.Is(err, sidecar.ErrStorageMergeRefused) || !strings.Contains(err.Error(), "does not verify") || result != nil || destination.writes != 0 {
		t.Fatalf("unknown source identity: %+v %v", result, err)
	}
	merge.know(writer, depositor)
	if result, err := sidecar.RecordMergeVault(ctx, args); !errors.Is(err, errTestRecordMergeKilled) || result != nil || destination.writes != 1 || merge.standing() != 1 || merge.head() != nil {
		t.Fatalf("lost acknowledgement: %+v %v", result, err)
	}
	args.Merge.EntryCount = 2
	if result, err := sidecar.RecordMergeVault(ctx, args); err == nil || errors.Is(err, sidecar.ErrStorageMergeRefused) || result != nil || destination.writes != 1 {
		t.Fatalf("a standing deposit must make the count error resumable: %+v %v", result, err)
	}
	args.Merge.EntryCount = 3
	result, err := sidecar.RecordMergeVault(ctx, args)
	if err != nil || result.Deposited != 2 || result.Filed != 3 || result.Refused != 0 || merge.standing() != 0 || destination.writes != 3 {
		t.Fatalf("resume: %+v %v, %d writes", result, err, destination.writes)
	}
	var got []string
	entries := testRecordMerged(merge.destination.newReader(nil, nil).sync(t, merge.destination), merge.source.vaultId)
	for _, entry := range entries {
		got = append(got, testRecordMergeText(t, entry))
	}
	if !slices.Equal(got, []string{"left", "middle", "right"}) {
		t.Fatalf("resumed order %v", got)
	}
	again, err := sidecar.RecordMergeVault(ctx, args)
	if err != nil || again.Version != result.Version || again.Deposited != 0 || again.Filed != 0 || destination.writes != 3 {
		t.Fatalf("closed retry: %+v %v", again, err)
	}
}
