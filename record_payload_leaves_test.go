//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

// Deliver two pushes in one Sync. Repeat the first note in both slots,
// including a second path in its original push.
type testPayloadLeafStreams struct {
	*testPayloadArchiveStreams
}

func (self *testPayloadLeafStreams) ReadStream(ctx context.Context, id, writer Id, after uint64) ([]*RecordStreamVersion, error) {
	var versions []*RecordStreamVersion
	for ; after < 2; after++ {
		self.version = after + 1
		list, err := self.testPayloadArchiveStreams.ReadStream(ctx, id, writer, after)
		if err != nil {
			CloseRecordStreamVersions(versions)
			return nil, err
		}
		push := list[0]
		note := self.more[0]
		slot := &self.slots[after]
		index := uint32(len(slot.Rows))
		slot.Rows = append(slot.Rows, note.SlotRow(index))
		path := "e/0/0/6"
		if after != 0 {
			path = "e/0/0/7"
		}
		push.Entries = append(push.Entries, &RecordStreamEntry{
			Path: path, Entry: BlobOf(note.EntryBytes(&push.SlotId, index)),
		})
		versions = append(versions, push)
	}
	return versions, nil
}

func TestRecordPayloadLeafCopies(t *testing.T) {
	g, streams, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
	g.leaves.batch = 2
	streams.version = 2
	reader, id, writer := g.reader, g.logId, streams.world.writerId
	log := reader.readLog(id)
	reader.streams = func() RecordStreams { return &testPayloadLeafStreams{testPayloadArchiveStreams: streams} }
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	pushes := log.streamPushes[writer]
	if log.leafEntries != nil || len(g.rows) != 5 || len(log.ordered) != 5 || len(pushes) != 2 ||
		len(pushes[0].Leaves) != 5 || len(pushes[1].Leaves) != 2 || log.streamVersions[writer] != 2 {
		t.Fatal("wrong push, location or unique entry counts")
	}
	want := []*RecordSealedEntry{streams.entries[0], streams.more[0], streams.more[1], streams.more[2], streams.entries[1]}
	for i, signed := range want {
		entry, err := g.lookupLeaf(t.Context(), signed.Leaf)
		if err != nil || entry == nil || entry != log.ordered[i] || entry != g.rows[i].entry || entry.EntryId != signed.EntryId {
			t.Fatalf("wrong entry at %d: %v", i, err)
		}
	}
	note := log.ordered[1]
	copies := note.Copies
	if len(copies) != 3 || copies[0].Version != 1 || copies[0].KeyIndex != 1 ||
		copies[1].Version != 1 || copies[1].Path != "e/0/0/6" || copies[1].KeyIndex != 4 ||
		copies[2].Version != 2 || copies[2].Path != "e/0/0/7" || copies[2].KeyIndex != 1 ||
		pushes[0].Leaves[1].Leaf != note.Leaf || pushes[0].Leaves[2].Leaf != note.Leaf || pushes[1].Leaves[0].Leaf != note.Leaf {
		t.Fatal("lost or reordered duplicate locations")
	}
	// Erasing only the later copy's key withdraws the whole original
	// entry and leaves its neighboring policy in the same slot intact.
	reader.noteErased(id, nil, []*RecordSlotKey{{SlotId: copies[2].SlotId, KeyIndex: copies[2].KeyIndex}})
	if g.rows[1].hasCommitted() || g.rows[4].entry.State.KeyGone() {
		t.Fatal("late copy did not isolate the withdrawal")
	}
	run := g.leaves.runs[1]
	opens := 0
	run.store = &testPinNoteStore{SidecarStore: run.store, after: func() { opens++ }}
	clone, held := reader.EntryOfLeaf(id, note.Leaf)
	if !held || clone == note || clone.State != RecordEntryErased || !reader.Holds(id, note.Leaf) ||
		!reader.HoldsIn(id, writer, note.Leaf) || reader.HoldsIn(id, Id{}, note.Leaf) || opens != 0 {
		t.Fatal("membership needed I/O or erased a held location")
	}
	entry, err := g.lookupLeaf(t.Context(), note.Leaf)
	if err != nil || entry != note || opens != 1 || !entry.State.KeyGone() {
		t.Fatalf("withdrawal changed indexed identity: %v", err)
	}
}

func TestRecordPayloadLeafRuns(t *testing.T) {
	g, _, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
	if g.leaves.batch != blobChunkByteCount/recordPayloadLeafWidth || g.leaves.batch <= 0 {
		t.Fatal("unbounded or empty production suffix")
	}
	// With three complete batches and a suffix, searches must use the
	// correct span for each occupied bit. Only the last byte differs.
	g.leaves.batch = 2
	var first *Blob
	for _, last := range []byte{7, 3, 6, 2, 5, 1, 4} {
		entry := &RecordReadEntry{}
		entry.Leaf[sha256.Size-1] = last
		g.rows = append(g.rows, recordPayloadRef{entry: entry})
		if err := g.indexLeaf(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(g.rows) == 2 {
			first = g.leaves.runs[0]
		}
	}
	if !first.closed.Load() || len(g.leaves.runs) != 2 || g.leaves.runs[0].Size() != 2*recordPayloadLeafWidth ||
		g.leaves.runs[1].Size() != 4*recordPayloadLeafWidth {
		t.Fatal("wrong run size or leaked input")
	}
	for _, row := range g.rows {
		if got, err := g.lookupLeaf(t.Context(), row.entry.Leaf); err != nil || got != row.entry {
			t.Fatalf("wrong full key or ordinal: %v", err)
		}
	}
	if got, err := g.lookupLeaf(t.Context(), [sha256.Size]byte{}); err != nil || got != nil {
		t.Fatalf("false hit: %v", err)
	}
	// Even a negative probe must prove its own full key and ordinal.
	for _, ordinal := range []uint64{0, 1, ^uint64(0)} {
		var row [recordPayloadLeafWidth]byte
		binary.BigEndian.PutUint64(row[sha256.Size:], ordinal)
		run := BlobOf(row[:])
		_, err := g.lookupLeafRun(t.Context(), run, 0, 1, g.rows[0].entry.Leaf)
		run.Close()
		if err != ErrSidecarStoreFailed {
			t.Fatalf("accepted wrong key or out-of-span ordinal %d: %v", ordinal, err)
		}
	}
}

func TestRecordPinLeafRetry(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		func(t *testing.T) {
			t.Logf("case %v", string(mode))
			_, g, streams, auth := testPinPayloadWithLimits(t, mode, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
			reader, id := g.reader, g.logId
			log := reader.readLog(id)
			g.leaves.batch = 1
			fault := errors.New("policy staging unavailable")
			var broken *testInlineStore
			streams.arm = func() {
				blob := g.rows[3].committed
				broken = &testInlineStore{SidecarStore: blob.store, fault: fault}
				blob.store = broken
			}
			if err := g.sync(t.Context()); !errors.Is(err, fault) || !g.archive.pending || log.complete || g.published ||
				auth.decisions != 0 || len(g.leaves.runs) != 3 {
				t.Fatalf("failed seal boundary: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 0)
			run := g.leaves.runs[2]
			if run == nil || run.store != g.store || !run.stored || run.held != 0 ||
				g.leaves.runs[0] != nil || g.leaves.runs[1] != nil {
				t.Fatal("wrong enrolled run ownership")
			}
			streams.arm, broken.fault = nil, nil
			if err := g.sync(t.Context()); err != nil || !log.complete || g.leaves.runs[2] != run || auth.decisions != 1 {
				t.Fatalf("failed unchanged retry: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 1)
			streams.version = 2
			if err := g.sync(t.Context()); err != nil || g.leaves.runs[2] != run || g.leaves.runs[0] == nil ||
				len(g.rows) != 5 || !slices.Equal(streams.after, []uint64{0, 1}) || auth.decisions != 3 {
				t.Fatalf("rebuilt or lost incremental prefix: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 2)
		}(t)
	}
}

func TestRecordPinLeafRead(t *testing.T) {
	for _, action := range []string{"unavailable", "close"} {
		func(t *testing.T) {
			t.Logf("case %v", action)
			host, g, streams, auth := testPinPayloadWithLimits(t, StorageModeIsland, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
			reader, id, session := g.reader, g.logId, g.pinHost
			log := reader.readLog(id)
			g.leaves.batch = 2
			if err := g.sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			run := g.leaves.runs[1]
			want := errors.New("sealed run unavailable")
			closes := 0
			if action == "close" {
				want = ErrSidecarClosed
				run.store = &testPinNoteStore{SidecarStore: run.store, after: func() {
					closes++
					testPinPayloadStop(t, host)
				}}
			} else {
				run.store = &testInlineStore{SidecarStore: run.store, fault: want}
			}
			streams.version = 2
			if err := g.sync(t.Context()); !errors.Is(err, want) || log.complete || len(log.ordered) != 4 ||
				log.streamVersions[reader.sidecarId] != 1 || auth.decisions != 1 || action == "close" && closes != 1 {
				t.Fatalf("lookup treated as miss or published after retirement: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 1)
			host.closeRecordPinSession()
			if err := g.wait(t.Context()); err != nil || !run.closed.Load() || g.reader != nil {
				t.Fatalf("leaf run outlived its owner: %v", err)
			}
			if files, err := session.scratch.List(""); err != nil || len(files) != 0 {
				t.Fatalf("session retained %d files: %v", len(files), err)
			}
		}(t)
	}
}

func TestRecordPayloadLeafCarry(t *testing.T) {
	for _, phase := range []string{"staging", "release"} {
		func(t *testing.T) {
			t.Logf("case %v", phase)
			g, _, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
			g.leaves.batch = 1
			appendKey := func(last byte) error {
				entry := &RecordReadEntry{}
				entry.Leaf[sha256.Size-1] = last
				g.rows = append(g.rows, recordPayloadRef{entry: entry})
				return g.indexLeaf(t.Context())
			}
			if err := appendKey(2); err != nil {
				t.Fatal(err)
			}
			first := g.leaves.runs[0]
			fault := errors.New("carry failed")
			if phase == "staging" {
				g.store = &testInlineStore{SidecarStore: g.store, fault: fault}
			} else {
				first.store = &testPayloadWithdrawalStore{SidecarStore: first.store, remove: func() error {
					if len(g.leaves.runs) != 2 || g.leaves.runs[1] == nil || g.leaves.runs[1].Size() != 2*recordPayloadLeafWidth {
						t.Fatal("input removed before replacement")
					}
					return fault
				}}
			}
			if err := appendKey(1); !errors.Is(err, fault) {
				t.Fatalf("lost carry error: %v", err)
			}
			if phase == "staging" {
				if first.closed.Load() || len(g.leaves.runs) != 1 || g.leaves.runs[0] != first {
					t.Fatal("failed replacement destroyed the input")
				}
			} else if !first.closed.Load() || g.leaves.runs[0] != nil {
				t.Fatal("retained retired input after failed removal")
			}
			if err := g.close(); err != nil {
				t.Fatal(err)
			}
		}(t)
	}
}

func TestRecordPayloadLeafResident(t *testing.T) {
	g, _, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 8192})
	log := g.reader.readLog(g.logId)
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if log.notes != nil || !log.payloadReserved || len(log.leafEntries) != 4 || g.leaves.runs != nil {
		t.Fatal("noncompact owner lost its resident map")
	}
	for _, entry := range log.ordered {
		if log.leafEntries[entry.Leaf] != entry {
			t.Fatal("noncompact map lost original identity")
		}
	}
}
