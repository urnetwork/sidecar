//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Keep the listing's synthetic input separate from the authority fixture.
// The slot callback runs after verification and the first copy snapshot.
type testCopyPinStreams struct {
	RecordStreams
	push   *RecordStreamVersion
	listed func(*RecordStreamVersion)
	slot   func(*RecordStreamVersion)
}

func (self *testCopyPinStreams) ReadStream(ctx context.Context, id, writer Id, after uint64) ([]*RecordStreamVersion, error) {
	versions, err := self.RecordStreams.ReadStream(ctx, id, writer, after)
	if err != nil {
		return nil, err
	}
	for _, version := range versions {
		pin := version.AuthPin
		version.AuthPin = &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())}
		self.push = version
		if self.listed != nil {
			self.listed(version)
		}
	}
	return versions, nil
}

func (self *testCopyPinStreams) ReadSlot(ctx context.Context, id, slot Id) (*RecordSlot, error) {
	if self.slot != nil {
		self.slot(self.push)
	}
	return self.RecordStreams.ReadSlot(ctx, id, slot)
}

func TestRecordPayloadCopyPin(t *testing.T) {
	g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
	source := &testCopyPinStreams{RecordStreams: streams}
	g.reader.streams = func() RecordStreams { return source }
	if err := g.sync(t.Context()); err != nil || len(g.rows) != 4 || auth.decisions != 1 {
		t.Fatalf("initial archive: %v", err)
	}
	first := g.rows[0].entry.Copies[0].AuthPin
	if first == nil || first == source.push.AuthPin || !bytes.Equal(first.Chain, auth.Pin().GetChain()) {
		t.Fatal("missing independent push pin")
	}
	for _, row := range g.rows {
		if len(row.entry.Copies) != 1 || row.entry.Copies[0].AuthPin != first {
			t.Fatal("private push owns redundant pins")
		}
	}
	policies, err := g.readPolicies(t.Context())
	if err != nil || len(policies) != 1 {
		t.Fatalf("policy projection: %v", err)
	}
	defer clearRecordRetentionRows(policies)
	clone := g.rows[0].entry.clone()
	for _, pin := range []*bridge.AuthPin{source.push.AuthPin, policies[0].Copies[0].AuthPin, clone.Copies[0].AuthPin} {
		if pin == first || pin.GetVersion() != first.Version || !bytes.Equal(pin.GetChain(), first.Chain) {
			t.Fatal("input or projected pin shares an owned value")
		}
		pin.Version++
		clear(pin.Chain)
		if first.Version != auth.Pin().GetVersion() || !bytes.Equal(first.Chain, auth.Pin().GetChain()) {
			t.Fatal("input or projected chain mutated a retained pin")
		}
	}

	// Same verified leaf in a new slot beside a new policy. Even an
	// equal pin in a later push must receive its own lifetime.
	note := streams.more[0]
	streams.slots[1].Rows = append(streams.slots[1].Rows, note.SlotRow(1))
	source.listed = func(push *RecordStreamVersion) {
		push.Entries = append(push.Entries, &RecordStreamEntry{
			Path: "e/0/0/6", Entry: BlobOf(note.EntryBytes(&push.SlotId, 1)),
		})
	}
	streams.version = 2
	for range 2 {
		if err := g.sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(g.rows) != 5 || !slices.Equal(streams.after, []uint64{0, 1}) || auth.decisions != 5 {
		t.Fatalf("wrong suffix or policies: %v, %d", streams.after, auth.decisions)
	}
	second := g.rows[4].entry.Copies[0].AuthPin
	copies := g.rows[1].entry.Copies
	if second == nil || second == first || second == source.push.AuthPin || !bytes.Equal(second.Chain, first.Chain) ||
		second.Version != first.Version || len(copies) != 2 || copies[0].AuthPin != first || copies[1].AuthPin != second ||
		copies[0].Version != 1 || copies[1].Version != 2 || copies[1].SlotId != streams.slots[1].SlotId || copies[1].KeyIndex != 1 {
		t.Fatal("copy locations or pin lifetime changed")
	}
	clear(source.push.AuthPin.Chain)
	if !bytes.Equal(second.Chain, auth.Pin().GetChain()) || !bytes.Equal(first.Chain, auth.Pin().GetChain()) {
		t.Fatal("listing supplied a retained chain")
	}
}

func TestRecordPayloadCopyPinShape(t *testing.T) {
	for _, change := range []string{"version", "chain", "nil", "empty", "unknown"} {
		func(t *testing.T) {
			t.Logf("case %v", change)
			args, streams := testPayloadWithdrawalSource(t)
			source := &testCopyPinStreams{RecordStreams: streams}
			args.Streams = func() RecordStreams { return source }
			if change == "empty" {
				streams.world.auth.pin.Chain = nil
			}
			if change == "unknown" {
				source.listed = func(push *RecordStreamVersion) {
					push.AuthPin.ProtoReflect().SetUnknown([]byte{0x18, 1})
				}
			}
			source.slot = func(push *RecordStreamVersion) {
				switch change {
				case "version":
					push.AuthPin.Version++
				case "chain":
					push.AuthPin.Chain[0] ^= 1
				case "nil":
					push.AuthPin = nil
				case "empty":
					push.AuthPin.Chain = []byte{}
				}
			}
			g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
			if err != nil {
				t.Fatal(err)
			}
			defer g.close()
			testPayloadWithdrawalBodies(t, g, true)
			first := g.rows[0].entry.Copies[0].AuthPin
			next := g.rows[0].entry.Copies[1].AuthPin
			last := g.rows[1].entry.Copies[0].AuthPin
			if first == nil || first == next || first.Version != streams.world.auth.Pin().GetVersion() ||
				!bytes.Equal(first.Chain, streams.world.auth.Pin().GetChain()) || len(first.ProtoReflect().GetUnknown()) != 0 {
				t.Fatal("lost initial copy projection")
			}
			pin := source.push.AuthPin
			switch change {
			case "nil":
				if next != nil || last != nil {
					t.Fatal("absent pin turned into an empty pin")
				}
				return
			case "empty":
				if first.Chain != nil || next.GetChain() == nil || len(next.GetChain()) != 0 {
					t.Fatal("nil and empty chain collapsed")
				}
			case "unknown":
				if next == last || !bytes.Equal(pin.ProtoReflect().GetUnknown(), []byte{0x18, 1}) {
					t.Fatal("unknown fields changed or reached a shared copy")
				}
			}
			for _, got := range []*bridge.AuthPin{next, last} {
				if got == nil || got == pin || got.Version != pin.GetVersion() || !bytes.Equal(got.Chain, pin.GetChain()) ||
					len(got.ProtoReflect().GetUnknown()) != 0 {
					t.Fatal("copy changed the current pin projection")
				}
			}
			if change != "unknown" && next != last {
				t.Fatal("stable suffix did not share its new pin")
			}
		}(t)
	}
}

func TestRecordReaderResidentCopyPins(t *testing.T) {
	args, streams := testPayloadWithdrawalSource(t)
	reader := NewRecordReader(args)
	id := streams.world.auth.logId
	if err := reader.Sync(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	resident := reader.readLog(id).ordered
	if len(resident) != 2 || len(resident[0].Copies) != 2 {
		t.Fatal("wrong ordinary rows")
	}
	seen := map[*bridge.AuthPin]bool{streams.world.auth.Pin(): true}
	for _, rows := range [][]*RecordReadEntry{resident, reader.Entries(id)} {
		for _, row := range rows {
			for _, copy := range row.Copies {
				pin := copy.AuthPin
				if pin == nil || seen[pin] || !bytes.Equal(pin.Chain, streams.world.auth.Pin().GetChain()) {
					t.Fatal("ordinary reader shared push pins")
				}
				seen[pin] = true
			}
		}
	}
	detached := reader.Entries(id)
	clear(detached[0].Copies[0].AuthPin.Chain)
	if !bytes.Equal(detached[0].Copies[1].AuthPin.Chain, streams.world.auth.Pin().GetChain()) ||
		!bytes.Equal(resident[0].Copies[0].AuthPin.Chain, streams.world.auth.Pin().GetChain()) {
		t.Fatal("ordinary pin mutation reached another row")
	}
}
