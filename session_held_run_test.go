//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A real enrolled reader keeps the original run even when its body
// goes away. An explicit stored run takes precedence over every header.
func TestSessionHeldRunEnrolled(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeIsland)
	reader, vault := record.Reader(), streams.world.auth.logId
	if err := reader.Sync(t.Context(), vault); err != nil {
		t.Fatal(err)
	}
	testPinFetchRows(t, reader, streams, 0, true)
	caps := newTestSessionTotals(t, record).storage.caps
	body := &recordHeldBody{LogId: vault, Seq: streams.notes[0].Seq}
	want := Id(bytes.Repeat([]byte{0x77}, 16))
	if got := caps.heldRunId(vault, body); got != want || reader.pinSession != host.records.pinSession {
		t.Fatalf("deferred run: %v", got)
	}
	reader.noteErased(vault, []Id{streams.notes[0].EntryId}, nil)
	if got := caps.heldRunId(vault, body); got != want {
		t.Fatalf("erasure lost the run: %v", got)
	}
	body.RunId = []byte{1}
	if got := caps.heldRunId(vault, body); got != want {
		t.Fatalf("short document field blocked fallback: %v", got)
	}
	stored := NewId()
	body.RunId = stored.Bytes()
	if got := caps.heldRunId(vault, body); got != stored {
		t.Fatalf("document lost precedence: %v", got)
	}
	body.RunId = nil
	if got := caps.heldRunId(NewId(), body); got != (Id{}) {
		t.Fatalf("cross-vault attribution: %v", got)
	}
}

// Isolate ties and missing run IDs in the historical read-order rule.
func TestSessionHeldRunOrder(t *testing.T) {
	_, record, _ := testPinFetch(t, StorageModeNetwork)
	caps := newTestSessionTotals(t, record).storage.caps
	writer, vault, first, later := record.writer.sidecarId, NewId(), NewId(), NewId()
	row := func(id Id, seq uint64, run []byte) *RecordReadEntry {
		return &RecordReadEntry{Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			WriterSidecarId: id.Bytes(), Seq: seq, RunId: run,
		}}}
	}
	log := record.Reader().readLog(vault)
	log.ordered = []*RecordReadEntry{
		row(NewId(), 7, later.Bytes()), row(writer, 8, later.Bytes()),
		row(writer, 7, first.Bytes()), row(writer, 7, later.Bytes()),
		row(writer, 9, nil), row(writer, 9, later.Bytes()),
	}
	log.ordered[2].State = RecordEntryForked
	for _, tc := range []struct {
		seq  uint64
		want Id
	}{{seq: 7, want: first}, {seq: 8, want: later}, {seq: 9, want: Id{}}, {seq: 10, want: Id{}}} {
		if got := caps.heldRunId(vault, &recordHeldBody{Seq: tc.seq}); got != tc.want {
			t.Fatalf("sequence %d: got %v, want %v", tc.seq, got, tc.want)
		}
	}
}

// A refresh can start after the cap decision but before coverage is
// filed. Such a receipt needs its own writer's signed header, including
// in a verified suffix still waiting for the archive operation.
func TestSessionHeldRunPending(t *testing.T) {
	g, streams, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{})
	reader, vault := g.reader, g.logId
	world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
	original := reader.streams
	reader.streams = func() RecordStreams { return &testRecordBodySink{} }
	if err := g.sync(t.Context()); err != nil || !g.complete || g.visible != 0 {
		t.Fatalf("initial empty vault: %v", err)
	}
	reader.streams = original
	if world.tick(t).Capped() {
		t.Fatal("unexpected initial hold")
	}
	if err := g.sync(t.Context()); !errors.Is(err, ErrBlobTooLarge) || !g.archive.pending ||
		g.visible != 0 || len(g.rows) != 4 || !g.rows[2].entry.BodyApart || g.headers == nil {
		t.Fatalf("expected a verified unpublished suffix: %v", err)
	}
	g.headers.store = &testInlineStore{SidecarStore: g.headers.store, fault: errors.New("unavailable headers")}
	world.refused(t, t.Context(), errRecordPayloadBusy, 0)
	body := &recordHeldBody{LogId: vault, Seq: streams.more[1].Seq}
	want := Id(bytes.Repeat([]byte{0x77}, 16))
	caps := world.storage.caps
	if got := caps.heldRunId(vault, body); got != want {
		t.Fatalf("verified header lost before archive publication: %v", got)
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	world.refused(t, t.Context(), ErrBlobClosed, 0)
	if got := caps.heldRunId(vault, body); got != want {
		t.Fatalf("retirement changed post-drop attribution: %v", got)
	}
}
