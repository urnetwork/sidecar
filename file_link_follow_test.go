//go:build !sidecar_http

// An incremental export must refuse an entire batch before its first
// write when the final row would disclose a private file resolution.
package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Compare two followers of the same vault. A safe header-only follower
// advances exactly once, while an unsafe body follower never opens a sink.
func TestFileLinkPrivateFollow(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	sink := &testExportSink{pathLines: map[string][]string{}}
	record.SetExportSink(sink.open)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	link := &protocol.FileLink{Kind: 1, Who: 1, Where: 2, SidecarId: sidecar.NewId().Bytes(), FileId: sidecar.NewId().Bytes(), Written: "file.md", Path: "private/file.md", Length: 7}
	for _, links := range [][]*protocol.FileLink{nil, {link}} {
		testRecordAppend(t, record, &sidecar.RecordDraft{
			RunId: &runId, Source: sidecar.RecordSourceHook, Kind: sidecar.RecordKindTranscript,
			Body: &protocol.TranscriptBody{FirstLine: 1, LineCount: 1, Lines: []byte("file.md\n"), Links: links},
		})
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	args := &sidecar.RecordExportArgs{
		LogId: world.vaultId, Format: sidecar.RecordExportFormatJsonl, Kinds: []sidecar.RecordKind{sidecar.RecordKindTranscript}, Confirmed: true,
	}
	export := record.Export()
	if _, err := export.Follow(t.Context(), args, "/exports/headers.jsonl"); err != nil {
		t.Fatal(err)
	}
	args.Bodies = true
	if _, err := export.Follow(t.Context(), args, "/exports/bodies.jsonl"); err != nil {
		t.Fatal(err)
	}
	export.Tick(t.Context())
	if len(sink.lines("/exports/headers.jsonl")) != 2 || len(sink.lines("/exports/bodies.jsonl")) != 0 {
		t.Fatal("the follow job leaked a partial or linked batch or lost header-only output")
	}
}
