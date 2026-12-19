//go:build !sidecar_http && !ios_extension

// A completed handoff authorizes a copy of the file. The original vault
// receipt is private, including its link and the target the app reported.
package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A file receipt cannot be routed to the team, opened, sent as content or
// exported by a follower. Its original signed header remains available.
func TestFileEditorPrivateReceipt(t *testing.T) {
	world := newTestDiscloseWorldWith(t, &testDiscloseOptions{})
	record := world.memberRecord
	const private = "private/financial.md"
	const target = "sensitive destination"
	sum := sha256.Sum256([]byte("handed off"))
	file := &protocol.FileLink{Kind: 8, Who: 1, Where: 2, SidecarId: sidecar.NewId().Bytes(), FileId: sidecar.NewId().Bytes(), Path: private, Sha256: sum[:]}
	draft := &sidecar.RecordDraft{
		Kind: sidecar.RecordKindDisclosure, Source: sidecar.RecordSourceApprover, NoSession: true, LogId: &world.teamRecordId,
		Body: &protocol.DisclosureBody{Act: sidecar.RecordDisclosureActFile, Destination: 2, Target: target, File: file},
	}
	if refs, err := record.Writer().Append(draft); !errors.Is(err, sidecar.ErrRecordRouteNoLog) || len(refs) != 0 {
		t.Fatal("a file receipt could leave through the team route")
	}
	draft.LogId = &world.vaultId
	ref := testRecordAppend(t, record, draft)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var entry *sidecar.RecordReadEntry
	for _, held := range world.newReader(nil, nil).sync(t, world.testRecordWorld) {
		if held.EntryId == ref.EntryId {
			entry = held
		}
	}
	if entry == nil || !bytes.Contains(entry.Body, []byte(private)) || !bytes.Contains(entry.Body, []byte(target)) {
		t.Fatal("private receipt missing from the vault")
	}
	original := bytes.Clone(entry.CommittedBody())
	refused := func(name string, err, expected error, empty bool) {
		t.Helper()
		if !empty || !errors.Is(err, expected) || strings.Contains(err.Error(), private) || strings.Contains(err.Error(), target) {
			t.Errorf("%s did not refuse a private receipt safely", name)
			return
		}
		// A later unreferenced-entry error has the same sentinel. Require
		// the private-body guard before either packet can be assembled.
		if strings.HasPrefix(name, "content") && !strings.Contains(err.Error(), "private or unreadable content opening") {
			t.Errorf("%s reached a later guard", name)
		}
	}
	blocked, err := record.Disclosure().Open(t.Context(), &sidecar.RecordOpenArgs{EntryIds: []sidecar.Id{ref.EntryId}, Confirmed: true})
	refused("opening", err, sidecar.ErrRecordDisclosureArgs, blocked == nil)
	packet, err := proto.Marshal(&protocol.DisclosurePacket{
		Version: sidecar.RecordDisclosurePacketVersion, LogId: world.vaultId.Bytes(),
		Entries: []*protocol.DisclosedEntry{{Opening: testOpeningOf(entry)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	args := &sidecar.RecordDiscloseArgs{LogId: world.teamRecordId, RunId: &world.runId, Content: [][]byte{packet}, Confirmed: true}
	plan, err := world.adminRecord.Disclosure().Plan(t.Context(), args)
	refused("content preview", err, sidecar.ErrRecordDisclosureArgs, plan == nil)
	blocked, err = world.adminRecord.Disclosure().Disclose(t.Context(), args)
	refused("content", err, sidecar.ErrRecordDisclosureArgs, blocked == nil)
	export := record.Export()
	request := &sidecar.RecordExportArgs{LogId: world.vaultId, Kinds: []sidecar.RecordKind{sidecar.RecordKindDisclosure}, Confirmed: true}
	for _, format := range []sidecar.RecordExportFormat{sidecar.RecordExportFormatJsonl, sidecar.RecordExportFormatGit, sidecar.RecordExportFormatOcsf, sidecar.RecordExportFormatOtel} {
		request.Format = format
		request.Bodies = format == sidecar.RecordExportFormatJsonl || format == sidecar.RecordExportFormatGit
		out, err := export.Export(t.Context(), request)
		refused("body export", err, sidecar.ErrRecordExportArgs, out == nil)
	}
	request.Format, request.Bodies = sidecar.RecordExportFormatJsonl, true
	sink := &testExportSink{pathLines: map[string][]string{}}
	record.SetExportSink(sink.open)
	if _, err := export.Follow(t.Context(), request, "/exports/receipts.jsonl"); err != nil {
		t.Fatal(err)
	}
	export.Tick(t.Context())
	if len(sink.lines("/exports/receipts.jsonl")) != 0 {
		t.Fatal("follower disclosed a private receipt")
	}
	request.Bodies = false
	headers, err := export.Export(t.Context(), request)
	if err != nil || len(headers.Lines) == 0 {
		t.Fatalf("header-only export failed %v", err)
	}
	if !bytes.Equal(original, entry.CommittedBody()) {
		t.Fatal("export changed the original signed receipt")
	}
}
