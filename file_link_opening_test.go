//go:build !sidecar_http && !ios_extension

// A raw opening carries exactly the bytes the author committed to. Check
// §39.9 at the record's public boundaries, including a member supplying
// content to a team disclosure and an agent signing the inner body.
package sidecar_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Use real commitments and a fresh signing key. An entitled reader can
// open unchanged text, but a resolved private path must stay in the vault.
func TestFileLinkPrivateOpenings(t *testing.T) {
	agentId := sidecar.NewId()
	world := newTestDiscloseWorldWith(t, &testDiscloseOptions{
		agentId:       &agentId,
		prepareMember: func(member *testRecordDevice) { newTestAgentSubkeys(t, member) },
	})
	const secret = "private/finance/notes.md"
	fileId := sidecar.NewId()
	link := &protocol.FileLink{Kind: 1, Who: 1, Where: 2, SidecarId: sidecar.NewId().Bytes(), FileId: fileId.Bytes(), Written: "notes.md", Path: secret, Length: 8}
	appendTranscript := func(links ...*protocol.FileLink) sidecar.Id {
		t.Helper()
		ref := testRecordAppend(t, world.memberRecord, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindTranscript, Source: sidecar.RecordSourceHook, AgentId: &agentId, RunId: &world.runId,
			Body: &protocol.TranscriptBody{FirstLine: 1, LineCount: 1, Lines: []byte("notes.md\n"), Links: links},
		})
		return ref.EntryId
	}
	linkedId, cleanId := appendTranscript(link), appendTranscript()
	if err := world.memberRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	entries := map[sidecar.Id]*sidecar.RecordReadEntry{}
	for _, entry := range world.newReader(nil, nil).sync(t, world.testRecordWorld) {
		entries[entry.EntryId] = entry
	}
	linked, clean := entries[linkedId], entries[cleanId]
	if linked == nil || clean == nil || linked.Version != 3 || clean.Version != 3 || !bytes.Contains(linked.CommittedBody(), []byte(secret)) {
		t.Fatal("fixture did not commit both signed transcripts")
	}
	original := bytes.Clone(linked.CommittedBody())
	refused := func(name string, err, expected error, empty bool) {
		t.Helper()
		if !empty || !errors.Is(err, expected) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), fileId.String()) {
			t.Errorf("%s did not refuse the private opening safely", name)
		}
	}
	disclosure := world.memberRecord.Disclosure()
	blocked, err := disclosure.Open(t.Context(), &sidecar.RecordOpenArgs{EntryIds: []sidecar.Id{cleanId, linkedId}, Confirmed: true})
	refused("direct", err, sidecar.ErrRecordDisclosureArgs, blocked == nil)

	// An existing external packet must pass the same test even when a
	// different device selected the team entry and supplied the opening.
	packet, err := proto.Marshal(&protocol.DisclosurePacket{
		Version: sidecar.RecordDisclosurePacketVersion, LogId: world.vaultId.Bytes(),
		Entries: []*protocol.DisclosedEntry{{Opening: testOpeningOf(linked)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	args := &sidecar.RecordDiscloseArgs{LogId: world.teamRecordId, RunId: &world.runId, Content: [][]byte{packet}, Confirmed: true}
	plan, err := world.adminRecord.Disclosure().Plan(t.Context(), args)
	refused("preview", err, sidecar.ErrRecordDisclosureArgs, plan == nil)
	blocked, err = world.adminRecord.Disclosure().Disclose(t.Context(), args)
	refused("selected content", err, sidecar.ErrRecordDisclosureArgs, blocked == nil)

	export := world.memberRecord.Export()
	request := &sidecar.RecordExportArgs{LogId: world.vaultId, Kinds: []sidecar.RecordKind{sidecar.RecordKindTranscript}, Confirmed: true}
	for _, format := range []sidecar.RecordExportFormat{sidecar.RecordExportFormatJsonl, sidecar.RecordExportFormatGit, sidecar.RecordExportFormatOcsf, sidecar.RecordExportFormatOtel} {
		request.Format = format
		request.Bodies = format == sidecar.RecordExportFormatJsonl || format == sidecar.RecordExportFormatGit
		out, err := export.Export(t.Context(), request)
		refused("body export", err, sidecar.ErrRecordExportArgs, out == nil)
	}
	request.Format, request.Bodies = sidecar.RecordExportFormatJsonl, false
	out, err := export.Export(t.Context(), request)
	if err != nil || len(out.Lines) != 2 {
		t.Fatalf("header-only export failed %v", err)
	}
	for _, line := range out.Lines {
		if bytes.Contains(line, []byte(secret)) || bytes.Contains(line, []byte(base64.StdEncoding.EncodeToString(fileId.Bytes()))) ||
			bytes.Contains(line, []byte("\"body\"")) || bytes.Contains(line, []byte("\"fields\"")) {
			t.Fatal("header-only export disclosed a private field")
		}
	}

	// A link-free agent opening must still verify byte for byte.
	disclosed, err := disclosure.Open(t.Context(), &sidecar.RecordOpenArgs{EntryIds: []sidecar.Id{cleanId}, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	read, err := sidecar.ParseRecordDisclosurePacket(disclosed.Packet)
	if err != nil || len(read.Entries) != 1 {
		t.Fatalf("opening packet failed %v", err)
	}
	opened, err := sidecar.VerifyRecordOpening(read.Entries[0].GetOpening())
	if err != nil || !bytes.Equal(opened.Body, clean.CommittedBody()) {
		t.Fatalf("changed original opening %v", err)
	}
	inner, provenance, err := opened.KindBody(sidecartest.IdentityPublicKeyOf(world.member.key), nil)
	if err != nil || provenance != sidecar.RecordAgentProvenanceVerified || !bytes.Equal(inner, clean.Body) || !bytes.Equal(original, linked.CommittedBody()) {
		t.Fatalf("unchanged opening lost its agent signature %v", err)
	}
}
