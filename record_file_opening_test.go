//go:build !js && !ios_extension && !sidecar_http

// A detached projection carries the authorized text alone. The original
// signed body and any nested copies retain their exact bytes.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Field readers share the export decoder. Preserve the visible words
// without handing out their private resolution or changing the source.
func TestFileLinkPrivateProjection(t *testing.T) {
	links := []*protocol.FileLink{{Kind: 1, Who: 1, Where: 3, SidecarId: NewId().Bytes(), FileId: NewId().Bytes(), Written: "a.md", Path: "private/a.md", Length: 4}}
	words := []byte("a.md")
	for _, c := range []struct {
		kind    RecordKind
		message proto.Message
		field   string
	}{
		{kind: RecordKindTranscript, message: &protocol.TranscriptBody{Lines: words, Links: links}, field: "lines"},
		{kind: RecordKindToolCall, message: &protocol.ToolCallBody{Input: words, Links: links}, field: "input"},
		{kind: RecordKindSessionEntry, message: &protocol.SessionEntryBody{Item: words, Links: links}, field: "item"},
	} {
		body, err := proto.Marshal(c.message)
		if err != nil {
			t.Fatal(err)
		}
		original := bytes.Clone(body)
		fields := recordExportBodyFields(c.kind, body)
		if _, leaked := fields["links"]; leaked || fields[c.field] != hex.EncodeToString(words) || !bytes.Equal(body, original) {
			t.Errorf("unsafe or altered %s text projection", c.kind)
		}
	}
}

// Commit a real link-free message, then try substituting a different
// field source or hiding a linked opening behind a second body field.
func TestFileLinkPrivateCopy(t *testing.T) {
	world := newTestOpenStreamWorld(evsTestDiskStore(t))
	auth := testOpenStreamAuth{world: world}
	reader := world.reader(&[]SidecarRecordAlarm{})
	open := func(kind RecordKind, version uint32, message proto.Message) *RecordReadEntry {
		t.Helper()
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		sealed := world.entry(t, kind, version, version, BlobOf(body))
		entry, err := world.open(t, reader, sealed)
		if err != nil || entry.BodyInvalid || !bytes.Equal(entry.Body, body) {
			t.Fatalf("version %d did not open its fixture %v", version, err)
		}
		entry.SignedBytes = sealed.signedHeader
		return entry
	}
	links := []*protocol.FileLink{{Kind: 1, Who: 1, Where: 3, SidecarId: NewId().Bytes(), FileId: NewId().Bytes(), Written: "a.md", Path: "private/a.md", Length: 4}}
	for _, version := range []uint32{recordEntryVersion, recordEntryVersionAgent, recordEntryVersionAgentHash} {
		sum := sha256.Sum256([]byte("exported"))
		receipt := &protocol.DisclosureBody{
			Act: RecordDisclosureActFile, Destination: 2, Target: "private folder",
			File: &protocol.FileLink{Kind: 8, Who: 1, Where: 3, SidecarId: NewId().Bytes(), FileId: NewId().Bytes(), Path: "private/a.md", Sha256: sum[:]},
		}
		file := open(RecordKindDisclosure, version, receipt)
		original := bytes.Clone(file.Body)
		inside := &protocol.Opening{Header: file.SignedBytes, Salt: file.Salt, Body: file.CommittedBody(), Version: recordOpeningVersion(version)}
		copyOfFile := open(RecordKindCopy, recordEntryVersion, &protocol.CopyBody{Entries: []*protocol.Opening{inside}})
		if recordFileBodyAllowed(auth, file, nil) || recordFileBodyAllowed(auth, copyOfFile, nil) {
			t.Errorf("version %d disclosed a linked file receipt", version)
		}
		fields := recordExportBodyFields(RecordKindDisclosure, file.Body)
		if fields["file"] != nil || fields["target"] != nil || fields["act"] == nil || !bytes.Equal(file.Body, original) {
			t.Errorf("version %d disclosed a private field or changed the receipt", version)
		}
		for _, body := range []*protocol.DisclosureBody{
			{Act: RecordDisclosureActPacket, PacketSha256: sum[:], EntryIds: [][]byte{NewId().Bytes()}},
			{Act: RecordDisclosureActOpening, PacketSha256: sum[:], EntryIds: [][]byte{NewId().Bytes()}},
			{Act: RecordDisclosureActExport, Format: uint32(RecordExportFormatJsonl)},
		} {
			if !recordFileBodyAllowed(auth, open(RecordKindDisclosure, version, body), nil) {
				t.Errorf("version %d refused ordinary disclosure act %d", version, body.Act)
			}
		}
		entry := open(RecordKindTranscript, version, &protocol.TranscriptBody{Lines: []byte("safe words")})
		opening := &protocol.Opening{Header: entry.SignedBytes, Salt: entry.Salt, Body: entry.CommittedBody(), Version: recordOpeningVersion(version)}
		copied := open(RecordKindCopy, recordEntryVersion, &protocol.CopyBody{Entries: []*protocol.Opening{opening}})
		if !recordFileBodyAllowed(auth, entry, nil) || !recordFileBodyAllowed(auth, copied, nil) {
			t.Errorf("version %d refused a verified original or nested opening", version)
		}
		entry.Body = []byte{}
		if recordFileBodyAllowed(auth, entry, nil) {
			t.Errorf("version %d fields differed from the authenticated original", version)
		}
		linked := open(RecordKindTranscript, version, &protocol.TranscriptBody{Lines: []byte("a.md"), Links: links})
		if recordFileBodyAllowed(auth, linked, nil) {
			t.Errorf("version %d exposed a linked original", version)
		}
	}
	for _, agent := range []bool{false, true} {
		number := protowire.Number(3)
		if agent {
			number = 1
		}
		behind := protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), []byte("private"))
		front := protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), []byte("safe"))
		if !recordFileEnvelope(front, agent) || recordFileEnvelope(append(behind, front...), agent) {
			t.Fatal("a later body hid the original in the opening")
		}
	}
}
