//go:build !js && !ios_extension && !sidecar_http

// Exercise the representation boundaries shared by one-shot exports and
// follow jobs. Missing or malformed bytes cannot establish a safe original.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The very same linked body must be refused inline, in an agent wrapper,
// inside an opened copy and after the reader has spilled it to disk.
func TestFileLinkPrivateEgress(t *testing.T) {
	world := newTestRecordBodyWorld()
	links := []*protocol.FileLink{{Kind: 1, Who: 1, Where: 2, SidecarId: NewId().Bytes(), FileId: NewId().Bytes(), Written: "file.md", Path: "private/file.md", Length: 7}}
	seal := func(kind RecordKind, message proto.Message) *RecordReadEntry {
		t.Helper()
		env := testRecordSealEnv(t, world.writerId, world.key, testRecordSealedFixture().randoms[0])
		sealed, err := RecordSeal(env, &RecordSealArgs{
			LogId: world.auth.logId, Kind: kind, Source: RecordSourceObserved, TimeMillis: 1762387200000, PolicyVersion: 7, Body: message,
		})
		if err != nil {
			t.Fatal(err)
		}
		header, err := sealed.Header()
		if err != nil {
			t.Fatal(err)
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{Header: header, Body: body, SignedBytes: sealed.Signed, Salt: sealed.Salt, Version: sealed.Version, State: RecordEntryLive}
	}
	request := &RecordExportArgs{Format: RecordExportFormatJsonl, Bodies: true, Confirmed: true}
	export := &RecordExport{}
	blocked := func(name string, entry *RecordReadEntry) {
		t.Helper()
		lines, err := export.lines(world.auth, request, []*RecordReadEntry{entry}, nil)
		if !errors.Is(err, ErrRecordExportArgs) || len(lines) != 0 {
			t.Errorf("%s escaped through the export stream", name)
		}
	}
	linked := seal(RecordKindTranscript, &protocol.TranscriptBody{Lines: []byte("file.md"), Links: links})
	blocked("transcript", linked)
	blocked("call", seal(RecordKindToolCall, &protocol.ToolCallBody{ToolName: "read", Links: links}))
	blocked("session", seal(RecordKindSessionEntry, &protocol.SessionEntryBody{
		NodeId: NewId().Bytes(), Type: 1, Item: []byte("{}"), ItemSha256: make([]byte, sha256.Size), ChainSha256: make([]byte, sha256.Size), Links: links,
	}))
	opening := &protocol.Opening{Header: linked.SignedBytes, Salt: linked.Salt, Body: linked.Body}
	if _, err := VerifyRecordOpening(opening); err != nil {
		t.Fatal(err)
	}
	blocked("nested opening", seal(RecordKindCopy, &protocol.CopyBody{Entries: []*protocol.Opening{opening}}))
	malformed := *linked
	malformed.Body = []byte{0xff}
	blocked("malformed", &malformed)
	malformed.Body = []byte{0x28, 0x01} // field 5 with the wrong wire type
	blocked("malformed link field", &malformed)
	malformed.Body = []byte{}
	malformed.Sealed = linked.Body
	malformed.Version = 3
	blocked("mismatched wrapper", &malformed)
	malformed.Version = 98
	blocked("unknown version", &malformed)

	// Force the threshold transition even on a host with ample memory.
	blob, err := CopyToBlob(evsTestDiskStore(t), NewBlobBudget(0), bytes.NewReader(linked.Body), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	stream := *linked
	stream.Body = nil
	stream.CommittedBlob = blob
	stream.BodyBlob = blob
	blocked("streamed opening", &stream)
	request.Bodies = false
	if lines, err := export.lines(world.auth, request, []*RecordReadEntry{&stream}, nil); err != nil || len(lines) != 1 || lines[0].body != nil {
		t.Fatal("private stream prevented safe header-only export")
	}
}
