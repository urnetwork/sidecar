//go:build !js && !ios_extension && !sidecar_http

// Detached opaque reasoning in JSON and authenticated split session entries.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The public archive and detached readers use the same token walk as the
// record projection. Removing a carry must not depend on a personal list.
func TestScrubHistoryOpaqueReasoning(t *testing.T) {
	for _, projection := range []scrubHistory{{}, {RedactionList: newTestRedactionList(t, nil, 116)}} {
		raw := []byte(`{"message":{"sidecarPlan\u0052easoning":{"provider":"plan","items":["cHJpdmF0ZQ=="]},"text":"ordinary"},"nested":[{"ENCRYPTED_CONTENT":"private"},{"encryptedReasoning":"private"}]}`)
		original := bytes.Clone(raw)
		clean, count, err := projection.projectHistoryJson(raw)
		if err != nil || count != 3 || string(clean) != `{"message":{"text":"ordinary"},"nested":[{},{}]}` || !bytes.Equal(raw, original) {
			t.Error("a private field survived or the original changed")
		}
	}
}

// A piece does not prove its own pointer. Resolve both orders on the same
// input to the one-shot and follow paths, preserving an ordinary piece.
func TestScrubHistoryReasoningPieces(t *testing.T) {
	world := newTestRecordBodyWorld()
	run := NewId()
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	seal := func(runId Id, kind RecordKind, message proto.Message) *RecordReadEntry {
		t.Helper()
		sealed, err := RecordSeal(env, &RecordSealArgs{
			LogId: world.auth.logId, RunId: &runId, Kind: kind, Source: RecordSourceObserved,
			TimeMillis: 1762387200000, PolicyVersion: 7, Body: message,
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
		return &RecordReadEntry{
			LogId: world.auth.logId, EntryId: recordIdOf(header.Header.GetEntryId()), Header: header,
			Body: body, SignedBytes: sealed.Signed, Salt: sealed.Salt, Version: sealed.Version, State: RecordEntryLive,
		}
	}
	content := []byte("a detached piece")
	hash := sha256.Sum256(content)
	piece := seal(run, RecordKindSessionBlob, &protocol.SessionBlobBody{PartSha256: hash[:], Count: 1, Content: content})
	parent := func(runId Id, key string, digest []byte) *RecordReadEntry {
		t.Helper()
		part := &protocol.SessionPart{Pointer: "/" + key, Sha256: digest, Size: uint64(len(content)),
			BlobEntryIds: [][]byte{piece.EntryId.Bytes()}, MediaType: sessionPartMediaType}
		item, err := json.Marshal(map[string]any{key: SessionPartRefOf(part)})
		if err != nil {
			t.Fatal(err)
		}
		sum := sessionItemSha256(item)
		chain := sessionChainSha256(nil, sum[:])
		return seal(runId, RecordKindSessionEntry, &protocol.SessionEntryBody{
			NodeId: NewId().Bytes(), Type: 1, Item: item, Parts: []*protocol.SessionPart{part}, ItemSha256: sum[:], ChainSha256: chain[:],
		})
	}
	plain := parent(run, "words", hash[:])
	private := parent(run, "encrypted_content", hash[:])
	request := &RecordExportArgs{LogId: world.auth.logId, Format: RecordExportFormatJsonl, Bodies: true, Confirmed: true}
	check := func(name string, allow bool, entries ...*RecordReadEntry) {
		t.Helper()
		lines, err := (&RecordExport{}).lines(world.auth, request, entries, nil)
		if err != nil || len(lines) != len(entries) {
			t.Errorf("%s missing lines: %v", name, err)
			return
		}
		for index, entry := range entries {
			if entry != piece {
				continue
			}
			var line map[string]any
			if err := json.Unmarshal(lines[index].whole, &line); err != nil {
				t.Fatal(err)
			}
			if line["entry"] == nil || (line["body"] != nil) != allow || (line["salt"] != nil) != allow ||
				(line["fields"] != nil) != allow || line["entry_version"] != nil {
				t.Errorf("wrong piece authority for %s", name)
			}
		}
	}
	check("early", false, piece)
	check("ordinary", true, plain, piece)
	check("ordinary before node", true, piece, plain)
	check("private", false, private, piece)
	check("private before node", false, piece, private)
	check("two parents", false, piece, plain, private)
	check("another run", false, piece, parent(NewId(), "words", hash[:]))
	check("changed hash", false, piece, parent(run, "words", make([]byte, sha256.Size)))
	check("plan", false, piece, parent(run, "sidecarPlanReasoning", hash[:]))
	// Selection is independent of the local proof set. Run this same
	// filter again after losing a parent, a signature or the original id.
	filtered := func(name string, allow bool, local ...*RecordReadEntry) {
		t.Helper()
		lines, err := (&RecordExport{}).lines(world.auth, request, []*RecordReadEntry{piece}, local)
		if err != nil || len(lines) != 1 {
			t.Errorf("%s filtered lines: %v", name, err)
			return
		}
		var line map[string]any
		if err := json.Unmarshal(lines[0].whole, &line); err != nil {
			t.Fatal(err)
		}
		if line["entry"] == nil || (line["salt"] != nil) != allow || (line["body"] != nil) != allow || (line["fields"] != nil) != allow {
			t.Errorf("wrong filtered release for %s", name)
		}
	}
	filtered("ordinary", true, piece, plain)
	filtered("missing", false, piece)
	filtered("private", false, piece, private)
	filtered("duplicate piece", false, piece, plain, piece)
	filtered("duplicate parent", false, plain, piece, plain)
	corrupt := *plain
	corrupt.SignedBytes = nil
	filtered("missing signature", false, piece, &corrupt)
	corrupt = *plain
	corrupt.EntryId = NewId()
	filtered("mismatched id", false, &corrupt, piece)
	corrupt = *plain
	corrupt.LogId = NewId()
	filtered("another log", false, piece, &corrupt)
	corrupt = *plain
	corrupt.Body = private.Body
	filtered("mismatched opening", false, piece, &corrupt)
	corrupt = *plain
	corrupt.Body = nil
	filtered("unavailable", false, piece, &corrupt)
	filtered("ordinary again", true, plain, piece)
	// Existing content and copies contain original openings. A piece
	// arriving in either has no authenticated local parent.
	original := func(entry *RecordReadEntry, allow bool) {
		t.Helper()
		opening := &protocol.Opening{Header: entry.SignedBytes, Salt: entry.Salt, Body: entry.Body}
		if _, err := VerifyRecordOpening(opening); err != nil {
			t.Fatal(err)
		}
		packet, err := proto.Marshal(&protocol.DisclosurePacket{
			Version: RecordDisclosurePacketVersion, LogId: world.auth.logId.Bytes(),
			Entries: []*protocol.DisclosedEntry{{Opening: opening}},
		})
		if err != nil {
			t.Fatal(err)
		}
		content, _, err := recordDisclosureContent(world.auth, [][]byte{packet}, nil)
		if allow && (err != nil || len(content) != 1) || !allow && (!errors.Is(err, ErrRecordDisclosureArgs) || len(content) != 0) {
			t.Error("incorrect content-opening refusal", err)
		}
		nested := seal(run, RecordKindCopy, &protocol.CopyBody{Entries: []*protocol.Opening{opening}})
		if recordFileBodyAllowed(world.auth, nested, nil) != allow {
			t.Error("incorrect nested-opening refusal")
		}
	}
	original(plain, true)
	original(private, false)
	original(piece, false)

}

// A spool with the redactor of a person's device.
type testScrubDisclosureSpool struct {
	RecordSpool
	redactor *Redactor
}

// See SidecarRecord.exportRedactor.
func (self *testScrubDisclosureSpool) Redactor() *Redactor { return self.redactor }

// An opening is the exact original, so a body with a value the person
// redacted is refused rather than masked (SCRUB-15, QD-2050). The entry
// itself stays, and goes as a header once it is erased.
func TestScrubRedactedOriginalIsRefused(t *testing.T) {
	world := newTestRecordBodyWorld()
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	run := NewId()
	seal := func(text string) *RecordReadEntry {
		t.Helper()
		item, err := json.Marshal(map[string]any{"role": "user", "content": text})
		if err != nil {
			t.Fatal(err)
		}
		sum := sessionItemSha256(item)
		chain := sessionChainSha256(nil, sum[:])
		message := &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Type: 1, Item: item, ItemSha256: sum[:], ChainSha256: chain[:]}
		sealed, err := RecordSeal(env, &RecordSealArgs{
			LogId: world.auth.logId, RunId: &run, Kind: RecordKindSessionEntry, Source: RecordSourceObserved,
			TimeMillis: 1762387200000, PolicyVersion: 7, Body: message,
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
		return &RecordReadEntry{
			LogId: world.auth.logId, EntryId: recordIdOf(header.Header.GetEntryId()), Header: header,
			Body: body, SignedBytes: sealed.Signed, Salt: sealed.Salt, Version: sealed.Version, State: RecordEntryLive,
		}
	}
	list, redactor := newTestRedactionList(t, nil, 117), newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	record := &SidecarRecord{writer: &recordWriter{spool: &testScrubDisclosureSpool{redactor: redactor}}}
	holding, plain := seal("ask the violet desk"), seal("ask the front desk")
	allowed := func(entry *RecordReadEntry) bool { return recordDisclosureBodyAllowed(world.auth, entry, record) }
	if !allowed(holding) || !allowed(plain) {
		t.Fatal("refused an original before any redaction")
	}
	if _, err := list.Redact([]byte("violet")); err != nil {
		t.Fatal(err)
	}
	if allowed(holding) {
		t.Error("opened an original with a redacted value")
	}
	if !allowed(plain) {
		t.Error("refused an original without it")
	}
	holding.State = RecordEntryErased
	if !allowed(holding) {
		t.Error("refused the header of an erased entry")
	}

	// a value the person has not answered for stands in the entry as written, so its opening waits for them to keep it
	token := testScrubToken("ghp_", testScrubAlnum, 36, 117)
	asked, _ := redactor.RedactKind(RecordKindSessionEntry, []byte("push with "+token))
	if string(asked) != "push with "+token {
		t.Fatalf("sealed as %q", asked)
	}
	waiting := seal(string(asked))
	if allowed(waiting) {
		t.Error("opened an original with a value nobody answered for")
	}
	testAnswerAll(t, list, RedactionAnswerKeep)
	if !allowed(waiting) {
		t.Error("refused an original with a value the person kept")
	}
}
