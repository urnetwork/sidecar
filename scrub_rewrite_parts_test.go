//go:build !ios_extension && !sidecar_http

// The history rewrite of a session's part of more than one piece (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): one a
// device left between two pieces, and one two devices replaced at once. Every value is made up.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A run whose journal keeps a part in pieces of pieceByteCount, up to the call of the tool whose result is large, and the
// device that journals it, which may erase in the vault.
func newTestSharePartWorld(t *testing.T, pieceByteCount int, prompt string) (*testSessionJournalWorld, *testShareDevice, *testSessionRecorder, string) {
	t.Helper()
	settings, body := sidecar.DefaultSessionSettings(), *sidecar.DefaultRecordBodySettings()
	body.BlobByteCount = pieceByteCount
	settings.Body = &body
	session := newTestSessionJournalWorld(t, settings, nil)
	recorder := newTestSessionRecorder(t, session)
	system := recorder.message("", testSessionRebuildSystem("Read."), "")
	asked := recorder.message(recorder.message(system, testSessionRebuildUser(prompt), ""),
		testSessionRebuildAssistant("", "", &sidecar.HarnessPiToolCall{Id: "call_b", Name: "evs_read", Arguments: json.RawMessage(`{"path":"big.txt"}`)}), "")
	session.world.admit(session.device)
	list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: session.world.clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := list.JoinKeysForTest(list); err != nil {
		t.Fatal(err)
	}
	laptop := &testShareDevice{testRecordDevice: session.device, list: list, record: session.record}
	laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
	return session, laptop, recorder, asked
}

// Passes count times, where one that leaves something to the next is no failure. The last pass's error.
func (self *testShareDevice) attempt(count int) error {
	self.t.Helper()
	var left error
	for range count {
		if _, left = self.share.Step(self.t.Context()); left != nil && !errors.Is(left, sidecar.ErrRedactionHistoryLeft) &&
			!errors.Is(left, sidecar.ErrRedactionVaultUnavailable) {
			self.t.Fatal(left)
		}
		if err := self.record.Flush(self.t.Context()); err != nil {
			self.t.Fatal(err)
		}
		self.world.clock.Advance(time.Second)
	}
	return left
}

// Whether every redaction of the list is done, with nothing left.
func (self *testShareDevice) done() bool {
	self.t.Helper()
	view := self.view()
	for _, entry := range view.Entries {
		if progress := view.Progress[entry.Id]; progress == nil || !progress.Done || progress.LeftCount != 0 {
			return false
		}
	}
	return !view.HistoryRewritePending
}

// The pieces the vault holds, in the order written, as a reader of its own shows them with every body fetched.
func (self *testRecordWorld) pieces() []*sidecar.RecordReadEntry {
	self.t.Helper()
	reader := self.newReader(nil, nil)
	reader.sync(self.t, self)
	if _, err := reader.reader.FetchBodies(self.t.Context(), self.vaultId, nil); err != nil {
		self.t.Fatal(err)
	}
	pieces := []*sidecar.RecordReadEntry{}
	for _, entry := range reader.reader.Entries(self.vaultId) {
		if entry.Kind() == sidecar.RecordKindSessionBlob {
			pieces = append(pieces, entry)
		}
	}
	return pieces
}

func testSharePiece(t *testing.T, entry *sidecar.RecordReadEntry) *protocol.SessionBlobBody {
	t.Helper()
	piece := &protocol.SessionBlobBody{}
	if err := proto.Unmarshal(entry.BodyBytes(), piece); err != nil {
		t.Fatal(err)
	}
	return piece
}

// A pass that stops between two pieces of one part leaves the part as it was, whichever half of a value that stands across
// the cut the second holds: the next pass, of the same process or another, replaces them all, and no word but the value is
// lost.
func TestRedactionRewriteStoppedBetweenPieces(t *testing.T) {
	for _, restart := range []bool{false, true} {
		const value = "orchard-7f3a9c-north"
		before, after := strings.Repeat("a large line\n", 1000)+"it says ", "\n"+strings.Repeat("a large line\n", 1000)
		session, laptop, recorder, asked := newTestSharePartWorld(t, len(before)+len(value)/2, "Read big.txt.")
		world := session.world
		result := recorder.message(asked, testSessionRebuildResult("call_b", "evs_read", before+value+after), "")
		recorder.message(result, testSessionRebuildUser("Thanks."), "")
		if err := session.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if pieces := world.pieces(); len(pieces) != 2 {
			t.Fatalf("the part has %d pieces, not 2", len(pieces))
		}
		replacements := 0
		laptop.locks = func(body []byte) bool {
			header, err := sidecar.ParseStoredRecordHeader(body)
			if err != nil || sidecar.RecordKind(header.Header.GetKind()) != sidecar.RecordKindRedacted {
				return false
			}
			replacements += 1
			return replacements == 2
		}
		laptop.redact(value)
		stopped := false
		for range 4 {
			if stopped = errors.Is(laptop.attempt(1), sidecar.ErrRedactionVaultUnavailable); stopped {
				break
			}
		}
		if !stopped || laptop.done() {
			t.Fatalf("restart %t: no pass stopped between the pieces", restart)
		}
		shown := []byte{}
		for index, entry := range world.pieces() {
			if entry.State != sidecar.RecordEntryLive {
				t.Fatalf("restart %t: piece %d reads %s with one of the two replaced", restart, index, entry.State)
			}
			shown = append(shown, testSharePiece(t, entry).GetContent()...)
		}
		if string(shown) != before+value+after {
			t.Fatalf("restart %t: a part with one of its two pieces replaced does not read as before", restart)
		}
		if restart {
			session.record = laptop.open()
			laptop.record = session.record
			laptop.share = sidecar.NewScrubShareForTest(laptop.record, laptop.list, func() error { return nil })
		}
		if err := laptop.attempt(4); err != nil || !laptop.done() {
			t.Fatalf("restart %t: the redaction ends as %+v: %v", restart, laptop.progress(), err)
		}
		for _, held := range []string{value, value[:len(value)/2], value[len(value)/2:]} {
			world.requireGone(held, laptop)
		}
		standing := 0
		for _, stored := range world.storedEntries(laptop.sidecarId) {
			if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindRedacted && stored.body != nil {
				standing += 1
			}
		}
		if standing != 3 {
			t.Fatalf("restart %t: %d replacements stand, not those of the two pieces and their node", restart, standing)
		}
		reading, _, view := session.openOn(t, recorder.run.RunId)
		parts := 0
		for _, node := range view.Nodes {
			if node.Invalid != nil {
				t.Fatal(node.Invalid)
			}
			for _, part := range node.PartBytes {
				parts += 1
				if !bytes.HasPrefix(part, []byte(before+"[REDACTED:")) || !bytes.HasSuffix(part, []byte("]"+after)) || bytes.Count(part, []byte("[REDACTED:")) != 1 {
					t.Fatalf("restart %t: the part of %d bytes does not read as it was with the marker", restart, len(part))
				}
			}
		}
		if parts != 1 {
			t.Fatalf("restart %t: %d parts are whole, not 1", restart, parts)
		}
		testShareAlarms(t, reading, session.device)
	}
}

// Two devices that replace the pieces of one part at once: whichever device's replacement of a piece is the newer, all the
// pieces are shown by those of one device, the one that wrote last, and one that wrote some of them alone shows none.
func TestRedactionShowsAPartByOneDevicesReplacements(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	world.admit(phone.testRecordDevice)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	piece := func(index int, contents ...string) *protocol.SessionBlobBody {
		sum := sha256.Sum256([]byte(strings.Join(contents, "")))
		return &protocol.SessionBlobBody{PartSha256: sum[:], Index: uint32(index), Count: uint32(len(contents)), Content: []byte(contents[index])}
	}
	refs := []*sidecar.RecordEntryRef{}
	for index := range 2 {
		refs = append(refs, laptop.write(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId, Rides: true, Body: piece(index, "first", "second"),
		})...)
	}
	erasureIds := map[*testShareDevice]sidecar.Id{laptop: sidecar.NewId(), phone: sidecar.NewId()}
	replace := func(device *testShareDevice, index int, contents ...string) {
		body, err := proto.Marshal(piece(index, contents...))
		if err != nil {
			t.Fatal(err)
		}
		device.write(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindRedacted, Source: sidecar.RecordSourceApprover, LogId: &world.vaultId, NoSession: true,
			Body: &protocol.RedactedBody{
				Original:     &protocol.ContentRef{RepoId: world.vaultId.Bytes(), ObjectId: refs[index].EntryId.Bytes(), Commitment: refs[index].Commitment[:]},
				OriginalKind: uint32(sidecar.RecordKindSessionBlob), Body: body, ErasureId: erasureIds[device].Bytes(),
			},
		})
		world.clock.Advance(time.Second)
	}
	requireBy := func(when string, device *testShareDevice) {
		for index, ref := range refs {
			entry := laptop.shown(ref.EntryId)
			if device == nil && entry.Redacted != nil || device != nil && (entry.Redacted == nil || entry.Redacted.WriterSidecarId != device.sidecarId) {
				t.Fatalf("%s: piece %d reads %s, by %+v", when, index, entry.State, entry.Redacted)
			}
		}
	}
	replace(laptop, 0, "1st", "2nd")
	requireBy("one of the laptop's two", nil)
	replace(phone, 0, "I", "II")
	replace(phone, 1, "I", "II")
	requireBy("both of the phone's", phone)
	replace(laptop, 1, "1st", "2nd")
	requireBy("the laptop's second, the newest", laptop)
}
