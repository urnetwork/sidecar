//go:build !ios_extension && !sidecar_http && !js

// The history rewrite of a session's part of more than one piece (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): one a
// device left between two pieces, one with a piece that never comes, and one whose next piece may still come. Every value
// is made up.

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

// The pieces the vault holds, in the order written, as another process of this device reads them, with every body fetched.
func (self *testShareDevice) pieces() []*sidecar.RecordReadEntry {
	self.t.Helper()
	reader := self.cold().Reader()
	if err := reader.Sync(self.t.Context(), self.world.vaultId); err != nil {
		self.t.Fatal(err)
	}
	if _, err := reader.FetchBodies(self.t.Context(), self.world.vaultId, nil); err != nil {
		self.t.Fatal(err)
	}
	pieces := []*sidecar.RecordReadEntry{}
	for _, entry := range reader.Entries(self.world.vaultId) {
		if entry.Kind() == sidecar.RecordKindSessionBlob {
			pieces = append(pieces, entry)
		}
	}
	return pieces
}

// The piece of a shared session that the entry holds.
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
		if pieces := laptop.pieces(); len(pieces) != 2 {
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
		for index, entry := range laptop.pieces() {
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

// Holds the run's page, and each long text of it, to what Open reads of the run.
func requireSharePage(t *testing.T, when string, record *sidecar.SidecarRecord, view *sidecar.SessionRunView) {
	t.Helper()
	reader := record.SessionReader()
	page, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: view.RunId})
	if err != nil {
		t.Fatalf("%s: %v", when, err)
	}
	nodes := map[sidecar.Id]*sidecar.SessionReadNode{}
	for _, node := range view.Nodes {
		nodes[node.EntryId] = node
	}
	if len(page.Nodes) != len(nodes) || page.HasOlder || page.AwayCount != 0 {
		t.Fatalf("%s: a page of %d nodes with %d away, not the run's %d", when, len(page.Nodes), page.AwayCount, len(nodes))
	}
	for i, node := range page.Nodes {
		whole := nodes[node.EntryId]
		if whole == nil || node.Invalid != "" || node.State != whole.State || len(node.Item) == 0 || !bytes.Equal(node.Item, whole.Body.GetItem()) {
			t.Fatalf("%s: node %d reads %s with %d bytes (%s), not as Open reads it", when, i, node.State, len(node.Item), node.Invalid)
		}
		for _, part := range node.Parts {
			read := []byte{}
			for int64(len(read)) < int64(part.Size) {
				piece, err := reader.Part(t.Context(), &sidecar.SessionPartArgs{RunId: view.RunId, SessionPagePosition: node.SessionPagePosition,
					Pointer: part.Pointer, Offset: int64(len(read))})
				if err != nil || len(piece.Data) == 0 {
					t.Fatalf("%s: the part of node %d from byte %d: %v", when, i, len(read), err)
				}
				read = append(read, piece.Data...)
			}
			if !bytes.Equal(read, whole.PartBytes[part.Pointer]) {
				t.Fatalf("%s: the part of node %d has %d bytes, not the %d that Open reads", when, i, len(read), len(whole.PartBytes[part.Pointer]))
			}
		}
	}
}

// A screen that reads a run by the page has the marker where the value stood, and the words beside it, once the rewrite
// took the value out of the vault: on a device that read the run before and keeps its own copy, and on one that reads it
// first now. Between the pieces' replacement and their node's, the long text is away and not a fault of the run's writer.
func TestRedactionRewriteShowsInTheRunsPages(t *testing.T) {
	const value = "orchard-7f3a9c-north"
	before, after := strings.Repeat("a large line\n", 1000)+"it says ", "\n"+strings.Repeat("a large line\n", 1000)
	pieceByteCount := len(before) + len(value)/2
	session, laptop, recorder, asked := newTestSharePartWorld(t, pieceByteCount, "Read big.txt.")
	result := recorder.message(asked, testSessionRebuildResult("call_b", "evs_read", before+value+after), "")
	recorder.message(result, testSessionRebuildUser("Thanks."), "")

	// another device read the run before, whose text it keeps
	tablet, kept, view := session.openOn(t, recorder.run.RunId)
	settings, body := sidecar.DefaultSessionSettings(), *sidecar.DefaultRecordBodySettings()
	body.BlobByteCount = pieceByteCount
	settings.Body = &body
	_, store := testSessionPageStore(t)
	kept.KeepSessionText(store, settings)
	requireSharePage(t, "before the redaction", kept, view)

	replacements := 0
	laptop.locks = func(body []byte) bool {
		header, err := sidecar.ParseStoredRecordHeader(body)
		if err != nil || sidecar.RecordKind(header.Header.GetKind()) != sidecar.RecordKindRedacted {
			return false
		}
		replacements += 1
		return replacements == 3
	}
	laptop.redact(value)
	stopped := false
	for range 4 {
		if stopped = errors.Is(laptop.attempt(1), sidecar.ErrRedactionVaultUnavailable); stopped {
			break
		}
	}
	if !stopped || laptop.done() {
		t.Fatal("no pass stopped between the pieces and their node")
	}
	page, err := kept.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: recorder.run.RunId})
	if err != nil {
		t.Fatal(err)
	}
	parts := 0
	for _, node := range page.Nodes {
		for _, part := range node.Parts {
			parts += 1
			_, err := kept.SessionReader().Part(t.Context(), &sidecar.SessionPartArgs{RunId: recorder.run.RunId, SessionPagePosition: node.SessionPagePosition, Pointer: part.Pointer})
			if !errors.Is(err, sidecar.ErrSessionPartAway) {
				t.Fatalf("a part whose pieces are replaced and whose node is not reads %v", err)
			}
		}
	}
	if parts != 1 {
		t.Fatalf("the page names %d parts, not 1", parts)
	}
	testShareAlarms(t, tablet)

	if err := laptop.attempt(4); err != nil {
		t.Fatalf("the redaction stands at %+v: %v", laptop.progress(), err)
	}
	session.world.requireGone(value, laptop)
	phone, fresh, view := session.openOn(t, recorder.run.RunId)
	marked := 0
	for _, node := range view.Nodes {
		for _, part := range node.PartBytes {
			marked += bytes.Count(part, []byte("[REDACTED:"))
		}
	}
	if marked != 1 {
		t.Fatalf("the run holds %d markers in its parts, not 1", marked)
	}
	requireSharePage(t, "on the device that read it before", kept, view)
	requireSharePage(t, "on a device that reads it now", fresh, view)
	requireSharePage(t, "on the device that redacted", session.record, view)
	testShareAlarms(t, tablet, phone, session.device)
}

// A device whose spool dropped the first piece of a part and sent the second never sends the first: a value in the second
// goes from it by itself, and neither its redaction nor another waits for what never comes.
func TestRedactionRewriteOfAPartWithADroppedPiece(t *testing.T) {
	const asks, holds = "harbor-51c0de-south", "orchard-7f3a9c-north"
	const pieceByteCount = 16 * 1024
	session, laptop, recorder, asked := newTestSharePartWorld(t, pieceByteCount, "Is "+asks+" in big.txt?")
	world, runId := session.world, recorder.run.RunId
	if err := session.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	holding := true
	session.record.SetBodyHold(func(sidecar.Id) bool { return holding })
	large := strings.Repeat("a large line\n", 1500) + "it says " + holds + "\n" + strings.Repeat("a large line\n", 500)
	result := recorder.message(asked, testSessionRebuildResult("call_b", "evs_read", large), "")
	if err := session.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	held, err := session.record.HeldBodies(world.vaultId)
	if err != nil || len(held) != 3 {
		t.Fatalf("held %v, not two pieces and their node: %v", held, err)
	}
	if dropped, err := session.record.DropHeldBodies(world.vaultId, held[:1]); err != nil || len(dropped) != 1 {
		t.Fatalf("dropped %v: %v", dropped, err)
	}
	gap, err := sidecar.RecordCoverageGap(sidecar.RecordCoverageGapSpoolDrop, 1)
	if err != nil {
		t.Fatal(err)
	}
	testRecordAppend(t, session.record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved, RunId: &runId,
		Body: &protocol.Coverage{RunId: runId.Bytes(), Sources: []string{sidecar.RecordCoverageSourceHarness}, Gaps: []string{gap},
			BodiesDropped: []*protocol.SeqRange{{First: held[0], Last: held[0]}}},
	})
	holding = false
	recorder.message(result, testSessionRebuildUser("Thanks."), "")
	if err := session.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pieces := laptop.pieces(); len(pieces) != 2 || pieces[0].State != sidecar.RecordEntryDropped || pieces[1].State != sidecar.RecordEntryLive {
		t.Fatalf("the vault holds %d pieces, not one dropped and one live", len(pieces))
	}
	laptop.redact(asks)
	laptop.redact(holds)
	if err := laptop.attempt(6); err != nil || !laptop.done() {
		t.Fatalf("the redactions end as %+v: %v", laptop.view().Progress, err)
	}
	// a body that came after its header, or never, is not where requireGone looks for it
	reader := world.newReader(nil, nil)
	reader.sync(t, world)
	if _, err := reader.reader.FetchBodies(t.Context(), world.vaultId, nil); err != nil {
		t.Fatal(err)
	}
	for _, entry := range reader.reader.Entries(world.vaultId) {
		if body := entry.BodyBytes(); bytes.Contains(body, []byte(asks)) || bytes.Contains(body, []byte(holds)) {
			t.Fatalf("a %s of the vault still shows a redacted value", entry.Kind())
		}
	}
	alone := laptop.pieces()[1]
	piece := testSharePiece(t, alone)
	if sum := sha256.Sum256(piece.GetContent()); alone.State != sidecar.RecordEntryRedacted || !bytes.Equal(piece.GetPartSha256(), sum[:]) ||
		piece.GetIndex() != 0 || piece.GetCount() != 1 || !strings.HasPrefix(string(piece.GetContent()), large[pieceByteCount:pieceByteCount+1000]) {
		t.Fatalf("the piece that came reads %s, as %d of %d", alone.State, piece.GetIndex(), piece.GetCount())
	}
	reading, _, view := session.openOn(t, runId)
	for _, node := range view.Nodes {
		if node.Invalid != nil {
			t.Fatal(node.Invalid)
		}
	}
	// a page's reader is told that the rest of the part is gone, which no later read brings
	settings, body := sidecar.DefaultSessionSettings(), *sidecar.DefaultRecordBodySettings()
	body.BlobByteCount = pieceByteCount
	settings.Body = &body
	_, store := testSessionPageStore(t)
	session.record.KeepSessionText(store, settings)
	pages := session.record.SessionReader()
	page, err := pages.Page(t.Context(), &sidecar.SessionPageArgs{RunId: runId})
	if err != nil {
		t.Fatal(err)
	}
	parts := 0
	for _, node := range page.Nodes {
		for _, part := range node.Parts {
			parts += 1
			if _, err := pages.Part(t.Context(), &sidecar.SessionPartArgs{RunId: runId, SessionPagePosition: node.SessionPagePosition,
				Pointer: part.Pointer, Offset: pieceByteCount}); !errors.Is(err, sidecar.ErrSessionPartGone) {
				t.Fatalf("the piece that was rewritten by itself reads %v", err)
			}
		}
	}
	if parts != 1 {
		t.Fatalf("the page names %d parts, not 1", parts)
	}
	testShareAlarms(t, reading, session.device)
}

// A part whose next piece its writer may be about to push is left until it came, since a value may stand across the cut
// between the two. A writer that wrote on without it never sends it, and the piece it left goes by itself.
func TestRedactionRewriteWaitsForAPieceThatMayCome(t *testing.T) {
	for _, comes := range []bool{true, false} {
		world := newTestRecordWorld(t)
		laptop := world.shareDevice(1, nil)
		world.admit(laptop.testRecordDevice)
		if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
			t.Fatal(err)
		}
		const value = "orchard-7f3a9c-north"
		runId := sidecar.NewId()
		world.runs.StartRun(runId)
		contents := []string{"it says " + value + " and " + value[:9], value[9:] + " at the end"}
		sum := sha256.Sum256([]byte(contents[0] + contents[1]))
		write := func(index int) {
			laptop.write(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId, Rides: true,
				Body: &protocol.SessionBlobBody{PartSha256: sum[:], Index: uint32(index), Count: 2, Content: []byte(contents[index])},
			})
		}
		write(0)
		laptop.redact(value)
		if err := laptop.attempt(4); !errors.Is(err, sidecar.ErrRedactionHistoryLeft) || laptop.done() {
			t.Fatalf("a part whose next piece may come is done: %v", err)
		}
		if piece := laptop.pieces()[0]; piece.State != sidecar.RecordEntryLive {
			t.Fatalf("the first piece reads %s before the next may have come", piece.State)
		}
		if comes {
			write(1)
		} else {
			world.clock.Advance(sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
		}
		if err := laptop.attempt(4); err != nil || !laptop.done() {
			t.Fatalf("the next piece comes, %t: the redaction ends as %+v: %v", comes, laptop.progress(), err)
		}
		world.requireGone(value, laptop)
		pieces, whole := laptop.pieces(), []byte{}
		for index, entry := range pieces {
			piece := testSharePiece(t, entry)
			if entry.State != sidecar.RecordEntryRedacted || int(piece.GetIndex()) != index || int(piece.GetCount()) != len(pieces) {
				t.Fatalf("the next piece comes, %t: piece %d reads %s, as %d of %d", comes, index, entry.State, piece.GetIndex(), piece.GetCount())
			}
			whole = append(whole, piece.GetContent()...)
		}
		markers := 1
		if comes {
			markers = 2
			world.requireGone(value[9:], laptop)
		}
		sum = sha256.Sum256(whole)
		if !bytes.Equal(testSharePiece(t, pieces[0]).GetPartSha256(), sum[:]) || strings.Count(string(whole), "[REDACTED:") != markers {
			t.Fatalf("the next piece comes, %t: the part reads %q", comes, whole)
		}
		testShareAlarms(t, laptop.testRecordDevice)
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
