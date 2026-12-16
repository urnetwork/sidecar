//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Exercise Format 2 up to the read boundary. No index write follows.
type testPayloadCardIndex struct {
	RecordEraseIndex
	read func(context.Context, *IndexReenterCard) error
}

func (*testPayloadCardIndex) LogKind() protocol.RepoKind {
	return protocol.RepoKind_REPO_KIND_VAULT
}

func (self *testPayloadCardIndex) Reenter(ctx context.Context, args *IndexReenterArgs) (*IndexReenterResult, error) {
	if len(args.Cards) != 1 || len(args.Erasures) != 0 {
		return nil, errors.New("unexpected local card input")
	}
	return &IndexReenterResult{}, self.read(ctx, args.Cards[0])
}

type testPayloadCard struct {
	binding *recordPayloadEnrollment
	clock   *testPayloadEnrollmentClock
	run     Id
	plain   [][]byte
	card    *IndexReenterCard
	views   []*testDisplayCountSource
}

func testEnrolledCard(t *testing.T, mode string) *testPayloadCard {
	t.Helper()
	f := newTestPayloadEnrollmentFixture(t)
	world := f.world
	writer, vault := world.MemberDevice, world.VaultId
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	f.args.Clock = &clock
	now := clock.at.UnixMilli()
	device := world.net.device("directory member first device", world.MemberId)
	env := testRecordSealEnv(t, writer, device.key, nil)
	slot := NewEvsSlotId()
	streams := &testNoticeOwner{
		writer: writer, slot: RecordSlot{SlotId: slot},
		push: &RecordStreamVersion{Version: 1, SlotId: slot, TimeMillis: now, AuthPin: world.Pin()},
	}
	w := &testPayloadCard{clock: &clock, run: Id{1}}
	add := func(kind RecordKind, run Id, body proto.Message) {
		entry, err := RecordSeal(env, &RecordSealArgs{
			LogId: vault, Kind: kind, Source: RecordSourceObserved, RunId: &run,
			TimeMillis: now, PolicyVersion: world.Tip(), Body: body,
		})
		if err != nil {
			t.Fatal(err)
		}
		index := len(streams.slot.Rows)
		path, err := RecordStreamPath(uint64(index + 1))
		if err != nil {
			t.Fatal(err)
		}
		streams.slot.Rows = append(streams.slot.Rows, entry.SlotRow(uint32(index)))
		streams.push.Entries = append(streams.push.Entries, &RecordStreamEntry{
			Path: path, Entry: BlobOf(entry.EntryBytes(&slot, uint32(index))),
		})
		w.plain = append(w.plain, testRecordStored(t, body))
	}
	add(RecordKindContext, w.run, &protocol.ContextBody{Stage: 1, Title: "kept", Prompts: []string{"one"}})
	add(RecordKindContext, w.run, &protocol.ContextBody{Stage: 2, Title: "removed"})
	add(RecordKindToolCall, w.run, &protocol.ToolCallBody{ToolName: "read"})
	add(RecordKindTranscript, w.run, &protocol.TranscriptBody{Lines: []byte("metadata only")})
	add(RecordKindContext, Id{2}, &protocol.ContextBody{Stage: 1, Title: "different run"})
	add(RecordKindNote, w.run, &protocol.CoordinationBody{Text: "different kind"})
	f.limits.notePageBytes = 8192
	f.limits.cardCopies = 4
	f.limits.cardBytes = int64(len(w.plain[0]) + len(w.plain[2]))
	switch mode {
	case "copies":
		f.limits.cardCopies--
	case "bytes":
		f.limits.cardBytes--
	case "extra":
		f.limits.cardCopies += 3
	case "streamed":
		f.args.Settings.ReadBodyByteCount = 1
	}
	f.config.configLog.Store(world.net.log)
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	binding, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	w.binding = binding
	t.Cleanup(binding.release)
	record.Bind(streams, nil)
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	ref := Id{3}
	index := &testPayloadCardIndex{read: func(ctx context.Context, card *IndexReenterCard) error {
		if len(streams.events) != 0 || card.RunId != w.run || card.Stream.RefId() != ref {
			t.Fatal("early refresh or different card")
		}
		head, err := card.Head(ctx)
		if err != nil || head != 1 || len(streams.events) != 1 {
			t.Fatalf("missing private refresh: head %d, %v", head, err)
		}
		if entries, err := card.Stream.Entries(ctx, head); entries != nil || err != errRecordPayloadMode {
			t.Fatal("private card exposed bulk entries")
		}
		w.card = card
		return nil
	}}
	input := &recordEraseJournalCard{Key: make([]byte, indexIdByteCount), StreamSidecarId: writer, RefId: ref, RunId: w.run}
	if _, err := record.Eraser().reenter(t.Context(), vault, index, Id{4}, []*recordEraseJournalCard{input}); err != nil {
		t.Fatal(err)
	}
	g := binding.owner
	if w.card == nil || len(g.rows) != len(w.plain) {
		t.Fatal("missing enrolled source entries")
	}
	for i := range g.rows {
		row := &g.rows[i]
		if row.inner == nil || row.entry.State.KeyGone() || row.entry.Body != nil ||
			(mode == "streamed" && row.bodySize >= 0) || (mode != "streamed" && row.bodySize != len(w.plain[i])) {
			t.Fatalf("unexpected captured body %d, length %d", i, row.bodySize)
		}
		view := &testDisplayCountSource{BlobSource: row.inner}
		w.views = append(w.views, view)
		row.inner = view
	}
	g.headers.store = &testInlineStore{SidecarStore: g.headers.store, fault: errors.New("unneeded signed envelope")}
	return w
}

func (w *testPayloadCard) fold(ctx context.Context, pin, epoch uint64, erased func(*indexRecordEntry) bool) (*IndexDocument, uint64, error) {
	return searchRunCard(ctx, w.card.Stream, w.run, pin, epoch, erased, DefaultIndexRecordSettings(), DefaultIndexFormatSettings())
}

func (w *testPayloadCard) cut(row *indexRecordEntry) bool {
	return row.entryId == w.binding.owner.rows[1].entry.EntryId
}

func (w *testPayloadCard) calls(t *testing.T, want ...int) {
	t.Helper()
	for i, view := range w.views {
		expected := 0
		for _, index := range want {
			if i == index {
				expected += 2
			}
		}
		if view.calls != expected {
			t.Fatalf("row %d: %d size/read calls, want %d", i, view.calls, expected)
		}
	}
}

func TestRecordPayloadCardReentry(t *testing.T) {
	w := testEnrolledCard(t, "extra")
	g := w.binding.owner
	reader := w.binding.record.reader
	stream := w.card.Stream.(*recordPayloadCardStream)
	// Add a duplicate, a later copy, and a key in another stream. The
	// CUT names only the latter. Its key must reach the epoch test.
	far := RecordSlotKey{SlotId: Id{7}, KeyIndex: 9}
	reader.stateLock.Lock()
	first, second := g.rows[0].entry, g.rows[1].entry
	first.Copies = append(first.Copies,
		&RecordEntryCopy{StreamSidecarId: stream.streamSidecarId, Path: "e/duplicate", Version: 1, SlotId: Id{6}},
		&RecordEntryCopy{StreamSidecarId: stream.streamSidecarId, Path: "e/future", Version: 2, SlotId: Id{8}})
	second.Copies = append(second.Copies, &RecordEntryCopy{StreamSidecarId: Id{9}, Version: 3, SlotId: far.SlotId, KeyIndex: far.KeyIndex})
	reader.logs[g.logId].searchChangedWithLock()
	reader.stateLock.Unlock()
	erasure := testRecordErase(t, Id{5}, false, 1, []RecordSlotKey{far})
	cut := newIndexRecordErasures([]*RecordStreamErasure{erasure}, testRecordErasureSet(Id{5})).erasedAtEpoch
	var seen int
	doc, c, err := w.fold(t.Context(), 1, 2, func(entry *indexRecordEntry) bool {
		seen++
		if entry.body != nil || entry.version != 1 || entry.entryId == first.EntryId && len(entry.slotKeys) != 3 {
			t.Fatal("incomplete or hydrated epoch input")
		}
		return cut(entry)
	})
	if err != nil || c != 1 || seen != 5 || doc == nil || doc.Version != 2<<32|1 || string(doc.Fields[indexFieldTitle]) != "kept" {
		t.Fatalf("wrong card, c %d, %d seen: %v", c, seen, err)
	}
	w.calls(t, 0, 2)
	// Replay those same copies through the existing resident adapter.
	ordinary := &testRecordLogReader{}
	ordinary.streams, _ = reader.Streams(g.logId)
	for i, row := range g.rows {
		value := row.entry.clone()
		value.Body = w.plain[i]
		ordinary.entries = append(ordinary.entries, value)
	}
	held := newIndexRecordReaderStream(ordinary, g.logId, stream.LogKind(), stream.streamSidecarId, stream.RefId())
	expected, version, err := searchRunCard(t.Context(), held, w.run, 1, 2, cut, DefaultIndexRecordSettings(), DefaultIndexFormatSettings())
	if err != nil || c != version || !reflect.DeepEqual(doc, expected) {
		t.Fatalf("resident card differs: %v", err)
	}
	if w.binding.cardStream(newIndexRecordReaderStream(reader, Id{10}, stream.LogKind(), stream.streamSidecarId, stream.RefId())) != nil {
		t.Fatal("reserved a different log")
	}
}

func TestRecordPayloadCardLimits(t *testing.T) {
	for _, mode := range []string{"copies", "bytes", "streamed"} {
		w := testEnrolledCard(t, mode)
		doc, _, err := w.fold(t.Context(), 1, 1, w.cut)
		if mode == "streamed" {
			if err != nil || doc == nil {
				t.Fatalf("failed header-only fold: %v", err)
			}
		} else if err != ErrBlobTooLarge || doc != nil {
			t.Fatalf("accepted %s overflow: %v", mode, err)
		}
		w.calls(t)
	}
}

func TestRecordPayloadCardFences(t *testing.T) {
	w := testEnrolledCard(t, "")
	if doc, c, err := w.fold(t.Context(), 2, 1, nil); doc != nil || c != 0 || !errors.Is(err, errIndexRecordBehind) {
		t.Fatalf("reader behind: %v", err)
	}
	if doc, c, err := w.fold(t.Context(), 1, 1<<32, nil); doc != nil || c != 1 || err != errIndexCardVersionSpace {
		t.Fatalf("version: %v", err)
	}
	if doc, c, err := w.fold(t.Context(), 1, 1, func(*indexRecordEntry) bool { return true }); doc != nil || c != 1 || err != nil {
		t.Fatalf("empty fold: %v", err)
	}
	g := w.binding.owner
	g.reader.noteErased(g.logId, []Id{g.rows[1].entry.EntryId}, nil)
	if doc, c, err := w.fold(t.Context(), 1, 1, nil); doc != nil || c != 1 || err != errIndexCardBlocked {
		t.Fatalf("blocked: %v", err)
	}
	w.calls(t)
	if doc, _, err := w.fold(t.Context(), 1, 1, w.cut); doc == nil || err != nil {
		t.Fatalf("post-CUT: %v", err)
	}
	w.calls(t, 0, 2)
}

func TestRecordPayloadCardFaults(t *testing.T) {
	w := testEnrolledCard(t, "")
	g := w.binding.owner
	first, last := &testDisplayBody{BlobSource: g.rows[0].inner}, &testDisplayBody{BlobSource: g.rows[2].inner}
	g.rows[0].inner, g.rows[2].inner = first, last
	refuse := func(ctx context.Context, want error) {
		t.Helper()
		doc, _, err := w.fold(ctx, 1, 1, w.cut)
		if err != want || doc != nil {
			t.Fatalf("read exposed failed card: %v, want %v", err, want)
		}
		first.cleared(t)
		last.cleared(t)
	}
	last.after = func(n int) (int, error) {
		if !g.reader.stateLock.TryLock() {
			t.Fatal("held reader lock during read")
		}
		g.reader.stateLock.Unlock()
		if err := g.sync(t.Context()); err != errRecordPayloadBusy {
			t.Fatalf("missing lease: %v", err)
		}
		return n, errors.Join(errors.New("private path"), errIndexCardBlocked, ErrIndexEraseNotCut)
	}
	refuse(t.Context(), ErrSidecarStoreFailed)
	last.after = func(n int) (int, error) { return n - 1, io.EOF }
	refuse(t.Context(), io.ErrUnexpectedEOF)
	deadline, expire := context.WithCancel(t.Context())
	defer expire()
	last.after = func(n int) (int, error) {
		expire()
		return n, nil
	}
	refuse(testNoticeDeadline{Context: deadline}, context.DeadlineExceeded)
	last.after = func(n int) (int, error) {
		w.clock.hook = func() {
			w.clock.hook = nil
			if g.refs != 1 {
				t.Fatal("lease held over live route check")
			}
			g.reader.setArchived(g.logId, []Id{g.rows[4].entry.EntryId})
		}
		return n, nil
	}
	refuse(t.Context(), errRecordPayloadBusy)
	last.after = func(n int) (int, error) {
		w.binding.follower.moveTo(SidecarConfigFollowerClosed, "")
		return n, nil
	}
	refuse(t.Context(), ErrEvsNoConfig)
	if g.reader != nil {
		t.Fatal("closed route retained a reader")
	}
}

func TestRecordPayloadCardWithdrawal(t *testing.T) {
	w := testEnrolledCard(t, "")
	g := w.binding.owner
	log := g.reader.readLog(g.logId)
	// A published stream can be current while another still lags.
	g.complete, log.complete = false, false
	pages := enrolledRecordPages{reader: g.reader}
	testDisplayRefused(t, t.Context(), pages, g.logId, errRecordPayloadBusy)
	g.archive.pending = true
	if doc, _, err := w.fold(t.Context(), 1, 1, w.cut); err != errRecordPayloadBusy || doc != nil {
		t.Fatalf("pending archive used: %v", err)
	}
	g.archive.pending = false
	w.calls(t)
	if doc, _, err := w.fold(t.Context(), 1, 1, w.cut); err != nil || doc == nil {
		t.Fatalf("current stream refused: %v", err)
	}
	first := &testDisplayBody{BlobSource: g.rows[0].inner, after: func(n int) (int, error) {
		g.reader.noteErased(g.logId, []Id{g.rows[0].entry.EntryId}, nil)
		return n, nil
	}}
	g.rows[0].inner = first
	if doc, _, err := w.fold(t.Context(), 1, 1, w.cut); err != errRecordPayloadBusy || doc != nil {
		t.Fatalf("withdrawn input used: %v", err)
	}
	first.cleared(t)
	w.calls(t, 0, 2, 0)
	if g.rows[0].hasCommitted() {
		t.Fatal("lease did not drain the withdrawn body")
	}
	// The prior erasure would block the fold. A new withdrawal during
	// the epoch predicate must still reach the caller as a hard failure.
	changed := false
	doc, _, err := w.fold(t.Context(), 1, 1, func(row *indexRecordEntry) bool {
		if !changed {
			changed = true
			g.reader.noteErased(g.logId, []Id{g.rows[2].entry.EntryId}, nil)
		}
		return false
	})
	if !changed || doc != nil || err != errRecordPayloadBusy {
		t.Fatalf("withdrawal hidden as blocked: %v", err)
	}
	w.calls(t, 0, 2, 0)
}
