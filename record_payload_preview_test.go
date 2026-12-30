//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Only LogKind can be called by the preview.
type testPayloadPreviewIndex struct {
	RecordEraseIndex
	onKind func()
}

func (self *testPayloadPreviewIndex) LogKind() protocol.RepoKind {
	self.onKind()
	return protocol.RepoKind_REPO_KIND_VAULT
}

type testPayloadPreview struct {
	*testPayloadCard
	streams  *testNoticeOwner
	headers  *testNoteHeaderStore
	openErr  error
	onKind   func()
	onHeader func()
}

func testEnrolledPreview(t *testing.T) *testPayloadPreview {
	t.Helper()
	w := &testPayloadPreview{testPayloadCard: testEnrolledCard(t, "")}
	b := w.binding
	g, record := b.owner, b.record
	w.streams = record.writer.boundStreams().(*testNoticeOwner)
	w.streams.events = nil
	note := &g.rows[5]
	log := g.reader.readLog(g.logId)
	if log.notes == nil || log.notes.header != note.entry.Header || note.entry.Header.Header.GetTimeMillis() != 0 ||
		w.clock.at.UnixMilli() == 0 || note.size <= 0 || note.headers != g.headers || g.headers.Size() > blobChunkByteCount {
		t.Fatal("expected one compact signed note within the first chunk")
	}
	w.limits(5, 12, 12, 2*int64(note.size))
	check := func(refs int, event string) {
		if !g.lock.TryLock() {
			t.Fatal("owner lock held over callback")
		}
		actual := g.refs
		g.lock.Unlock()
		if actual != refs || !record.reader.stateLock.TryLock() {
			t.Fatalf("unexpected lease or reader lock during %s, references %d", event, actual)
		}
		record.reader.stateLock.Unlock()
		w.streams.events = append(w.streams.events, event)
	}
	w.headers = &testNoteHeaderStore{SidecarStore: g.headers.store.(*testInlineStore).SidecarStore, before: func() {
		check(2, "signed")
		if w.onHeader != nil {
			w.onHeader()
		}
	}}
	g.headers.store = w.headers
	record.SetEraseIndex(func(_ context.Context, id Id) (RecordEraseIndex, error) {
		check(1, "open")
		if id != g.logId {
			t.Fatal("redirected index")
		}
		if w.openErr != nil {
			return nil, w.openErr
		}
		return &testPayloadPreviewIndex{onKind: func() {
			check(1, "kind")
			if w.onKind != nil {
				w.onKind()
			}
		}}, nil
	})
	return w
}

// Change only the isolated fixture's allowance between requests.
func (w *testPayloadPreview) limits(targets, rows, copies int, signed int64) {
	g := w.binding.owner
	g.lock.Lock()
	defer g.lock.Unlock()
	l := &g.archive.limits
	l.previewTargets, l.previewRows, l.previewCopies, l.previewHeaderBytes = targets, rows, copies, signed
}

func (w *testPayloadPreview) plan(ctx context.Context, ids ...Id) (*RecordErasePlan, error) {
	w.streams.events = nil
	return w.binding.record.Eraser().Plan(ctx, &RecordEraseArgs{LogId: w.binding.owner.logId, EntryIds: ids})
}

func (w *testPayloadPreview) events(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(w.streams.events, want) {
		t.Fatalf("events %v, want %v", w.streams.events, want)
	}
	w.calls(t)
}

func TestRecordPayloadPreviewPlan(t *testing.T) {
	w := testEnrolledPreview(t)
	g := w.binding.owner
	missing, note := Id{99}, g.rows[5].entry.EntryId
	// The transport timestamp and the shared marker must both differ from the signed time.
	g.rows[5].entry.PushTimeMillis = w.clock.at.UnixMilli() + 1
	plan, err := w.plan(t.Context(), missing, note, missing, note)
	if err != nil || plan == nil || plan.LogId != g.logId || len(plan.Items) != 2 || plan.Items[0] == plan.Items[1] ||
		!slices.Equal(plan.Missing, []Id{missing, missing}) {
		t.Fatalf("lost caller order or multiplicity, error %v", err)
	}
	want := RecordErasePlanItem{EntryId: note, Kind: RecordKindNote, CopyCount: 1, TimeMillis: w.clock.at.UnixMilli(),
		WriterSidecarId: recordIdOf(g.rows[5].entry.Header.Header.GetWriterSidecarId())}
	if *plan.Items[0] != want || *plan.Items[1] != want {
		t.Fatal("missing signed capture time, copy facts or writer")
	}
	w.events(t, "sync", "open", "signed", "signed")
	a, b := g.rows[0].entry, g.rows[1].entry
	plan, err = w.plan(t.Context(), a.EntryId, b.EntryId)
	if err != nil || plan == nil || plan.Missing != nil || len(plan.Items) != 2 {
		t.Fatalf("context preview failed, error %v", err)
	}
	w.events(t, "sync", "open", "kind", "kind")
	// The vault indexes just the note here. Only its stream's first
	// context contributes, including when both contexts are named.
	rows := []*RecordReadEntry{a, b, g.rows[5].entry}
	count := 0
	for i, entry := range rows[:2] {
		expected := recordEraseKeptContextCount(protocol.RepoKind_REPO_KIND_VAULT, rows, entry, []Id{a.EntryId, b.EntryId})
		if plan.Items[i].EntryId != entry.EntryId || plan.Items[i].KeptContextCount != expected ||
			plan.Items[i].TimeMillis != entry.Header.Header.GetTimeMillis() {
			t.Fatal("different ordered context, timestamp or keeper count")
		}
		count += expected
	}
	if count != 1 {
		t.Fatal("fixture did not retain one indexed note")
	}
	plan, err = w.plan(t.Context(), a.EntryId, note, b.EntryId)
	if err != nil || plan == nil || len(plan.Items) != 3 || plan.Items[0].KeptContextCount != 0 ||
		plan.Items[2].KeptContextCount != 0 {
		t.Fatalf("named note counted as kept, error %v", err)
	}
	w.events(t, "sync", "open", "kind", "signed", "kind")
}

func TestRecordPayloadPreviewLimits(t *testing.T) {
	w := testEnrolledPreview(t)
	g := w.binding.owner
	a, note := g.rows[0].entry.EntryId, g.rows[5].entry.EntryId
	ids := []Id{note, a, Id{99}, a, note}
	size := 2 * int64(g.rows[5].size)
	for _, limit := range []struct {
		targets, rows, copies int
		signed                int64
	}{
		{targets: 4, rows: 12, copies: 12, signed: size},
		{targets: 5, rows: 11, copies: 12, signed: size},
		{targets: 5, rows: 12, copies: 11, signed: size},
		{targets: 5, rows: 12, copies: 12, signed: size - 1},
	} {
		w.limits(limit.targets, limit.rows, limit.copies, limit.signed)
		if got, err := w.plan(t.Context(), ids...); got != nil || err != ErrBlobTooLarge {
			t.Fatalf("partial or unbounded preview at %+v, error %v", limit, err)
		}
		w.events(t, "sync", "open")
	}
	w.limits(5, 12, 12, size)
	if got, err := w.plan(t.Context(), ids...); got == nil || err != nil || len(got.Items) != 4 ||
		!slices.Equal(got.Missing, []Id{{99}}) {
		t.Fatalf("exact fit failed, error %v", err)
	}
	w.events(t, "sync", "open", "signed", "kind", "kind", "signed")
}

func TestRecordPayloadPreviewFault(t *testing.T) {
	w := testEnrolledPreview(t)
	g := w.binding.owner
	a, note := g.rows[0].entry.EntryId, g.rows[5].entry.EntryId
	fault := errors.New("local/private/header")
	w.headers.SidecarStore = &testInlineStore{SidecarStore: w.headers.SidecarStore, fault: fault}
	if got, err := w.plan(t.Context(), a, note); got != nil || err != ErrSidecarStoreFailed {
		t.Fatalf("partial plan or exposed storage failure, error %v", err)
	}
	w.events(t, "sync", "open", "kind", "signed")
	w.headers.SidecarStore = w.headers.SidecarStore.(*testInlineStore).SidecarStore
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w.onHeader = cancel
	if got, err := w.plan(testNoticeDeadline{Context: ctx}, a, note); got != nil || err != context.DeadlineExceeded {
		t.Fatalf("continued after a canceled signed read, error %v", err)
	}
	w.events(t, "sync", "open", "kind", "signed")
	w.onHeader = nil
	if got, err := w.plan(t.Context(), note); got == nil || err != nil || len(got.Items) != 1 {
		t.Fatalf("failed read stranded a lease, error %v", err)
	}
	w.events(t, "sync", "open", "signed")
}

func TestRecordPayloadPreviewCurrent(t *testing.T) {
	w := testEnrolledPreview(t)
	g := w.binding.owner
	a, note := g.rows[0].entry.EntryId, g.rows[5].entry.EntryId
	log := g.reader.readLog(g.logId)
	change := func() {
		g.reader.stateLock.Lock()
		defer g.reader.stateLock.Unlock()
		log.searchChangedWithLock()
	}
	w.onKind = change
	if got, err := w.plan(t.Context(), a, note); got != nil || err != errRecordPayloadBusy {
		t.Fatalf("mixed metadata after index callback, error %v", err)
	}
	w.events(t, "sync", "open", "kind")
	w.onKind = nil
	w.onHeader = change
	if got, err := w.plan(t.Context(), note); got != nil || err != errRecordPayloadBusy {
		t.Fatalf("mixed metadata after signed read, error %v", err)
	}
	w.events(t, "sync", "open", "signed")
	w.onHeader = func() {
		w.binding.follower.moveTo(SidecarConfigFollowerClosed, "")
	}
	if got, err := w.plan(t.Context(), note); got != nil || err != ErrEvsNoConfig {
		t.Fatalf("exposed a plan after route retirement, error %v", err)
	}
	w.events(t, "sync", "open", "signed")
}

func TestRecordPayloadPreviewOrder(t *testing.T) {
	w := testEnrolledPreview(t)
	g, eraser := w.binding.owner, w.binding.record.Eraser()
	a, note := g.rows[0].entry.EntryId, g.rows[5].entry.EntryId
	refuse := func(args *RecordEraseArgs, want error) {
		t.Helper()
		if got, err := eraser.Plan(t.Context(), args); got != nil || !errors.Is(err, want) {
			t.Fatalf("wrong refusal, error %v, want %v", err, want)
		}
		w.events(t)
	}
	refuse(nil, ErrRecordEraseInvalid)
	refuse(&RecordEraseArgs{LogId: g.logId, EntryIds: []Id{a}, Reason: RecordErasureReasonPerson, HarnessAncestor: true}, ErrRecordEraseUnconfirmed)
	refuse(&RecordEraseArgs{LogId: Id{88}, EntryIds: []Id{a}}, ErrRecordEraseNotAdmin)
	w.limits(0, 0, 0, 0)
	w.openErr = errors.New("local index offline")
	if got, err := w.plan(t.Context(), note); got != nil || !errors.Is(err, ErrRecordEraseIndexUnavailable) || !errors.Is(err, w.openErr) {
		t.Fatalf("index failure lost precedence, error %v", err)
	}
	w.events(t, "sync", "open")
	w.binding.record.SetEraseIndex(nil)
	w.limits(1, 0, 0, 0)
	if got, err := w.plan(t.Context(), a); got == nil || err != nil || len(got.Items) != 1 || got.Items[0].KeptContextCount != 0 {
		t.Fatalf("format 1 needed an index, context scan or signed note, error %v", err)
	}
	w.events(t, "sync")
}
