//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"runtime"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

type testSessionViewMember struct {
	RecordAuthView
	observe func()
}

func (self *testSessionViewMember) Member(writer Id) (Id, bool) {
	self.observe()
	return self.RecordAuthView.Member(writer)
}

// A member lookup erases a later inline call. This read must still see it
// from the same snapshot as the nodes. The next read sees the new state.
func TestSessionViewRunSnapshot(t *testing.T) {
	storage, log := testSessionHoldStorage()
	record := storage.record
	reader := record.reader
	session := record.SessionReader()
	run, other := Id{1}, Id{2}
	wire := func(body proto.Message) []byte {
		t.Helper()
		data, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	add := func(id byte, kind RecordKind, runId Id, state RecordEntryState, body []byte) *RecordReadEntry {
		entry := &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: state, Body: body,
			SignedBytes: []byte("signed"), Copies: []*RecordEntryCopy{{Path: "entry"}},
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(kind), RunId: runId.Bytes(), WriterSidecarId: record.writer.sidecarId.Bytes(),
				Seq: uint64(len(log.ordered) + 1), Source: uint32(RecordSourceObserved),
			}},
		}
		log.ordered = append(log.ordered, entry)
		return entry
	}
	add(10, RecordKindContext, run, RecordEntryLive, []byte{0xff})
	add(11, RecordKindSessionBlob, other, RecordEntryLive, nil)
	short := add(12, RecordKindSessionEntry, run, RecordEntryLive, nil)
	short.Header.Header.RunId = short.Header.Header.RunId[:1]
	add(1, RecordKindSessionEntry, run, RecordEntryDeferred, nil).Flagged = true
	add(2, RecordKindSessionBlob, run, RecordEntryLive, wire(&protocol.SessionBlobBody{Content: []byte("earlier")}))
	firstCall := add(3, RecordKindModelCall, run, RecordEntryArchived, wire(&protocol.ModelCallBody{Model: "first"}))
	firstCall.Sealed, firstCall.Salt = []byte("wrapper"), []byte("salt")
	add(4, RecordKindSessionEntry, run, RecordEntryForked, []byte{0xff})
	add(5, RecordKindSessionEntry, run, RecordEntryErased, nil)
	add(6, RecordKindSessionEntry, run, RecordEntryLive, []byte{}).BodyInvalid = true
	last := add(2, RecordKindSessionBlob, run, RecordEntryLive, nil)
	blob := BlobOf(wire(&protocol.SessionBlobBody{Content: []byte("later")}))
	defer blob.Close()
	last.BodyBlob, last.CommittedBlob = blob, blob
	add(3, RecordKindModelCall, run, RecordEntryLive, []byte{0xff})
	rows := reader.sessionViewEntries(log.logId, run)
	var ids []Id
	for _, row := range rows {
		ids = append(ids, row.EntryId)
		if row.SignedBytes != nil || row.Sealed != nil || row.Salt != nil || row.Copies != nil {
			t.Fatal("kept unused payloads")
		}
	}
	if !slices.Equal(ids, []Id{{1}, {2}, {3}, {4}, {5}, {6}, {2}, {3}}) ||
		rows[6].BodyBlob != blob || rows[6].CommittedBlob != blob || rows[5].Body == nil {
		t.Fatalf("projected rows or source ownership changed: %v", ids)
	}
	if view, err := session.view(log.logId, other, 0); view != nil || !errors.Is(err, ErrSessionRunUnknown) {
		t.Fatal("a blob-only run became visible")
	}
	original := record.writer.auth()
	calls := 0
	member := &testSessionViewMember{RecordAuthView: original, observe: func() {
		calls++
		if !reader.stateLock.TryLock() {
			t.Fatal("member lookup under the reader lock")
		}
		reader.stateLock.Unlock()
		if calls == 1 {
			reader.noteErased(log.logId, []Id{{3}}, nil)
		}
	}}
	record.writer.authFunc = func() RecordAuthView { return member }
	for pass := range 2 {
		view, err := session.viewWithParts(log.logId, run, 7, sessionTreeParts{}, false)
		if err != nil || view.Fetched != 7 || len(view.Nodes) != 4 || len(view.Blobs) != 1 || len(view.Calls) != 2 || calls != (pass+1)*4 {
			t.Fatalf("pass %d: view %+v, lookups %d, error %v", pass, view, calls, err)
		}
		if !view.Nodes[0].Flagged || !view.Nodes[0].Untrusted || view.Nodes[0].State != RecordEntryDeferred ||
			view.Nodes[1].State != RecordEntryForked || !errors.Is(view.Nodes[1].Invalid, ErrSessionNodeInvalid) ||
			view.Nodes[2].State != RecordEntryErased || view.Nodes[2].Body != nil || !errors.Is(view.Nodes[3].Invalid, ErrSessionNodeInvalid) {
			t.Fatal("missing, invalid or flagged nodes changed")
		}
		if !bytes.Equal(view.Blobs[Id{2}].Body.GetContent(), []byte("later")) || view.Calls[0].Seq >= view.Calls[1].Seq || view.Calls[1].Body != nil {
			t.Fatal("duplicate order or last blob changed")
		}
		if pass == 0 && view.Calls[0].Body.GetModel() != "first" || pass == 1 && view.Calls[0].Body != nil {
			t.Fatal("inline body did not follow the snapshot")
		}
	}

	// Erasing a stored piece after either snapshot keeps the stale handle
	// and the previous decoder behavior for an unavailable read.
	projected := reader.sessionViewEntries(log.logId, run)
	full := reader.Entries(log.logId)
	reader.noteErased(log.logId, []Id{{2}}, nil)
	if _, err := blob.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("stale blob remained open: %v", err)
	}
	stale := func(rows []*RecordReadEntry) *protocol.SessionBlobBody {
		t.Helper()
		view, err := session.viewEntries(t.Context(), log.logId, run, rows, original, sessionViewOptions{treeParts: sessionTreeParts{}})
		if err != nil {
			t.Fatal(err)
		}
		return view.Blobs[Id{2}].Body
	}
	if got, want := stale(projected), stale(full); !proto.Equal(got, want) || len(got.GetContent()) != 0 {
		t.Fatal("closed body changed the projected decode")
	}
}

// A single held run amid unrelated entries. Separate resident reader cost
// from hydration of this run and from the former bulk snapshot.
func TestSessionViewRunWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	storage, log := testSessionHoldStorage()
	reader := storage.record.reader
	session := storage.record.SessionReader()
	run, other := Id{1}, Id{2}
	for i := range 4097 {
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{byte(i >> 8), byte(i)}, State: RecordEntryLive, Body: make([]byte, 1024),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindModelCall), RunId: other.Bytes()}},
		})
	}
	log.ordered = append(log.ordered, &RecordReadEntry{
		State: RecordEntryDeferred, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindSessionEntry), RunId: run.Bytes()}},
	})
	var view *SessionRunView
	var err error
	growth := evsHeapGrowthWhile(t, func() { view, err = session.view(log.logId, run, 0) })
	if err != nil || len(view.Nodes) != 1 || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("single-run view grew %d bytes, error %v", growth, err)
	}
	var full []*RecordReadEntry
	control := evsHeapGrowthHeld(t, func() { full = reader.Entries(log.logId) })
	runtime.KeepAlive(full)
	runtime.KeepAlive(reader)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("bulk snapshot grew only %d bytes", control)
	}
}
