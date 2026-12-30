//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

type testSessionSearchStore struct {
	SidecarStore
	beforeOpen func() error
}

func (self *testSessionSearchStore) Open(name string) (io.ReadCloser, error) {
	if err := self.beforeOpen(); err != nil {
		return nil, err
	}
	return self.SidecarStore.Open(name)
}

// A newer inline match precedes a selected sealed body that fails to
// read. No partial result or backend message may escape the host.
func TestSessionSearchHeldBodyFailure(t *testing.T) {
	world := newTestRecordBodyWorld()
	disk := evsTestDiskStore(t).(*sealedStore)
	host := &Sidecar{
		ctx: t.Context(), done: make(chan struct{}), settings: testDefaultSettings(), log: NewNoopLogger(),
		instance: disk.instance, networkId: disk.networkId,
		identity: &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: world.writerId},
	}
	host.settings.Session.SearchTimeout = time.Minute
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.closeRecordPinSession)
	reader := record.Reader()
	log := reader.readLog(world.auth.logId)
	streams := &testRunEntriesStreams{err: errors.New("unexpected sync")}
	var afterRead func() RecordAuthView
	read := false
	record.Bind(streams, func() RecordAuthView {
		if read && afterRead != nil {
			if !reader.stateLock.TryLock() {
				t.Fatal("final lookup under state lock")
			}
			reader.stateLock.Unlock()
			if !log.syncLock.TryLock() {
				t.Fatal("final lookup under sync lock")
			}
			log.syncLock.Unlock()
			return afterRead()
		}
		return world.auth
	})

	item := []byte(`{"role":"user","content":"held message"}`)
	digest := sessionItemSha256(item)
	chain := sessionChainSha256(nil, digest[:])
	wire, err := proto.Marshal(&protocol.SessionEntryBody{
		NodeId: NewId().Bytes(), Type: uint32(SessionNodeMessage), Item: item, ItemSha256: digest[:], ChainSha256: chain[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := CopyToBlob(reader.store, NewBlobBudget(0), bytes.NewReader(append([]byte{1}, wire...)), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	fault := errors.New("private marker in /scratch/fixture")
	failing := true
	blob.store = &testSessionSearchStore{SidecarStore: blob.store, beforeOpen: func() error {
		if reader.stateLock.TryLock() {
			reader.stateLock.Unlock()
			t.Fatal("unprotected body")
		}
		if log.syncLock.TryLock() {
			log.syncLock.Unlock()
			t.Fatal("body read outside its generation")
		}
		read = true
		if failing {
			return fault
		}
		return nil
	}}
	node := func(id byte) *RecordReadEntry {
		return &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: RecordEntryLive,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				RunId: (Id{id}).Bytes(), WriterSidecarId: world.writerId.Bytes(), TimeMillis: int64(id), Seq: uint64(id),
				Kind: uint32(RecordKindSessionEntry), Source: uint32(RecordSourceHook),
			}},
		}
	}
	older, newer := node(1), node(2)
	older.CommittedBlob, older.BodyBlob = blob, BlobSection(blob, 1, int64(len(wire)))
	newer.Body = wire
	log.ordered = []*RecordReadEntry{older, newer}
	log.complete = true
	search := func() (*SessionSearchResult, error) {
		read = false
		return host.SearchSessions(t.Context(), &SessionSearchFilter{Query: "held"})
	}
	host.settings.Session.SearchBodyByteCount = 2*len(wire) - 1
	result, err := search()
	if err != nil || read || len(result.Runs) != 1 || result.Runs[0].RunId != (Id{2}) ||
		result.Incomplete == nil || !result.Incomplete.StoppedEarly {
		t.Fatalf("budget result %+v, read %v, error %v", result, read, err)
	}
	host.settings.Session.SearchBodyByteCount++
	result, err = search()
	if result != nil || !read || !errors.Is(err, fault) || err.Error() != "session search could not read a held body" {
		t.Fatalf("failed search returned %+v, error %v", result, err)
	}
	failing = false
	result, err = search()
	if err != nil || !read || len(result.Runs) != 2 || result.Incomplete != nil {
		t.Fatalf("retry returned %+v, error %v", result, err)
	}

	failing = true
	afterRead = func() RecordAuthView { return RecordAuthUnavailable{} }
	if result, err := search(); result != nil || err != errSessionSearchVault || !read {
		t.Fatal("failure published after losing the vault")
	}
	identity := host.identity
	afterRead = func() RecordAuthView {
		host.stateLock.Lock()
		host.identity = nil
		host.stateLock.Unlock()
		return world.auth
	}
	if result, err := search(); result != nil || err != errSessionSearchVault || !read {
		t.Fatal("failure published after losing the device")
	}
	host.stateLock.Lock()
	host.identity = identity
	host.stateLock.Unlock()
	afterRead = func() RecordAuthView {
		afterRead = nil
		reader.noteErased(log.logId, []Id{older.EntryId}, nil)
		return world.auth
	}
	result, err = search()
	if err != nil || !read || len(result.Runs) != 0 || result.Incomplete == nil || !result.Incomplete.HistoryUnavailable {
		t.Fatalf("stale failure returned %+v, error %v", result, err)
	}
	// it read the vault once more, which failed, before it said so
	if streams.calls == 0 {
		t.Fatal("a person's search left a vault that changed as it was")
	}
	streams.calls = 0
	result, err = search()
	if err != nil || read || len(result.Runs) != 1 || result.Runs[0].RunId == (Id{1}) || result.Incomplete != nil || streams.calls != 0 {
		t.Fatalf("erased body returned %+v after %d syncs, error %v", result, streams.calls, err)
	}
}

type testSessionSearchRead struct {
	n   int
	err error
}

func (self testSessionSearchRead) Size() int64 {
	return 2
}

func (self testSessionSearchRead) ReadAt(data []byte, offset int64) (int, error) {
	copy(data, "ok")
	return self.n, self.err
}

func TestSessionSearchExactBody(t *testing.T) {
	fault := errors.New("read failed")
	for _, test := range []struct {
		source testSessionSearchRead
		want   error
	}{
		{source: testSessionSearchRead{n: 2, err: nil}, want: nil},
		{source: testSessionSearchRead{n: 2, err: io.EOF}, want: nil},
		{source: testSessionSearchRead{n: 2, err: fault}, want: fault},
		{source: testSessionSearchRead{n: 1, err: io.EOF}, want: io.ErrUnexpectedEOF},
		{source: testSessionSearchRead{n: 1, err: nil}, want: io.ErrUnexpectedEOF},
		{source: testSessionSearchRead{n: 0, err: fault}, want: fault},
	} {
		remaining := 2
		body, err := sessionSearchBody(&RecordReadEntry{BodyBlob: test.source}, &remaining)
		if remaining != 0 || !errors.Is(err, test.want) || (err != nil && body != nil) || (err == nil && string(body) != "ok") {
			t.Fatalf("count %d yielded %q, error %v", test.source.n, body, err)
		}
	}
	for _, input := range [][]byte{nil, {}} {
		remaining := 0
		body, err := sessionSearchBody(&RecordReadEntry{Body: input}, &remaining)
		if err != nil || (body == nil) != (input == nil) || remaining != 0 {
			t.Fatal("inline body presence changed")
		}
	}
}

type testSessionSearchLateFault struct {
	testSessionSearchRead
	finish <-chan struct{}
	read   bool
}

func (self *testSessionSearchLateFault) ReadAt(data []byte, offset int64) (int, error) {
	self.read = true
	<-self.finish
	return 0, ErrBlobClosed
}

// Searches, on the test's own clock, a run whose one held body takes the given time to read and then fails.
func testSessionSearchReadTaking(t *testing.T, settings *SessionSettings, take time.Duration) (*SessionSearchResult, error) {
	t.Helper()
	storage, log := testSessionHoldStorage()
	storage.settings = settings
	storage.record.writer.clock = clockOrReal(nil)
	finish, cancel := context.WithTimeout(t.Context(), take)
	defer cancel()
	source := &testSessionSearchLateFault{finish: finish.Done()}
	log.ordered = []*RecordReadEntry{{
		EntryId: NewId(), State: RecordEntryLive, BodyBlob: source,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Kind: uint32(RecordKindSessionEntry), RunId: NewId().Bytes(), WriterSidecarId: storage.record.writer.sidecarId.Bytes(),
		}},
	}}
	log.complete = true
	result, err := storage.Search(t.Context(), &SessionSearchFilter{Query: "held"})
	if !source.read {
		t.Fatal("the search read no body")
	}
	return result, err
}

// The search's own deadline expires during a read. Advance only the
// synctest clock, leaving the caller's context live.
func TestSessionSearchHeldBodyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := DefaultSessionSettings()
		settings.SearchTimeout = time.Second
		result, err := testSessionSearchReadTaking(t, settings, time.Minute)
		if err != nil || len(result.Runs) != 0 || result.Incomplete == nil || !result.Incomplete.StoppedEarly {
			t.Fatalf("deadline returned %+v, error %v", result, err)
		}
	})
}

// The usual limit, half a second: a millisecond before it the search is still at work and answers with the read's
// failure, and a millisecond after it has stopped early.
func TestSessionSearchStopsAtItsUsualLimit(t *testing.T) {
	limit := DefaultSessionSettings().SearchTimeout
	if limit != 500*time.Millisecond {
		t.Fatalf("a search has %v", limit)
	}
	synctest.Test(t, func(t *testing.T) {
		if result, err := testSessionSearchReadTaking(t, DefaultSessionSettings(), limit-time.Millisecond); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a read that failed before the limit returned %+v, error %v", result, err)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		result, err := testSessionSearchReadTaking(t, DefaultSessionSettings(), limit+time.Millisecond)
		if err != nil || len(result.Runs) != 0 || result.Incomplete == nil || !result.Incomplete.StoppedEarly {
			t.Fatalf("a read past the limit returned %+v, error %v", result, err)
		}
	})
}
