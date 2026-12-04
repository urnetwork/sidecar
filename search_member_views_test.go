//go:build !sidecar_http && !ios_extension

// The member search's views of a signed log: the record scan, the record index rows, the directory's age and the
// requester's record rows. Each opens only on a log read whole. It then reads on while a sync that changes nothing
// runs, which marks the log incomplete, and it ends at the first change to the log (record_reader.go's search row;
// D-MCP-25; QD-1718).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A state that names one log, the team directory, and answers nothing else.
type testMemberViewAuth struct {
	RecordAuthUnavailable
	directoryId Id
}

// The directory alone.
func (self testMemberViewAuth) Logs() *RecordLogIds {
	return &RecordLogIds{Team: true, DirectoryId: &self.directoryId}
}

// One log, read whole, that holds one note, and a member search source over it.
type testMemberView struct {
	source *memberSearchSource
	reader *RecordReader
	log    *recordReadLog
	key    *EvsRefKey
	repo   Id
	ref    Id
	writer Id
	path   string
	now    time.Time
}

// The log, its note in the writer's stream, and the source.
func newTestMemberView(t *testing.T) *testMemberView {
	t.Helper()
	self := &testMemberView{repo: evsTestId("repo"), writer: evsTestId("writer"), now: time.UnixMilli(testConfigStartMs)}
	key, err := NewEvsRefKey(evsTestRepoKey(self.repo, 1))
	if err != nil {
		t.Fatal(err)
	}
	self.key = key
	if self.ref, err = EvsRefId(key, RecordStreamRefName(self.writer)); err != nil {
		t.Fatal(err)
	}
	if self.path, err = RecordStreamPath(1); err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&protocol.CoordinationBody{Text: "an orchard note"})
	if err != nil {
		t.Fatal(err)
	}
	entryId, leaf := evsTestId("entry"), [32]byte{1}
	entry := &RecordReadEntry{
		LogId: self.repo, EntryId: entryId, Leaf: leaf, State: RecordEntryLive, Body: body,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			EntryId: entryId.Bytes(), WriterSidecarId: self.writer.Bytes(), Kind: uint32(RecordKindNote),
		}},
		Copies: []*RecordEntryCopy{{StreamSidecarId: self.writer, Version: 1, Path: self.path, TimeMillis: self.now.UnixMilli()}},
	}
	self.log = &recordReadLog{
		logId: self.repo, complete: true, searchRevision: 7,
		streamRefIds: map[Id]Id{self.writer: self.ref},
		streamPushes: map[Id][]*RecordReadPush{self.writer: {{Version: 1, Leaves: []RecordReadPushLeaf{{Leaf: leaf, Kind: RecordKindNote}}}}},
		leafEntries:  map[[32]byte]*RecordReadEntry{leaf: entry},
		ordered:      []*RecordReadEntry{entry},
	}
	self.reader = &RecordReader{logs: map[Id]*recordReadLog{self.repo: self.log}}
	self.source = &memberSearchSource{
		host: &memberSearchHost{running: &Sidecar{clock: &testConfigClock{now: self.now}}},
		record: &SidecarRecord{
			writer: &recordWriter{sidecarId: evsTestId("reader"), authFunc: func() RecordAuthView { return testMemberViewAuth{directoryId: self.repo} }},
			reader: self.reader,
		},
	}
	return self
}

// Marks the log incomplete, as a sync does when it begins.
func (self *testMemberView) beginSync() {
	self.reader.stateLock.Lock()
	defer self.reader.stateLock.Unlock()
	self.log.complete = false
}

// Changes the log, as a sync that reads something new does.
func (self *testMemberView) change() {
	self.reader.stateLock.Lock()
	defer self.reader.stateLock.Unlock()
	self.log.searchChangedWithLock()
}

// The names a scan visits.
func (self *testMemberView) scanned(ctx context.Context, view *SearchScanView) ([]string, error) {
	names := []string{}
	err := view.Source.SearchScan(ctx, 0, func(position uint64, document *SearchScanDocument) (bool, error) {
		if document != nil {
			names = append(names, string(document.Name))
		}
		return true, nil
	})
	return names, err
}

// The record scan visits its note while a sync that changes nothing runs. The first change expires it. No scan opens on
// a log that is incomplete with no sync to wait for.
func TestMemberSearchRecordScanOutlastsASyncThatReadsNothing(t *testing.T) {
	world := newTestMemberView(t)
	view, err := world.source.recordScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key)
	if err != nil || view == nil {
		t.Fatalf("no scan of a log read whole: %v", err)
	}
	world.beginSync()
	names, err := world.scanned(t.Context(), view)
	if err != nil || !slices.Equal(names, []string{world.path}) || !view.valid() {
		t.Fatalf("beside a sync that reads nothing: scanned %q, %v, valid %t", names, err, view.valid())
	}
	if opened, err := world.source.recordScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key); err != nil || opened != nil {
		t.Fatalf("a scan opened on an incomplete log: %+v, %v", opened, err)
	}
	world.change()
	if _, err := world.scanned(t.Context(), view); !errors.Is(err, ErrSearchCursorExpired) || view.valid() {
		t.Fatalf("after a change: %v, valid %t", err, view.valid())
	}
}

// A scan whose context ends while a sync holds the log gives up with that context's error. It never answers that there
// is nothing to scan.
func TestMemberSearchRecordScanGivesUpWithItsContext(t *testing.T) {
	world := newTestMemberView(t)
	world.beginSync()
	world.log.syncLock.Lock()
	defer world.log.syncLock.Unlock()
	ended, end := context.WithCancel(t.Context())
	end()
	if view, err := world.source.recordScan(ended, world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key); view != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a scan whose context ended beside a sync: %+v, %v", view, err)
	}
}

// The record index rows accept the note's row while a sync that changes nothing runs, even where they first look at the
// log then. The first change ends them, and rows not yet looked at accept nothing after it. No rows open on an
// incomplete log.
func TestMemberSearchIndexRowsOutlastASyncThatReadsNothing(t *testing.T) {
	world := newTestMemberView(t)
	repo := &SearchScopeRepo{RepoId: world.repo, Kind: protocol.RepoKind_REPO_KIND_VAULT}
	row := &indexRow{refId: world.ref.Bytes(), locator: world.path}
	row.fields[indexFieldFirstRegistered] = RecordKindNote.String()
	rows, valid := world.source.recordIndexRows(repo)
	unread, unreadValid := world.source.recordIndexRows(repo)
	if rows == nil || valid == nil || unread == nil || unreadValid == nil {
		t.Fatal("no index rows of a log read whole")
	}
	world.beginSync()
	if !valid() || !rows(row) {
		t.Fatalf("beside a sync that reads nothing: valid %t, the note's row accepted %t", valid(), rows(row))
	}
	if opened, openedValid := world.source.recordIndexRows(repo); opened != nil || openedValid != nil {
		t.Fatal("index rows opened on an incomplete log")
	}
	world.change()
	if valid() || unreadValid() || unread(row) {
		t.Fatalf("after a change: valid %t and %t, the unread rows accepted the note's %t", valid(), unreadValid(), unread(row))
	}
}

// The directory's age stands while a sync that changes nothing runs, and ends at the first change. It never opens on an
// incomplete log.
func TestMemberSearchDirectoryAgeOutlastsASyncThatReadsNothing(t *testing.T) {
	world := newTestMemberView(t)
	age, valid := world.source.directoryAge(world.repo)
	want := memberSearchAge(DefaultRecordRetentionSettings().DirectorySearchableDays, DefaultRecordRetentionSettings().Day)
	if valid == nil || age != want {
		t.Fatalf("the directory's age: %v, want %v, policy open %t", age, want, valid != nil)
	}
	world.beginSync()
	if !valid() {
		t.Fatal("a sync that reads nothing ended the directory's age")
	}
	if _, opened := world.source.directoryAge(world.repo); opened != nil {
		t.Fatal("the directory's age opened on an incomplete log")
	}
	world.change()
	if valid() {
		t.Fatal("a change left the directory's age standing")
	}
}

// The requester's record rows accept the note's hit while a sync that changes nothing runs. The first change ends them.
// None open on an incomplete log.
func TestMemberSearchRequesterRowsOutlastASyncThatReadsNothing(t *testing.T) {
	world := newTestMemberView(t)
	hit := SearchHit{Repo: world.repo, Ref: world.ref, Signer: world.writer, Version: 1, Time: world.now, Path: world.path, DocKind: int(IndexDocRecord)}
	rows, valid := world.source.remoteRecordRows(world.repo, protocol.RepoKind_REPO_KIND_VAULT)
	if rows == nil || valid == nil || !rows(hit, world.now) {
		t.Fatal("the requester's rows refused the note of a log read whole")
	}
	world.beginSync()
	if !valid() || !rows(hit, world.now) {
		t.Fatalf("beside a sync that reads nothing: valid %t, the note accepted %t", valid(), rows(hit, world.now))
	}
	if opened, openedValid := world.source.remoteRecordRows(world.repo, protocol.RepoKind_REPO_KIND_VAULT); opened != nil || openedValid != nil {
		t.Fatal("the requester's rows opened on an incomplete log")
	}
	world.change()
	if valid() || rows(hit, world.now) {
		t.Fatalf("after a change: valid %t, the note accepted %t", valid(), rows(hit, world.now))
	}
}
