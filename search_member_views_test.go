//go:build !sidecar_http && !ios_extension && !js

// The member search's views of a signed log: the record scan, the record index rows, the directory's age and the
// requester's record rows. Each opens only on a log read whole. It then reads on while a sync that changes nothing
// runs, which marks the log incomplete, and it ends at the first change to the log (record_reader.go's search row;
// D-MCP-25; QD-1718). A search that starts during a sync waits for it to end: the scan for as long as its context
// lasts, the others within the one limit the search carries (search_sync_wait.go; QD-1721).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	clock  *testConfigClock
	now    time.Time
}

// The log, its note in the writer's stream, and the source.
func newTestMemberView(t *testing.T) *testMemberView {
	t.Helper()
	self := &testMemberView{repo: evsTestId("repo"), writer: evsTestId("writer"), clock: newTestConfigClock()}
	self.now = self.clock.Now()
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
		host: &memberSearchHost{running: &Sidecar{clock: self.clock}},
		record: &SidecarRecord{
			writer: &recordWriter{sidecarId: evsTestId("reader"), authFunc: func() RecordAuthView { return testMemberViewAuth{directoryId: self.repo} }},
			reader: self.reader,
		},
	}
	return self
}

// Marks the log incomplete and being read, as a sync that follows a failed one has it.
func (self *testMemberView) beginSync() {
	self.reader.stateLock.Lock()
	defer self.reader.stateLock.Unlock()
	self.log.complete, self.log.syncing = false, true
}

// Changes the log, as a sync that reads something new does.
func (self *testMemberView) change() {
	self.reader.stateLock.Lock()
	defer self.reader.stateLock.Unlock()
	self.log.searchChangedWithLock()
}

// Adds entry to the log, as a sync that reads a new one does.
func (self *testMemberView) grow(entry *RecordReadEntry) {
	self.reader.stateLock.Lock()
	defer self.reader.stateLock.Unlock()
	self.log.addWithLock(entry)
	self.log.searchGrewWithLock()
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

// FIND-1: a search that is open reads on over what it opened on while agents write on. Its scan and its index rows leave
// a new entry out, and its rows do so even where they first look at the log then.
func TestMemberSearchReadsOnBesideNewEntries(t *testing.T) {
	world := newTestMemberView(t)
	repo := &SearchScopeRepo{RepoId: world.repo, Kind: protocol.RepoKind_REPO_KIND_VAULT}
	view, err := world.source.recordScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key)
	if err != nil || view == nil {
		t.Fatalf("no scan of a log read whole: %v", err)
	}
	rows, rowsValid := world.source.recordIndexRows(t.Context(), repo)
	hits, hitsValid := world.source.remoteRecordRows(t.Context(), world.repo, protocol.RepoKind_REPO_KIND_VAULT)
	_, ageValid := world.source.directoryAge(t.Context(), world.repo)
	if rows == nil || hits == nil || ageValid == nil {
		t.Fatal("a log read whole opened no rows, hits or policy")
	}
	path, err := RecordStreamPath(2)
	if err != nil {
		t.Fatal(err)
	}
	later := world.log.ordered[0].clone()
	later.EntryId, later.Leaf = evsTestId("later entry"), [32]byte{2}
	later.Copies = []*RecordEntryCopy{{StreamSidecarId: world.writer, Version: 2, Path: path, TimeMillis: world.now.UnixMilli()}}
	world.grow(later)
	row := func(path string) *indexRow {
		row := &indexRow{refId: world.ref.Bytes(), locator: path}
		row.fields[indexFieldFirstRegistered] = RecordKindNote.String()
		return row
	}
	if names, err := world.scanned(t.Context(), view); err != nil || !slices.Equal(names, []string{world.path}) || !view.valid() {
		t.Fatalf("beside a new entry the scan shows %q, %v, valid %t", names, err, view.valid())
	}
	if !rowsValid() || !hitsValid() || !ageValid() || !rows(row(world.path)) || rows(row(path)) {
		t.Fatalf("beside a new entry: rows valid %t, hits %t, policy %t; the older row %t, the new one %t", rowsValid(), hitsValid(), ageValid(),
			rows(row(world.path)), rows(row(path)))
	}
	if next, err := world.source.recordScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key); err != nil || next == nil {
		t.Fatalf("no scan of the grown log: %v", err)
	} else if names, err := world.scanned(t.Context(), next); err != nil || !slices.Equal(names, []string{world.path, path}) {
		t.Fatalf("the next search's scan shows %q, %v", names, err)
	}
	world.change()
	if view.valid() || rowsValid() || hitsValid() || ageValid() {
		t.Fatal("a change of what they show ended not every view")
	}
}

// An erasure takes the run it names from the scan of a vault that has no index, and no other run (NOTICE-14).
func TestMemberSearchRecordScanKeepsTheRunsAnErasureDoesNotName(t *testing.T) {
	world := newTestMemberView(t)
	world.source.syncer = &SearchSync{}
	entryOf := func(name string, version uint64, state RecordEntryState) (*RecordReadEntry, string) {
		t.Helper()
		body, err := proto.Marshal(&protocol.ContextBody{Stage: 1, Harness: "codex", Title: name})
		if err != nil {
			t.Fatal(err)
		}
		path, err := RecordStreamPath(version)
		if err != nil {
			t.Fatal(err)
		}
		entryId, runId := evsTestId(name+" entry"), evsTestId(name+" run")
		return &RecordReadEntry{
			LogId: world.repo, EntryId: entryId, Leaf: [32]byte{byte(version)}, State: state, Body: body,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				EntryId: entryId.Bytes(), WriterSidecarId: world.writer.Bytes(), RunId: runId.Bytes(), Kind: uint32(RecordKindContext),
			}},
			Copies: []*RecordEntryCopy{{StreamSidecarId: world.writer, Version: version, Path: path, TimeMillis: world.now.UnixMilli()}},
		}, string(indexRunCardName(runId))
	}
	kept, keptName := entryOf("kept", 1, RecordEntryLive)
	other, otherName := entryOf("other", 2, RecordEntryLive)
	world.log.ordered = []*RecordReadEntry{kept, other}
	check := func(when string, want ...string) {
		t.Helper()
		view, err := world.source.recordScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key)
		if err != nil || view == nil {
			t.Fatalf("%s, no scan of the vault: %v", when, err)
		}
		if names, err := world.scanned(t.Context(), view); err != nil || !slices.Equal(names, want) {
			t.Fatalf("%s the scan shows %q, %v, want %q", when, names, err, want)
		}
	}
	check("before the erasure", keptName, otherName)
	recordEraseEntryWithLock(other)
	other.State = RecordEntryErased
	world.log.erasureVersion = 1
	world.change()
	check("after the erasure", keptName)
}

// NOTICE-13: a mail hit shows the start of the message where the device's own list has read its entry, from that entry
// and with no read of the store, and nothing where the list has not or where another member's mail client is bound.
func TestMemberSearchDisplaysTheMailItsListHasRead(t *testing.T) {
	month, messageId, mailboxId := MailYearMonth(202611), testMailId(1), NewId()
	mailbox := newMailTestStore()
	entry := testMailSearchEntry(1, testMailDayMillis(month, 1), 0, "We meet at the harbour wall.")
	testMailAppend(t, mailbox, entry)
	view := NewMailView(&MailViewArgs{MailboxId: mailboxId, Mailbox: mailbox, Settings: DefaultMailStoreSettings()})
	evs, running := &EvsClient{}, &Sidecar{}
	source := &memberSearchSource{host: &memberSearchHost{running: running}, evs: evs}
	if source.display(mailboxId, NewId()) != nil {
		t.Fatal("a device with no mail displays some")
	}
	running.mail.Store(&MailClient{views: map[Id]*MailView{mailboxId: view}, binding: &MailBinding{Evs: evs, Engine: &AclEngine{}}})
	shown := func(want string) {
		t.Helper()
		display := source.display(mailboxId, NewId())
		if display == nil {
			t.Fatal("the member's mail displays nothing")
		}
		reads := mailbox.readCount
		found, held, err := display.SearchDisplay(t.Context(), &SearchTextRequest{RepoId: mailboxId, Kind: IndexDocMail, Name: []byte(MailMessagePath(month, messageId))})
		if err != nil || held != (want != "") || held && found.Snippet != want {
			t.Fatalf("the hit shows %+v, %t, %v, want %q", found, held, err, want)
		}
		if mailbox.readCount != reads {
			t.Fatal("a hit read the store")
		}
	}
	shown("")
	if _, err := view.Entry(t.Context(), month, messageId); err != nil {
		t.Fatal(err)
	}
	shown(entry.Snippet)
	other := &memberSearchSource{host: source.host, evs: &EvsClient{}}
	if other.display(mailboxId, NewId()) != nil {
		t.Fatal("mail bound to another EVS client is displayed")
	}
}

// A run whose bodies this device has read is found by its title and by the words of each of its turns: a turn is a
// document of its own name, beside the run's card, and one page may hold them all (SCRUB-16).
func TestMemberSearchRecordScanFindsTheTurnsOfARun(t *testing.T) {
	world := newTestMemberView(t)
	world.source.syncer = &SearchSync{}
	runId, first, second := evsTestId("run"), evsTestId("first turn"), evsTestId("second turn")
	entries := []*RecordReadEntry{}
	add := func(kind RecordKind, body proto.Message) {
		t.Helper()
		version := uint64(len(entries) + 1)
		opened, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		path, err := RecordStreamPath(version)
		if err != nil {
			t.Fatal(err)
		}
		entryId := evsTestId("entry " + path)
		entries = append(entries, &RecordReadEntry{
			LogId: world.repo, EntryId: entryId, Leaf: [32]byte{byte(version)}, State: RecordEntryLive, Body: opened,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				EntryId: entryId.Bytes(), WriterSidecarId: world.writer.Bytes(), RunId: runId.Bytes(), Kind: uint32(kind), Seq: version, TimeMillis: world.now.UnixMilli(),
			}},
			Copies: []*RecordEntryCopy{{StreamSidecarId: world.writer, Version: version, Path: path, TimeMillis: world.now.UnixMilli()}},
		})
	}
	add(RecordKindContext, &protocol.ContextBody{Stage: 1, Harness: "ur-harness", Title: "Look after the orchard"})
	add(RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: first.Bytes(), Item: []byte(`{"role":"user","content":"Where does the quince stand?"}`)})
	add(RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: evsTestId("answer").Bytes(), Item: []byte(`{"role":"assistant","content":[{"type":"text","text":"By the medlar."}]}`)})
	add(RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: second.Bytes(), Item: []byte(`{"role":"user","content":"Water the quince and the medlar."}`)})
	world.log.ordered = entries

	card, firstName, secondName := string(indexRunCardName(runId)), string(indexTurnName(runId, first)), string(indexTurnName(runId, second))
	for text, want := range map[string][]string{"orchard": {card}, "quince": {firstName, secondName}, "medlar": {firstName, secondName}, "plum": {}} {
		view, err := world.source.recordScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key)
		if err != nil || view == nil {
			t.Fatalf("no scan of the vault: %v", err)
		}
		query, err := ParseSearchQuery(text)
		if err != nil {
			t.Fatal(err)
		}
		checked := []string{}
		result, err := searchNoIndexScan(t.Context(), &searchScanArgs{
			query: query, normalizer: testSearchNormalizer(t), settings: DefaultSearchResultSettings(), source: view.Source, repoId: world.repo,
			registry: searchRegistryOf(protocol.RepoKind_REPO_KIND_VAULT),
			// what an erasure's mask is looked up by
			visible: func(document *SearchScanDocument, hit *searchRankedHit) (bool, error) {
				checked = append(checked, string(document.Name))
				return true, nil
			},
		})
		if err != nil {
			t.Fatalf("search the run for %s: %v", text, err)
		}
		if found := testHitLocators(result.hits); !result.done || !slices.Equal(found, want) || !slices.Equal(checked, want) {
			t.Errorf("the search for %s finds %q and checks %q, want %q", text, found, checked, want)
		}
	}
}

// A named repo with no index is searched by the text of the very versions this device read and still holds, and by name
// alone where it holds none or only an older version's (FIND-1; DESIGN 11.14's off row).
func TestMemberSearchFileScanReadsTheTextThisDeviceHolds(t *testing.T) {
	repo, ref := evsTestId("repo"), evsTestId("ref")
	named := func(path string, version uint64) *SearchScanDocument {
		return &SearchScanDocument{RefId: ref, Kind: IndexDocFile, Name: []byte(path), Version: version, TimeMs: 1000, Signer: evsTestId("signer"), Tainted: path == "src/dock.go", Display: &SearchScanDisplay{}}
	}
	documents := []*SearchScanDocument{named("src/berth.go", 5), named("src/dock.go", 2), named("src/quay.go", 3)}
	text := testSearchTextSource(map[string][]byte{
		"src/dock.go@2": []byte("package dock\n\nfunc Harbormaster() {}\n"),
		"src/quay.go@2": []byte("package quay\n\nfunc Harbormaster() {}\n"),
	}, protocol.RepoKind_REPO_KIND_GENERAL)
	search := func(source SearchScanSource, words string) []*searchRankedHit {
		t.Helper()
		query, err := ParseSearchQuery(words)
		if err != nil {
			t.Fatal(err)
		}
		result, err := searchNoIndexScan(t.Context(), &searchScanArgs{
			query: query, normalizer: testSearchNormalizer(t), settings: DefaultSearchResultSettings(), source: source, repoId: repo,
			registry: searchRegistryOf(protocol.RepoKind_REPO_KIND_GENERAL),
		})
		if err != nil || !result.done || !result.indexOff {
			t.Fatalf("the scan for %s: %+v, %v", words, result, err)
		}
		return result.hits
	}
	held := &memberFileSearchScan{repoId: repo, documents: documents, text: text}
	for words, want := range map[string][]string{"harbormaster": {"src/dock.go"}, "dock": {"src/dock.go"}, "quay": {"src/quay.go"}, "berth": {"src/berth.go"}, "orchard": {}} {
		if found := testHitLocators(search(held, words)); !slices.Equal(found, want) {
			t.Errorf("the search for %s finds %q, want %q", words, found, want)
		}
	}
	if hits := search(held, "harbormaster"); len(hits) == 1 && (hits[0].match != searchMatchVerified || hits[0].version != 2 || hits[0].row.flags&indexRowTainted == 0) {
		t.Errorf("the text's hit is %+v", hits[0])
	}
	if documents[1].Display == nil || documents[1].Documents != nil {
		t.Error("the scan kept a text of its own")
	}
	if hits := search(&memberFileSearchScan{repoId: repo, documents: documents}, "harbormaster"); len(hits) != 0 {
		t.Errorf("a device that holds no text finds %q", testHitLocators(hits))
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
	rows, valid := world.source.recordIndexRows(t.Context(), repo)
	unread, unreadValid := world.source.recordIndexRows(t.Context(), repo)
	if rows == nil || valid == nil || unread == nil || unreadValid == nil {
		t.Fatal("no index rows of a log read whole")
	}
	world.beginSync()
	if !valid() || !rows(row) {
		t.Fatalf("beside a sync that reads nothing: valid %t, the note's row accepted %t", valid(), rows(row))
	}
	if opened, openedValid := world.source.recordIndexRows(t.Context(), repo); opened != nil || openedValid != nil {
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
	age, valid := world.source.directoryAge(t.Context(), world.repo)
	want := memberSearchAge(DefaultRecordRetentionSettings().DirectorySearchableDays, DefaultRecordRetentionSettings().Day)
	if valid == nil || age != want {
		t.Fatalf("the directory's age: %v, want %v, policy open %t", age, want, valid != nil)
	}
	world.beginSync()
	if !valid() {
		t.Fatal("a sync that reads nothing ended the directory's age")
	}
	if _, opened := world.source.directoryAge(t.Context(), world.repo); opened != nil {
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
	rows, valid := world.source.remoteRecordRows(t.Context(), world.repo, protocol.RepoKind_REPO_KIND_VAULT)
	if rows == nil || valid == nil || !rows(hit, world.now) {
		t.Fatal("the requester's rows refused the note of a log read whole")
	}
	world.beginSync()
	if !valid() || !rows(hit, world.now) {
		t.Fatalf("beside a sync that reads nothing: valid %t, the note accepted %t", valid(), rows(hit, world.now))
	}
	if opened, openedValid := world.source.remoteRecordRows(t.Context(), world.repo, protocol.RepoKind_REPO_KIND_VAULT); opened != nil || openedValid != nil {
		t.Fatal("the requester's rows opened on an incomplete log")
	}
	world.change()
	if valid() || rows(hit, world.now) {
		t.Fatalf("after a change: valid %t, the note accepted %t", valid(), rows(hit, world.now))
	}
}

// A sync that holds the log: it takes the log's sync lock and says that it reads, while what the last one found stands,
// and end leaves the log read whole with one change, as a sync that read a push does.
func (self *testMemberView) holdSync() (end func()) {
	self.log.syncLock.Lock()
	func() {
		self.reader.stateLock.Lock()
		defer self.reader.stateLock.Unlock()
		self.log.syncing = true
	}()
	return func() {
		self.reader.stateLock.Lock()
		self.log.searchChangedWithLock()
		self.log.syncing = false
		self.reader.stateLock.Unlock()
		self.log.syncLock.Unlock()
	}
}

// The names of the views that open within a search's wait.
var testMemberViewNames = []string{"index rows", "directory age", "requester rows"}

// Each of those views by its name: whether it opened, and whether it stands.
func (self *testMemberView) opens() map[string]func(ctx context.Context) (bool, func() bool) {
	return map[string]func(ctx context.Context) (bool, func() bool){
		"index rows": func(ctx context.Context) (bool, func() bool) {
			rows, valid := self.source.recordIndexRows(ctx, &SearchScopeRepo{RepoId: self.repo, Kind: protocol.RepoKind_REPO_KIND_VAULT})
			return rows != nil && valid != nil, valid
		},
		"directory age": func(ctx context.Context) (bool, func() bool) {
			_, valid := self.source.directoryAge(ctx, self.repo)
			return valid != nil, valid
		},
		"requester rows": func(ctx context.Context) (bool, func() bool) {
			rows, valid := self.source.remoteRecordRows(ctx, self.repo, protocol.RepoKind_REPO_KIND_VAULT)
			return rows != nil && valid != nil, valid
		},
	}
}

// Opens a view on a goroutine, and answers whether it opened on opened once it did.
func testMemberViewOpen(open func(ctx context.Context) (bool, func() bool), ctx context.Context) chan bool {
	opened := make(chan bool, 1)
	go func() {
		ok, valid := open(ctx)
		opened <- ok && valid()
	}()
	return opened
}

// A search that starts during a sync waits for it to end and opens each view on the log the sync left, which then stands.
func TestMemberSearchViewsWaitOutASync(t *testing.T) {
	for _, name := range testMemberViewNames {
		world := newTestMemberView(t)
		end := world.holdSync()
		opened := testMemberViewOpen(world.opens()[name], withSearchSyncWait(t.Context(), world.clock, 2*time.Second))
		if armed := testSyncWaitArms(t, world.clock, opened); armed != 2*time.Second {
			t.Fatalf("%s: the wait is bounded by %s", name, armed)
		}
		end()
		if !testSyncWaitAnswer(t, opened) {
			t.Fatalf("%s: did not open once the sync ended", name)
		}
	}
}

// A search whose wait passes while the sync still reads opens no view, and the wait is the whole search's: the views after
// it wait no more. The sync's end then opens them.
func TestMemberSearchViewsReportTheGapPastTheWait(t *testing.T) {
	world := newTestMemberView(t)
	end := world.holdSync()
	ctx := withSearchSyncWait(t.Context(), world.clock, 2*time.Second)
	opens := world.opens()
	opened := testMemberViewOpen(opens["index rows"], ctx)
	testSyncWaitArms(t, world.clock, opened)
	world.clock.Advance(2 * time.Second)
	if testSyncWaitAnswer(t, opened) {
		t.Fatal("index rows opened on a log being read")
	}
	for _, name := range []string{"directory age", "requester rows"} {
		select {
		case ok := <-testMemberViewOpen(opens[name], ctx):
			if ok {
				t.Fatalf("%s: opened on a log being read", name)
			}
		case <-world.clock.armed:
			t.Fatalf("%s: waited past the search's limit", name)
		}
	}
	end()
	for name, open := range opens {
		if ok, valid := open(ctx); !ok || !valid() {
			t.Fatalf("%s: did not open on a log read whole, with no wait left", name)
		}
	}
}

// Nothing waits without a wait to spend: a search context that carries none opens no view beside a sync, and a log that is
// incomplete with no sync reading it opens none and waits for none.
func TestMemberSearchViewsWaitOnlyForARunningSyncWithAWaitToSpend(t *testing.T) {
	world := newTestMemberView(t)
	end := world.holdSync()
	for name, open := range world.opens() {
		if ok, _ := open(t.Context()); ok {
			t.Fatalf("%s: opened on a log being read", name)
		}
	}
	end()
	world.beginSync()
	for name, open := range world.opens() {
		if ok, _ := open(withSearchSyncWait(t.Context(), world.clock, 2*time.Second)); ok {
			t.Fatalf("%s: opened on an incomplete log", name)
		}
	}
	if len(world.clock.armed) != 0 {
		t.Fatal("a wait was armed with no sync to wait for, or none to spend")
	}
}

// A search whose own context ends while it waits opens no view, and the wait it carried is not charged past that end.
func TestMemberSearchViewsStopWaitingWithTheirContext(t *testing.T) {
	world := newTestMemberView(t)
	end := world.holdSync()
	defer end()
	ctx, stop := context.WithCancel(t.Context())
	ctx = withSearchSyncWait(ctx, world.clock, 2*time.Second)
	opened := testMemberViewOpen(world.opens()["directory age"], ctx)
	testSyncWaitArms(t, world.clock, opened)
	world.clock.Advance(700 * time.Millisecond)
	stop()
	if testSyncWaitAnswer(t, opened) {
		t.Fatal("the directory's age opened on a log being read")
	}
	if left := searchSyncWaitOf(ctx).remaining(); left != 1300*time.Millisecond {
		t.Fatalf("a wait of 700 ms left %s of 2 s", left)
	}
}

// A body fetch that holds the log past the wait leaves it read whole, so the views open on it as it stands.
func TestMemberSearchViewsOpenBesideALongBodyFetch(t *testing.T) {
	world := newTestMemberView(t)
	world.log.syncLock.Lock()
	defer world.log.syncLock.Unlock()
	ctx := withSearchSyncWait(t.Context(), world.clock, 2*time.Second)
	opened := testMemberViewOpen(world.opens()["requester rows"], ctx)
	testSyncWaitArms(t, world.clock, opened)
	world.clock.Advance(2 * time.Second)
	if !testSyncWaitAnswer(t, opened) {
		t.Fatal("a body fetch kept the requester's rows shut past the wait")
	}
}

// An indexer's hit of a shared vault that arrives while a sync of the vault reads is judged once the sync ends, and
// accepted. With the search's wait spent it is refused, as it was before.
func TestMemberRequesterJudgesARemoteHitOnceASyncEnds(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	net := team.net
	for _, spent := range []bool{false, true} {
		clock := newTestConfigClock()
		now := time.UnixMilli(net.timeMs)
		clock.Advance(now.Sub(clock.Now()))
		repo, writer, ref, leaf := team.danaVault, team.danaLaptop.sidecarId, NewId(), [32]byte{1}
		path, err := RecordStreamPath(1)
		if err != nil {
			t.Fatal(err)
		}
		entry := &RecordReadEntry{
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: writer.Bytes(), Kind: uint32(RecordKindNote)}},
			State:  RecordEntryLive, Copies: []*RecordEntryCopy{{StreamSidecarId: writer, Version: 1, Path: path, TimeMillis: now.UnixMilli()}},
		}
		log := &recordReadLog{streamRefIds: map[Id]Id{writer: ref},
			streamPushes: map[Id][]*RecordReadPush{writer: {{Version: 1, Leaves: []RecordReadPushLeaf{{Leaf: leaf}}}}},
			leafEntries:  map[[32]byte]*RecordReadEntry{leaf: entry}}
		reader := &RecordReader{logs: map[Id]*recordReadLog{repo: log}}
		source := &memberSearchSource{
			host: &memberSearchHost{running: &Sidecar{clock: clock}},
			record: &SidecarRecord{
				writer: &recordWriter{sidecarId: team.benPhone.sidecarId, authFunc: func() RecordAuthView { return NewRecordAuthView(net.log.State()) }},
				reader: reader,
			},
		}
		// the sync holds the log, read halfway
		log.syncLock.Lock()
		ctx := withSearchSyncWait(t.Context(), clock, 2*time.Second)
		judged := make(chan func(SearchHit) bool, 1)
		go func() {
			judged <- source.remoteRowsFor(ctx, net.log.State(), repo, &SearchRequest{}, map[Id]func() bool{})
		}()
		testSyncWaitArms(t, clock, judged)
		if spent {
			clock.Advance(2 * time.Second)
			if accept := testSyncWaitAnswer(t, judged); accept != nil {
				t.Fatal("a hit was judged on a log being read")
			}
			log.syncLock.Unlock()
			continue
		}
		reader.stateLock.Lock()
		log.complete = true
		reader.stateLock.Unlock()
		log.syncLock.Unlock()
		hit := SearchHit{Repo: repo, Ref: ref, Signer: writer, Version: 1, Time: now, Path: path, DocKind: int(IndexDocRecord)}
		if accept := testSyncWaitAnswer(t, judged); accept == nil || !accept(hit) {
			t.Fatal("the hit was refused once the sync ended")
		}
	}
}

// The scan of a repo that keeps no index is given that text with the names: a word only a file's text holds finds it.
func TestMemberSearchScansTheTextOfTheFilesItRead(t *testing.T) {
	net := newTestConfigNet(t)
	keys, generations := gkmTestLadder(t, newGkmTestSigner("a repo without an index"))
	repo, ref := keys[0].RepoId(), evsTestId("main")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repo.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	source, _ := newTestMemberReposOf(t, net, net.owner, testConfigId("directory repo"))
	running := source.host.running
	held, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := running.instance.secrets(net.networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(repo, 1), held); err != nil {
		t.Fatal(err)
	}
	source.evs.pins = NewEvsPinStore(newEvsTestStore(t), DefaultEvsSettings())
	source.evs.searchTexts = newEvsSearchTexts(running.clock)
	if _, _, err := source.evs.pins.Pin(repo, ref); err != nil {
		t.Fatal(err)
	}
	pin := &EvsPin{RepoId: repo, RefId: ref, Version: 4, Chain: [32]byte{4}}
	read := &EvsReadRecord{RepoId: repo, RefId: ref, Path: "src/dock.go", search: &evsSearchObservation{
		Version: 2, Head: pin.Version, Chain: pin.Chain, Signer: net.owner.sidecarId, TimeMs: 1000,
	}}
	state := newEvsRepoState(repo)
	state.refIdPins[ref], state.reads[evsReadKey{refId: ref, path: read.Path}] = pin, read
	source.evs.pins.repoIdRepos[repo] = state
	source.evs.searchTexts.put(evsSearchTextKey{repoId: repo, refId: ref, path: read.Path, version: 2},
		[]byte("package dock\n\nfunc Harbormaster() {}\n"), source.evs.searchTexts.begin(), 1<<20, time.Hour)

	view, err := source.scan(t.Context(), repo, ref)
	if err != nil || view == nil {
		t.Fatalf("the repo's scan: %+v, %v", view, err)
	}
	for _, words := range []string{"harbormaster", "dock"} {
		query, err := ParseSearchQuery(words)
		if err != nil {
			t.Fatal(err)
		}
		result, err := searchNoIndexScan(t.Context(), &searchScanArgs{
			query: query, normalizer: testSearchNormalizer(t), settings: DefaultSearchResultSettings(), source: view.Source, repoId: repo,
			registry: searchRegistryOf(protocol.RepoKind_REPO_KIND_GENERAL),
		})
		if err != nil {
			t.Fatal(err)
		}
		if found := testHitLocators(result.hits); !slices.Equal(found, []string{read.Path}) {
			t.Errorf("the scan for %s finds %q", words, found)
		}
	}
}
