//go:build !sidecar_http && !ios_extension && !js

// What a member's search reads of a record stream beside the log's index (search_member_record.go; §11.14's coverage
// and confirm rows; SEARCH-M10-25; FI-18): the documents a stream gained past the version its index covers, a run that
// went on giving its card and turns again; the text that confirms a hit, at the hit's own version alone; the version an
// index covers of one stream, by its writer's row or a horizon; and the turns a vault's index rows may name.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A member's view of a vault stream: run's context at 1 and what she asks in it at 2, a note at 3 and what she is
// answered at 4; and the names of the run's card, its turn and the note.
func newTestMemberRecord(t *testing.T) (*testMemberView, string, string, string) {
	t.Helper()
	world := newTestMemberView(t)
	world.source.syncer = &SearchSync{}
	runId, nodeId := evsTestId("run"), evsTestId("ask")
	entries, paths := []*RecordReadEntry{}, []string{}
	add := func(kind RecordKind, runId Id, body proto.Message) {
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
		header := &protocol.RecordHeader{EntryId: entryId.Bytes(), WriterSidecarId: world.writer.Bytes(), Kind: uint32(kind), Seq: version, TimeMillis: world.now.UnixMilli()}
		if runId != (Id{}) {
			header.RunId = runId.Bytes()
		}
		paths = append(paths, path)
		entries = append(entries, &RecordReadEntry{
			LogId: world.repo, EntryId: entryId, Leaf: [32]byte{byte(version)}, State: RecordEntryLive, Body: opened, Header: &StoredRecordHeader{Header: header},
			Copies: []*RecordEntryCopy{{StreamSidecarId: world.writer, Version: version, Path: path, TimeMillis: world.now.UnixMilli()}},
		})
	}
	add(RecordKindContext, runId, &protocol.ContextBody{Stage: 1, Harness: "ur-harness", Title: "Look after the orchard"})
	add(RecordKindSessionEntry, runId, &protocol.SessionEntryBody{NodeId: nodeId.Bytes(), Item: []byte(`{"role":"user","content":"Where does the quince stand?"}`)})
	add(RecordKindNote, Id{}, &protocol.CoordinationBody{Text: "the medlar is ripe"})
	add(RecordKindSessionEntry, runId, &protocol.SessionEntryBody{NodeId: evsTestId("answer").Bytes(), Item: []byte(`{"role":"assistant","content":"By the medlar."}`)})
	world.log.ordered = entries
	return world, string(indexRunCardName(runId)), string(indexTurnName(runId, nodeId)), paths[2]
}

// The scan of the vault's stream.
func (self *testMemberView) stream(t *testing.T) *memberRecordSearchScan {
	t.Helper()
	view, err := self.source.recordScan(t.Context(), self.repo, self.ref, protocol.RepoKind_REPO_KIND_VAULT, self.key)
	if err != nil || view == nil {
		t.Fatalf("no scan of the vault: %v", err)
	}
	return view.Source.(*memberRecordSearchScan)
}

// The tail past a version holds the entries past it and every run they belong to, and nothing the index covers. A
// change to the log ends it.
func TestMemberSearchTailHoldsWhatTheIndexLacks(t *testing.T) {
	world, card, turn, note := newTestMemberRecord(t)
	stream := world.stream(t)
	past := func(version uint64) (map[string]uint64, error) {
		names := map[string]uint64{}
		err := stream.past(t.Context(), version, func(found *SearchScanDocument) error {
			names[string(found.Name)] = found.Version
			return nil
		})
		return names, err
	}
	for version, want := range map[uint64][]string{0: {card, note, turn}, 2: {card, note, turn}, 3: {card, turn}, 4: {}} {
		names, err := past(version)
		if err != nil {
			t.Fatal(err)
		}
		held := []string{}
		for name := range names {
			held = append(held, name)
		}
		slices.Sort(held)
		slices.Sort(want)
		if !slices.Equal(held, want) {
			t.Errorf("past %d the tail holds %q, want %q", version, held, want)
		}
		if names[card] != 0 && (names[card] != 4 || names[turn] != 4) {
			t.Errorf("past %d the run's card and turn stand at %d and %d, want the run's newest entry", version, names[card], names[turn])
		}
	}
	world.change()
	if _, err := past(0); !errors.Is(err, ErrSearchCursorExpired) {
		t.Fatalf("a tail of a log that changed: %v", err)
	}
}

// A sync that starts to read the log as a search opens a stream of it has read a part of a push: the first of two answers
// that came as one. The stream is searched as the last sync left it. A card folded from half of a push would bear the
// version of the whole one, and the search would drop the index's hit for the words that it lacks.
func TestMemberSearchHeldStreamEndsWhereTheLastSyncDid(t *testing.T) {
	world, card, turn, note := newTestMemberRecord(t)
	item, err := proto.Marshal(&protocol.SessionEntryBody{NodeId: evsTestId("more").Bytes(), Item: []byte(`{"role":"assistant","content":"Behind the shed."}`)})
	if err != nil {
		t.Fatal(err)
	}
	half := world.log.ordered[3].clone()
	half.EntryId, half.Leaf, half.Body = evsTestId("half of a push"), [32]byte{5}, item
	header := proto.Clone(half.Header.Header).(*protocol.RecordHeader)
	header.EntryId, header.Seq = half.EntryId.Bytes(), 5
	half.Header = &StoredRecordHeader{Header: header}
	path, err := RecordStreamPath(5)
	if err != nil {
		t.Fatal(err)
	}
	half.Copies = []*RecordEntryCopy{{StreamSidecarId: world.writer, Version: 5, Path: path, TimeMillis: world.now.UnixMilli()}}
	writer := world.source.record.writer
	authNow := writer.authFunc
	// the scan asks for the rights once the log was taken as whole
	begun := false
	writer.authFunc = func() RecordAuthView {
		if !begun {
			begun = true
			world.reader.stateLock.Lock()
			world.log.syncing = true
			world.reader.stateLock.Unlock()
			world.grow(half)
		}
		return authNow()
	}
	stream, err := world.source.heldScan(t.Context(), world.repo, world.ref, protocol.RepoKind_REPO_KIND_VAULT, world.key)
	if err != nil || stream == nil || !begun {
		t.Fatalf("no scan beside a sync that only adds, begun %t: %v", begun, err)
	}
	versions := map[string]uint64{}
	if err := stream.past(t.Context(), 0, func(found *SearchScanDocument) error {
		versions[string(found.Name)] = found.Version
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := map[string]uint64{card: 4, turn: 4, note: 3}; !maps.Equal(versions, want) {
		t.Fatalf("beside a sync that read half of a push the search reads %v, want %v", versions, want)
	}
}

// A hit's text is this device's own copy of the very version the index names: a card's stream version whatever epoch
// it was indexed at, no other version, and nothing for a name the stream does not hold.
func TestMemberSearchTextAnswersAHitAtItsOwnVersion(t *testing.T) {
	world, card, turn, note := newTestMemberRecord(t)
	text := &memberRecordText{source: world.source, repo: world.repo, ref: world.ref}
	if err := text.holdWithLock(world.stream(t)); err != nil {
		t.Fatal(err)
	}
	epoch := uint64(3) << DefaultIndexFormatSettings().CardVersionBitCount
	other := string(indexRunCardName(evsTestId("another run")))
	for _, test := range []struct {
		kind    IndexDocKind
		name    string
		version uint64
		words   string
	}{
		{kind: IndexDocRecord, name: note, version: 3, words: "the medlar is ripe"},
		{kind: IndexDocRecord, name: note, version: 2, words: ""},
		{kind: IndexDocDerived, name: card, version: epoch | 4, words: ""},
		{kind: IndexDocDerived, name: turn, version: epoch | 4, words: "Where does the quince stand?\nBy the medlar."},
		{kind: IndexDocDerived, name: turn, version: epoch | 2, words: ""},
		{kind: IndexDocDerived, name: other, version: 4, words: ""},
		{kind: IndexDocFile, name: note, version: 3, words: ""},
	} {
		documents, held, err := text.SearchDocuments(t.Context(), &SearchTextRequest{RepoId: world.repo, RefId: world.ref, Kind: test.kind, Name: []byte(test.name), Version: test.version})
		wanted := test.words != "" || test.name == card
		if err != nil || held != wanted || held != (len(documents) == 1) {
			t.Fatalf("%s at %d: %d documents, held %t, %v", test.name, test.version, len(documents), held, err)
		}
		if test.words != "" && string(documents[0].Fields[indexFieldBody]) != test.words {
			t.Errorf("%s at %d reads %q", test.name, test.version, documents[0].Fields[indexFieldBody])
		}
	}
	if _, held, err := text.SearchDocuments(t.Context(), &SearchTextRequest{RepoId: evsTestId("other repo"), RefId: world.ref, Kind: IndexDocRecord, Name: []byte(note), Version: 3}); held || err != nil {
		t.Fatalf("another repo's hit: %t, %v", held, err)
	}
	unread := &memberRecordText{source: world.source, repo: world.repo, ref: world.ref}
	if err := unread.holdWithLock(nil); err != nil {
		t.Fatal(err)
	}
	if _, held, err := unread.SearchDocuments(context.Background(), &SearchTextRequest{RepoId: world.repo, RefId: world.ref, Kind: IndexDocRecord, Name: []byte(note), Version: 3}); held || err != nil {
		t.Fatalf("a hit of a stream this device has not read: %t, %v", held, err)
	}
}

// One index serves every stream of its log: a stream is covered by its own writer's row or by a horizon, never by what
// another writer says of it, nor by a file this device does not hold.
func TestMemberSearchReadsWhatAnIndexCoversOfAStream(t *testing.T) {
	writer, other := evsTestId("writer"), evsTestId("other writer")
	ref := &SearchScopeRef{RefId: evsTestId("stream"), Name: string(RecordStreamRefName(writer)), Companion: true}
	paths := indexNewPaths(true, 1)
	file := func(signer Id, state SearchManifestFileState, rows ...*SearchManifestFileCoverage) *SearchManifestFile {
		t.Helper()
		path, err := paths.slot(20300, signer, 0)
		if err != nil {
			t.Fatal(err)
		}
		return &SearchManifestFile{Path: path, State: state, Coverage: rows}
	}
	row := func(refId Id, version uint64, horizon bool) *SearchManifestFileCoverage {
		return &SearchManifestFileCoverage{RefId: refId, Version: version, Horizon: horizon}
	}
	files := []*SearchManifestFile{}
	for _, step := range []struct {
		what string
		file *SearchManifestFile
		want uint64
	}{
		{what: "another stream's row", file: file(writer, SearchManifestHeld, row(evsTestId("another stream"), 9, false)), want: 0},
		{what: "another writer's word", file: file(other, SearchManifestHeld, row(ref.RefId, 9, false)), want: 0},
		{what: "a file not held", file: file(writer, SearchManifestBad, row(ref.RefId, 9, false)), want: 0},
		{what: "the writer's row", file: file(writer, SearchManifestHeld, row(ref.RefId, 4, false)), want: 4},
		{what: "another writer's horizon", file: file(other, SearchManifestHeld, row(ref.RefId, 6, true)), want: 6},
	} {
		files = append(files, step.file)
		if through := memberStreamIndexedThrough(&SearchManifest{Files: files}, ref); through != step.want {
			t.Fatalf("with %s the index covers %d, want %d", step.what, through, step.want)
		}
	}
}

// A vault's index row names a turn by its run and its node, beside that run's id; a team record holds none.
func TestMemberSearchReadsAVaultsTurns(t *testing.T) {
	runId := evsTestId("run")
	name := string(indexTurnName(runId, evsTestId("node")))
	accepts := func(kind protocol.RepoKind, locator string, run string) bool {
		row := &indexRow{docKind: IndexDocDerived, locator: locator}
		row.fields[indexFieldFirstRegistered] = "turn"
		row.fields[indexFieldFirstRegistered+4] = run
		return memberSearchIndexRow(&SearchScopeRepo{Kind: kind}, row)
	}
	run := string(indexRunCardName(runId))[len(indexRunCardPrefix):]
	if !accepts(protocol.RepoKind_REPO_KIND_VAULT, name, run) {
		t.Error("a vault's turn is not searchable")
	}
	for _, refused := range []struct {
		kind    protocol.RepoKind
		locator string
		run     string
	}{
		{kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD, locator: name, run: run},
		{kind: protocol.RepoKind_REPO_KIND_VAULT, locator: name, run: ""},
		{kind: protocol.RepoKind_REPO_KIND_VAULT, locator: "turn/" + run, run: run},
		{kind: protocol.RepoKind_REPO_KIND_VAULT, locator: "run/" + run, run: run},
	} {
		if accepts(refused.kind, refused.locator, refused.run) {
			t.Errorf("a turn named %q in a repo of kind %d is searchable", refused.locator, refused.kind)
		}
	}
}
