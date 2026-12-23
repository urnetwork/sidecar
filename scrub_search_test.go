//go:build !sidecar_http && !ios_extension && !js

// Synthetic signed-reader fixtures. No network, enrollment or file updates.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The reader's sidecar owns this one vault. Its author can revoke consent
// at any point in a search independently of a new index or record revision.
func testScrubSearchWorld(t *testing.T, store *testRedactionListStore) (*testMemberView, *testScrubRecordAuth) {
	t.Helper()
	world := newTestMemberView(t)
	writer := world.source.record.writer
	auth := &testScrubRecordAuth{fuzzRecordAuth: &fuzzRecordAuth{writerId: writer.sidecarId, logId: world.repo}, memberId: NewId(), consent: true}
	writer.authFunc = func() RecordAuthView { return auth }
	world.source.host.running.records.redactions = newTestRedactionList(t, store, 55)
	return world, auth
}

// Once a history decision applies, both the cached candidate and the
// requester's remote claim expire. Only the new held projection survives.
func TestScrubSearchHistory(t *testing.T) {
	store := &testRedactionListStore{}
	world, auth := testScrubSearchWorld(t, store)
	source := world.source
	running := source.host.running
	vault := protocol.RepoKind_REPO_KIND_VAULT
	repo := &SearchScopeRepo{RepoId: world.repo, Kind: vault}
	row := &indexRow{refId: world.ref.Bytes(), locator: world.path}
	row.fields[indexFieldFirstRegistered] = RecordKindNote.String()
	hit := SearchHit{Repo: world.repo, Ref: world.ref, Signer: world.writer, Version: 1, Time: world.now, Path: world.path, DocKind: int(IndexDocRecord)}
	persisted, standing := source.recordIndexRows(t.Context(), repo)
	remote, current := source.remoteRecordRows(t.Context(), world.repo, vault)
	scan := func() *SearchScanView {
		t.Helper()
		view, err := source.recordScan(t.Context(), world.repo, world.ref, vault, world.key)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	before := scan()
	if before == nil || !before.valid() || persisted == nil || !standing() || !persisted(row) || remote == nil || !current() || !remote(hit, world.now) {
		t.Fatal("the clean control failed to open")
	}
	if _, err := running.historyList().Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	if standing() || persisted(row) || current() || remote(hit, world.now) || before.valid() {
		t.Fatal("a stale posting survived the decision")
	}
	if _, err := world.scanned(t.Context(), before); !errors.Is(err, ErrSearchCursorExpired) {
		t.Fatalf("old cursor returned %v", err)
	}
	check := func() {
		t.Helper()
		if rows, valid := source.recordIndexRows(t.Context(), repo); rows != nil || valid != nil {
			t.Fatal("reopened a stale persisted index")
		}
		if rows, valid := source.remoteRecordRows(t.Context(), world.repo, vault); rows != nil || valid != nil {
			t.Fatal("accepted a stale remote index")
		}
		view := scan()
		if view == nil || !view.valid() {
			t.Fatal("missing held view")
		}
		found := false
		err := view.Source.SearchScan(t.Context(), 0, func(_ uint64, doc *SearchScanDocument) (bool, error) {
			if doc != nil {
				found = true
				body := doc.Documents[0].Fields[indexFieldBody]
				if bytes.Contains(body, []byte("orchard")) || !bytes.Contains(body, []byte("note")) {
					t.Fatalf("the held note was not projected: %q", body)
				}
			}
			return true, nil
		})
		if !found || err != nil {
			t.Fatalf("held scan %v, %v", found, err)
		}
	}
	check()
	first := scan()
	running.records.redactions = newTestRedactionList(t, store, 56)
	if first.valid() {
		t.Fatal("the open view followed a changed list")
	}
	check()
	if !bytes.Contains(world.log.ordered[0].Body, []byte("orchard")) {
		t.Fatal("changed the original signed opening")
	}
	if view := running.historyView(source.record, NewId(), vault); view == nil || !view.unavailable {
		t.Fatal("an unknown owner bypassed history protection")
	}
	if running.historyView(source.record, world.repo, protocol.RepoKind_REPO_KIND_GENERAL) != nil {
		t.Fatal("an unrelated repo acquired the vault's policy")
	}
	active := scan()
	auth.consent = false
	if active.valid() || scan() != nil {
		t.Fatal("lost grant did not expire the scan")
	}
	auth.consent = true
	writer := source.record.writer
	original := writer.authFunc
	writer.authFunc = func() RecordAuthView { return RecordAuthUnavailable{} }
	if scan() != nil {
		t.Fatal("missing membership reopened a private scan")
	}
	if rows, valid := source.remoteRecordRows(t.Context(), world.repo, vault); rows != nil || valid != nil {
		t.Fatal("missing membership reopened remote candidates")
	}
	writer.authFunc = original
	world.log.complete = false
	if scan() != nil {
		t.Fatal("opened an incomplete vault")
	}
	world.log.complete = true
	running.records.redactions = newTestRedactionList(t, &testRedactionListStore{fail: ErrSidecarStoreLocked}, 57)
	if scan() != nil {
		t.Fatal("read through a locked list")
	}
	if rows, _ := source.recordIndexRows(t.Context(), repo); rows != nil {
		t.Fatal("fell back to stale postings on a locked list")
	}
}

// A written name, a differently resolved path and an unrelated file in
// one turn. A marker before the survivor changes its UTF-8 byte offset.
func TestScrubFileHistory(t *testing.T) {
	world, _ := testScrubSearchWorld(t, &testRedactionListStore{})
	running := world.source.host.running
	if _, err := running.historyList().Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	view := running.historyView(world.source.record, world.repo, protocol.RepoKind_REPO_KIND_VAULT)
	run, repo, ref := NewId(), NewId(), NewId()
	text := "review orchard.md then seed.md then blue.md"
	link := func(written, path string) *protocol.FileLink {
		return &protocol.FileLink{Kind: 1, Who: 1, Where: 1, RepoId: repo.Bytes(), RefId: ref.Bytes(), FileId: NewId().Bytes(), Written: written, Path: path, Start: uint64(bytes.Index([]byte(text), []byte(written))), Length: uint32(len(written))}
	}
	item := []byte(`{"role":"user","content":"review orch\u0061rd.md then seed.md then blue.md"}`)
	links := []*protocol.FileLink{link("orchard.md", "red.md"), link("seed.md", "orchard/seed.md"), link("blue.md", "blue.md")}
	test := func(kind RecordKind, body proto.Message) {
		t.Helper()
		original := testScrubEncode(t, body)
		projected, err := view.body(kind, original)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(projected, []byte("orchard")) || bytes.Contains(projected, links[0].FileId) || bytes.Contains(projected, links[1].FileId) || !bytes.Contains(projected, links[2].FileId) || !bytes.Equal(original, testScrubEncode(t, body)) {
			t.Fatal("incorrect projected link identities or mutated source")
		}
		entry := &indexRecordEntry{entryId: NewId(), header: &protocol.RecordHeader{RunId: run.Bytes(), Kind: uint32(kind), TimeMillis: 1000}, body: projected, version: 1}
		args := &indexRunCardArgs{logKind: protocol.RepoKind_REPO_KIND_VAULT, runId: run, entries: []*indexRecordEntry{entry}, erasedAtEpoch: func(*indexRecordEntry) bool { return false }, settings: DefaultIndexRecordSettings(), format: DefaultIndexFormatSettings()}
		turns := indexFileTurns(args)
		if len(turns) != 1 || len(turns[0].links) != 1 || turns[0].links[0].Path != "blue.md" {
			t.Fatalf("lost the surviving %s link", kind)
		}
		if kind != RecordKindToolCall {
			visible := []byte(turns[0].user)
			link := turns[0].links[0]
			if link.Start != uint64(bytes.Index(visible, []byte("blue.md"))) || !bytes.Contains(visible, []byte("[REDACTED:")) {
				t.Fatal("a surviving link lost its visible span")
			}
		}
		card, _, err := searchRunCardOf(args)
		if err != nil || card == nil {
			t.Fatalf("no %s card: %v", kind, err)
		}
		docs, err := indexTurnDocuments(args, card)
		if err != nil || len(docs) != 1 {
			t.Fatalf("no %s turn: %v", kind, err)
		}
		for _, field := range docs[0].Fields {
			if bytes.Contains(field, []byte("orchard")) {
				t.Fatal("a turn retained the redacted value")
			}
		}
		if !bytes.Contains(docs[0].Fields[indexFieldFirstRegistered+6], []byte("blue.md")) {
			t.Fatal("missing remaining path in the turn document")
		}
	}
	test(RecordKindTranscript, &protocol.TranscriptBody{FirstLine: 1, LineCount: 1, Lines: append(bytes.Clone(item), '\n'), Links: links})
	test(RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Item: item, Links: links})
	for _, link := range links {
		link.Start, link.Length = 0, 0
	}
	test(RecordKindToolCall, &protocol.ToolCallBody{ToolName: "read", Paths: []string{"orchard.md", "seed.md", "blue.md"}, Links: links})
	onlyResult := &protocol.ToolCallBody{ToolName: "read", Output: []byte("orchard")}
	encoded, err := view.body(RecordKindToolCall, testScrubEncode(t, onlyResult))
	if err != nil || bytes.Contains(encoded, onlyResult.Output) {
		t.Fatal("an unlinked tool result escaped")
	}
}

// The linked path can occur only in the sealed history. The owner sees
// a repository warning only for a readable current, independently resolved URL.
func TestScrubFileWarnings(t *testing.T) {
	list := newTestRedactionList(t, nil, 58)
	protected := []byte("orchard")
	owner := NewId()
	link := &protocol.FileLink{Where: 1, Kind: 1, Who: 1, RepoId: owner.Bytes(), FileId: NewId().Bytes(), RefId: NewId().Bytes(), Written: "safe", Path: "orchard/safe"}
	preview := &RedactionPreview{}
	entry := &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindToolCall)}}, Body: testScrubEncode(t, &protocol.ToolCallBody{ToolName: "read", Links: []*protocol.FileLink{link}})}
	err := preview.scanHistory(t.Context(), protected, list.Settings(), func(context.Context, int, int) ([]*RecordReadEntry, int, error) {
		return []*RecordReadEntry{entry}, 1, nil
	}, nil)
	if err != nil || len(preview.fileNames) != 1 || !preview.fileNames[owner] || preview.PlaceCount != 1 {
		t.Fatalf("file preview %v", err)
	}
	remote := (&GitRemoteUrl{Network: "acme", RepoId: owner}).String()
	warn := func(name string, read bool) []string {
		preview.FileRepositories = nil
		preview.fileWarnings(protected, list, map[Id]EvsRepoRemote{owner: {Url: name}}, func(repo Id) bool { return read && repo == owner })
		return preview.FileRepositories
	}
	if names := warn(remote, true); len(names) != 1 || names[0] != remote {
		t.Fatal("missing repository warning")
	}
	for _, url := range []string{remote + "/safe", (&GitRemoteUrl{Network: "orchard", RepoId: owner}).String(), (&GitRemoteUrl{Network: "acme", RepoId: NewId()}).String()} {
		if len(warn(url, true)) != 0 {
			t.Fatal("revealed protected or unverified label")
		}
	}
	if len(warn(remote, false)) != 0 {
		t.Fatal("named a revoked repo")
	}
}

// A file's own name warns though no history ever linked it, where the person may read it. A repo that does not answer
// is left out.
func TestScrubFileNamesWarnUnlinked(t *testing.T) {
	list := newTestRedactionList(t, nil, 58)
	linked, named, hidden, index, away := NewId(), NewId(), NewId(), NewId(), NewId()
	repo := func(id Id, names ...string) *FileFindRepo {
		return &FileFindRepo{Remote: EvsRepoRemote{Url: (&GitRemoteUrl{Network: "acme", RepoId: id}).String()}, Allow: func(name string) bool { return id != hidden || name == "" },
			Names: func(context.Context, []byte, bool) (*FileNames, error) {
				if id == away {
					return nil, ErrEvsNoConfig
				}
				files := []*FileName{}
				for _, name := range names {
					files = append(files, &FileName{Path: name, Kind: "file"})
				}
				return &FileNames{RepoId: id, Files: files}, nil
			}}
	}
	preview := &RedactionPreview{fileNames: map[Id]bool{linked: true}}
	preview.scanFileNames(t.Context(), []byte("orchard-7f3a9c"), list.Settings(), []*FileFindRepo{
		repo(named, "notes.md", "keys/orchard-7f3a9c.txt"), repo(hidden, "orchard-7f3a9c.txt"), repo(index, ".ur-index/orchard-7f3a9c"), repo(away), repo(NewId(), "orchard.txt"),
	})
	if len(preview.fileNames) != 2 || !preview.fileNames[linked] || !preview.fileNames[named] {
		t.Fatalf("the preview warns of %v", preview.fileNames)
	}
}

// Even a valid outer signature cannot reintroduce an old file identity,
// an original hash or a substituted root in the replacement.
func TestScrubRootReplacement(t *testing.T) {
	vault := NewId()
	list := newTestRedactionList(t, nil, 59)
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	link := func(name string, start uint64) *protocol.FileLink {
		return &protocol.FileLink{Where: 1, Kind: 1, Who: 1, Start: start, Length: uint32(len(name)), RepoId: NewId().Bytes(), FileId: NewId().Bytes(), RefId: NewId().Bytes(), Written: name, Path: name}
	}
	original := &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Type: 1, Item: []byte(`{"content":"orchard.md blue.md","role":"user"}`), Links: []*protocol.FileLink{link("orchard.md", 0), link("blue.md", 11)}}
	item := sessionItemSha256(original.Item)
	chain := sessionChainSha256(nil, item[:])
	original.ItemSha256, original.ChainSha256 = item[:], chain[:]
	prior, ref := testScrubPrior(t, vault, RecordKindSessionEntry, original)
	check := &scrubRecordCheck{vault: vault, previous: prior, history: scrubHistory{RedactionList: list}, replacementSource: RecordSourceApprover}
	next := &protocol.RecordHeader{Source: uint32(RecordSourceApprover), EntryId: NewId().Bytes()}
	projected := proto.Clone(original).(*protocol.SessionEntryBody)
	if check.history.rewriteNode(projected) != nil || SessionNodeCheck(projected, nil) != nil ||
		bytes.Equal(projected.ItemSha256, original.ItemSha256) || bytes.Equal(projected.ChainSha256, original.ChainSha256) ||
		len(projected.Links) != 1 || bytes.Contains(projected.Item, []byte("orchard")) {
		t.Fatal("root rewrite is not self-consistent")
	}
	words := fileVisibleWords(projected.Item)
	if len(words) != 1 {
		t.Fatal("missing root message")
	}
	surviving := proto.Clone(original.Links[1]).(*protocol.FileLink)
	surviving.Start = uint64(bytes.Index([]byte(words[0].text), []byte("blue.md")))
	if !proto.Equal(projected.Links[0], surviving) || surviving.Start == original.Links[1].Start {
		t.Fatal("unrelated link lost its original identity or new position")
	}
	row := &protocol.RedactedBody{Original: ref, OriginalKind: uint32(RecordKindSessionEntry), Body: testScrubEncode(t, projected), ErasureId: NewId().Bytes()}
	if !check.validReplacement(row, next) {
		t.Fatal("refused a verified detached root")
	}
	for _, change := range []func(*protocol.SessionEntryBody){
		func(node *protocol.SessionEntryBody) { node.NodeId = NewId().Bytes() },
		func(node *protocol.SessionEntryBody) { node.ParentNodeId = NewId().Bytes() },
		func(node *protocol.SessionEntryBody) { node.Links = original.Links },
		func(node *protocol.SessionEntryBody) { node.Links[0].Start = original.Links[1].Start },
		func(node *protocol.SessionEntryBody) { node.ItemSha256 = original.ItemSha256 },
		func(node *protocol.SessionEntryBody) { node.ChainSha256 = original.ChainSha256 },
	} {
		damaged := proto.Clone(projected).(*protocol.SessionEntryBody)
		change(damaged)
		row.Body = testScrubEncode(t, damaged)
		if check.validReplacement(row, next) {
			t.Fatal("accepted a substituted node")
		}
	}
}

// A signed share can precede the reader's first vault. Its expiry still
// closes the view, and a second vault of the same owner stays private.
func TestScrubSearchSharedVaultBeforePersonalVault(t *testing.T) {
	net := newTestConfigNet(t)
	_, publisher := net.consentedMember("publisher")
	kind := protocol.RepoKind_REPO_KIND_VAULT
	create := func(device testConfigDevice, name string) Id {
		t.Helper()
		id := testConfigId(name)
		net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: id.Bytes(), Kind: kind,
		})
		return id
	}
	shared := create(publisher, "shared")
	running := &Sidecar{}
	record := &SidecarRecord{writer: &recordWriter{sidecarId: net.owner.sidecarId}}
	view := func(repo Id, at int64) *memberHistoryView {
		auth := newConfigRecordAuth(net.log.State(), time.UnixMilli(at))
		record.writer.authFunc = func() RecordAuthView { return auth }
		return running.historyView(record, repo, kind)
	}
	if before := view(shared, net.timeMs); before == nil || !before.unavailable {
		t.Fatal("a foreign vault was available before the grant")
	}
	expires := net.timeMs + testConfigHourMs
	net.mustPost(publisher, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{
		Header: net.header(), RepoId: shared.Bytes(), Subject: net.owner.sidecarId.Bytes(), Expires: expires,
	})
	if _, found := newConfigRecordAuth(net.log.State(), time.UnixMilli(net.timeMs)).Vault(net.ownerMemberId); found {
		t.Fatal("the reader already had a personal vault")
	}
	if view(shared, expires-1) != nil {
		t.Error("the reader's missing personal history blocked a verified share")
	}
	if after := view(shared, expires); after == nil || !after.unavailable {
		t.Error("an expired share remained available")
	}
	first := create(net.owner, "first personal vault")
	second := create(net.owner, "second personal vault")
	if view(shared, net.timeMs) != nil {
		t.Error("creating a personal vault blocked another member's share")
	}
	for _, id := range []Id{first, second} {
		if personal := view(id, net.timeMs); personal == nil || !personal.unavailable {
			t.Error("a personal vault escaped a missing history list")
		}
	}
}

// A preview names the repos whose files' names hold the value, which are general repos: the record's own view of the
// policy answers for record logs, and said that nobody reads them.
func TestScrubPreviewAsksThePolicyOfAFileRepo(t *testing.T) {
	net := newTestConfigNet(t)
	expires := net.timeMs + testConfigHourMs
	repoId, reader := net.repoWithReader("scrub preview files", expires)
	_, stranger := net.consentedMember("stranger")
	vaultId := testConfigId("scrub preview vault")
	net.mustPost(stranger, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	at := func(ms int64) RecordAuthView { return newConfigRecordAuth(net.log.State(), time.UnixMilli(ms)) }
	if now := at(net.timeMs); !scrubReadsFiles(now, repoId, reader.sidecarId) || now.Reads(repoId, reader.sidecarId) {
		t.Error("the reader of a repo is not warned of its files' names")
	}
	if scrubReadsFiles(at(net.timeMs), repoId, stranger.sidecarId) || scrubReadsFiles(at(expires), repoId, reader.sidecarId) ||
		scrubReadsFiles(at(net.timeMs), vaultId, stranger.sidecarId) || scrubReadsFiles(RecordAuthUnavailable{}, repoId, reader.sidecarId) {
		t.Error("a preview would name a repo its person can't read, or a vault")
	}
}
