//go:build !ios_extension && !sidecar_http && !js

// The member's native and gateway session text over signed fixture streams, with local read and budget witnesses.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Creates a query view over this test's verified record. With no settings of its own a search has a minute: a loaded
// machine passes the usual half second, which these tests do not ask about.
func testSessionSearchStorage(t *testing.T, record *sidecar.SidecarRecord, settings *sidecar.SessionSettings) *sidecar.SessionStorage {
	t.Helper()
	return testSessionSearchStorageOf(t, record, settings, nil)
}

// Of a harness read as a search begins.
func testSessionSearchStorageOf(t *testing.T, record *sidecar.SidecarRecord, settings *sidecar.SessionSettings, harness func() *sidecar.Harness) *sidecar.SessionStorage {
	t.Helper()
	if settings == nil {
		settings = sidecar.DefaultSessionSettings()
		settings.SearchTimeout = time.Minute
	}
	storage, err := sidecar.NewSessionStorage(&sidecar.SessionStorageArgs{Record: record, Settings: settings, Harness: harness})
	if err != nil {
		t.Fatal(err)
	}
	return storage
}

// Opens chosen runs so their bodies become held before search.
func testSessionSearchOpen(t *testing.T, reader *sidecar.SessionReader, vault sidecar.Id, runs ...*testSessionRecorder) {
	t.Helper()
	for _, run := range runs {
		if _, err := reader.Open(t.Context(), vault, run.run.RunId); err != nil {
			t.Fatal(err)
		}
	}
}

// Prompt, answer and summary terms match held conversation text in recency order.
func TestSessionSearchMatchesHeldPromptsAnswersAndSummariesNewestFirst(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	older, _ := testSessionContinueSource(t, world, "Café kickoff", "first draft")
	world.world.clock.Advance(time.Second)
	newer, tip := testSessionContinueSource(t, world, "Cafe review", "approved design")
	newer.journal(sidecar.NewHarnessPiCompactionEntry(sidecar.NewHarnessPiEntryId(), tip, newer.now(), "verified briefing", tip, 42), "", nil)
	other, _ := testSessionContinueSource(t, world, "different text", "unrelated output")
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	record := world.world.device(true).open()
	testSessionSearchOpen(t, record.SessionReader(), world.world.vaultId, newer, older, other)
	storage := testSessionSearchStorage(t, record, nil)
	for _, tt := range []struct {
		query string
		want  []sidecar.Id
	}{
		{query: "CAFE", want: []sidecar.Id{newer.run.RunId, older.run.RunId}},
		{query: `"approved design"`, want: []sidecar.Id{newer.run.RunId}},
		{query: "briefing", want: []sidecar.Id{newer.run.RunId}},
		{query: "launch"}, // The fixed system message is outside the conversation search.
		{query: "absent"},
	} {
		result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: tt.query,
			SessionSizesFilter: sidecar.SessionSizesFilter{BySize: true}})
		if err != nil || result.Incomplete != nil {
			t.Fatalf("local search for %q: %+v, %v", tt.query, result, err)
		}
		found := make([]sidecar.Id, 0, len(result.Runs))
		for _, run := range result.Runs {
			found = append(found, run.RunId)
		}
		if !slices.Equal(found, tt.want) {
			t.Fatalf("runs for %q: %v, want %v", tt.query, found, tt.want)
		}
	}
	result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "verified briefing",
		SessionSizesFilter: sidecar.SessionSizesFilter{RunId: &newer.run.RunId, Tree: true}})
	if err != nil || len(result.Runs) != 1 || len(result.Tree) == 0 {
		t.Fatalf("local tree: %+v, %v", result, err)
	}
	raw, err := json.Marshal(result)
	if err != nil || strings.Contains(string(raw), "verified briefing") || strings.Contains(string(raw), "approved design") {
		t.Fatalf("a search reply exposed session text: %s, %v", raw, err)
	}
}

// Counts the normal sync and deferred-body entry points while the app searches held data.
type testSessionSearchStreams struct {
	sidecar.RecordStreams
	reads atomic.Int64
}

// Counts a stream-listing read.
func (self *testSessionSearchStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	self.reads.Add(1)
	return self.RecordStreams.Streams(ctx, repoId)
}

// Counts a deferred body read.
func (self *testSessionSearchStreams) ReadBody(ctx context.Context, repoId, writerId sidecar.Id, version uint64, path string) (*sidecar.Blob, error) {
	self.reads.Add(1)
	return self.RecordStreams.ReadBody(ctx, repoId, writerId, version, path)
}

// An unopened run is reported by id without touching its stream or body.
func TestSessionSearchNamesUnheldRunsWithoutReadingStreams(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	held, _ := testSessionContinueSource(t, world, "local reply", "local text")
	unheld, _ := testSessionContinueSource(t, world, strings.Repeat("retained phrase ", 1500), "unfetched text")
	phone := world.world.device(true)
	streams := &testSessionSearchStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams
	record := phone.cold()

	storage := testSessionSearchStorage(t, record, nil)
	query := &sidecar.SessionSearchFilter{Query: "retained phrase", SessionSizesFilter: sidecar.SessionSizesFilter{RunId: &unheld.run.RunId, Tree: true}}
	before := streams.reads.Load()
	fresh, err := storage.Search(t.Context(), query)
	if err != nil || fresh.Incomplete == nil || !fresh.Incomplete.HistoryUnavailable || streams.reads.Load() != before {
		t.Fatalf("search before any sync: %+v, %v", fresh, err)
	}

	testSessionSearchOpen(t, record.SessionReader(), world.world.vaultId, held)
	before = streams.reads.Load()
	result, err := storage.Search(t.Context(), query)
	if err != nil || len(result.Runs) != 0 || result.Incomplete == nil || len(result.Tree) != 0 ||
		!slices.Equal(result.Incomplete.NotSearched, []sidecar.Id{unheld.run.RunId}) || streams.reads.Load() != before {
		t.Fatalf("unheld run: %+v, %v, %d stream reads", result, err, streams.reads.Load()-before)
	}

	testSessionSearchOpen(t, record.SessionReader(), world.world.vaultId, unheld)
	before = streams.reads.Load()
	result, err = storage.Search(t.Context(), query)
	if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != unheld.run.RunId ||
		result.Incomplete != nil || streams.reads.Load() != before {
		t.Fatalf("held part: %+v, incomplete %+v, %v, %d stream reads", result, result.Incomplete, err, streams.reads.Load()-before)
	}
}

// A person who searches finds a session that this device never opened, on a device that has read nothing yet. The text is
// read once, and a text past what a search may hold stays named as not searched.
func TestSessionSearchForAPersonReadsTheTextItLacks(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	first, _ := testSessionContinueSource(t, world, strings.Repeat("velvet otter ", 1500), "I will remember.")
	world.world.clock.Advance(time.Second)
	second, _ := testSessionContinueSource(t, world, "Does it rain?", "It stays dry.")
	phone := world.world.device(true)
	streams := &testSessionSearchStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams

	storage := testSessionSearchStorage(t, phone.cold(), nil)
	for query, run := range map[string]*testSessionRecorder{"velvet otter": first, "stays dry": second} {
		result, err := sidecar.SessionSearchForPersonForTest(t.Context(), storage, &sidecar.SessionSearchFilter{Query: query})
		if err != nil || result.Incomplete != nil || len(result.Runs) != 1 || result.Runs[0].RunId != run.run.RunId {
			t.Fatalf("%q found %+v, incomplete %+v, %v", query, result, result.Incomplete, err)
		}
	}
	before := streams.reads.Load()
	if _, err := sidecar.SessionSearchForPersonForTest(t.Context(), storage, &sidecar.SessionSearchFilter{Query: "otter"}); err != nil || streams.reads.Load() != before {
		t.Fatalf("a search of held text read the streams %d times: %v", streams.reads.Load()-before, err)
	}

	small := sidecar.DefaultSessionSettings()
	small.SearchTimeout = time.Minute
	small.SearchBodyByteCount = 16 * 1024
	result, err := sidecar.SessionSearchForPersonForTest(t.Context(), testSessionSearchStorage(t, phone.cold(), small), &sidecar.SessionSearchFilter{Query: "otter"})
	if err != nil || len(result.Runs) != 0 || result.Incomplete == nil || !slices.Contains(slices.Concat(result.Incomplete.NotSearched, result.Incomplete.PartiallySearched), first.run.RunId) {
		t.Fatalf("a text past the bound: %+v, incomplete %+v, %v", result, result.Incomplete, err)
	}
}

// Each scan budget returns an explicit partial outcome.
func TestSessionSearchRunTimeAndByteBoundsReportStoppedEarly(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	older, _ := testSessionContinueSource(t, world, "older prompt", "older answer")
	world.world.clock.Advance(time.Second)
	newer, _ := testSessionContinueSource(t, world, "newer prompt", "newer answer")
	record := world.world.device(true).open()
	testSessionSearchOpen(t, record.SessionReader(), world.world.vaultId, older, newer)
	for _, tt := range []struct {
		name string
		tune func(*sidecar.SessionSettings)
		want int
	}{
		{name: "run count", tune: func(settings *sidecar.SessionSettings) { settings.SearchRunCount = 1 }, want: 1},
		{name: "time", tune: func(settings *sidecar.SessionSettings) { settings.SearchTimeout = time.Nanosecond }},
		{name: "held bytes", tune: func(settings *sidecar.SessionSettings) { settings.SearchBodyByteCount = 1 }},
	} {
		settings := sidecar.DefaultSessionSettings()
		tt.tune(settings)
		storage := testSessionSearchStorageOf(t, record, settings, func() *sidecar.Harness {
			if settings.SearchTimeout == time.Nanosecond {
				// Windows' clock stands still for milliseconds, and a whole search passes in less
				time.Sleep(30 * time.Millisecond)
			}
			return nil
		})
		result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "answer"})
		if err != nil || len(result.Runs) != tt.want || result.Incomplete == nil || !result.Incomplete.StoppedEarly {
			t.Fatalf("search with a %s bound: %+v, %v", tt.name, result, err)
		}
		if tt.want != 0 && result.Runs[0].RunId != newer.run.RunId {
			t.Fatal("the run budget did not start with the newest run")
		}
	}
	settings := sidecar.DefaultSessionSettings()
	settings.SearchQueryRuneCount = 3
	storage := testSessionSearchStorage(t, record, settings)
	if _, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "éééé"}); err == nil || strings.Contains(err.Error(), "éééé") {
		t.Fatalf("query validation leaked or accepted oversized text: %v", err)
	}
}

// A stale cached vault cannot be searched after its device has lost the member binding.
func TestSessionSearchRequiresTheCurrentMemberVault(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run, _ := testSessionContinueSource(t, world, "member prompt", "member answer")
	phone := world.world.device(true)
	record := phone.open()
	testSessionSearchOpen(t, record.SessionReader(), world.world.vaultId, run)
	storage := testSessionSearchStorage(t, record, nil)
	query := &sidecar.SessionSearchFilter{Query: "member answer"}
	result, err := storage.Search(t.Context(), query)
	if err != nil || len(result.Runs) != 1 {
		t.Fatalf("the member search failed: %+v, %v", result, err)
	}

	delete(world.world.fixture.Members, phone.sidecarId)
	world.world.fixture.Sponsors[phone.sidecarId] = world.world.memberId
	world.world.publish()
	if result, err := storage.Search(t.Context(), query); result != nil || err == nil {
		t.Fatalf("a sponsored device gained the member's search: %+v, %v", result, err)
	}
	delete(world.world.fixture.Sponsors, phone.sidecarId)
	world.world.fixture.Members[phone.sidecarId] = sidecar.NewId()
	world.world.publish()
	if result, err := storage.Search(t.Context(), query); result != nil || err == nil {
		t.Fatalf("another member read the cached vault: %+v, %v", result, err)
	}
}

// A signed searchable-age rule can exclude text this device still holds.
func TestSessionSearchRespectsSearchableAgeOfHeldText(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	older, _ := testSessionContinueSource(t, world, "lookup prompt", "older reply")
	world.world.clock.Advance(48 * time.Hour)
	newer, _ := testSessionContinueSource(t, world, "lookup prompt", "recent reply")
	vault := world.world.vaultId
	if _, err := world.record.Retention().Set(t.Context(), &sidecar.RecordRetentionSetArgs{LogId: vault,
		Class: sidecar.RecordClassCapture, SearchableDays: 1, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	record := world.world.device(true).open()
	testSessionSearchOpen(t, record.SessionReader(), vault, older, newer)
	storage := testSessionSearchStorage(t, record, nil)
	result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "lookup"})
	if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != newer.run.RunId {
		t.Fatalf("searchable age: %+v, %v", result, err)
	}
}

// A log being synced cannot be treated as a complete snapshot.
func TestSessionSearchDoesNotPublishWhileVaultSyncs(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run, _ := testSessionContinueSource(t, world, "lookup prompt", "held reply")
	phone := world.world.device(true)
	streams := newTestRecordHeldStreams(phone.tap.RecordStreams)
	phone.tap.RecordStreams = streams
	record := phone.cold()
	vault := world.world.vaultId
	testSessionSearchOpen(t, record.SessionReader(), vault, run)

	testSessionContinueSource(t, world, "new prompt", "new reply")
	streams.hold(testRecordHoldStream)
	synced := make(chan error, 1)
	go func() {
		synced <- record.Reader().Sync(t.Context(), vault)
	}()
	defer func() {
		streams.releaseHeld()
		if err := <-synced; err != nil {
			t.Error(err)
		}
	}()

	select {
	case <-streams.entered:
	case <-time.After(sidecartest.Scaled(5 * time.Second)):
		t.Fatalf("the record did not begin reading the new push")
	}
	storage := testSessionSearchStorage(t, record, nil)
	result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "lookup"})
	if err != nil || len(result.Runs) != 0 || result.Incomplete == nil || !result.Incomplete.HistoryUnavailable {
		t.Fatalf("search during sync: %+v, %v", result, err)
	}
}

// Recorded gateway input and output are searchable as conversation text.
func TestSessionSearchMatchesHeldGatewayMessages(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	for _, node := range []*sidecar.SessionNode{
		{Key: "prompt", Item: []byte(`{"type":"message","role":"user","content":[{"type":"input_text","text":"gateway prompt"}]}`)},
		{Key: "answer", ParentKey: "prompt", Item: []byte(`{"role":"assistant","block":{"type":"text","text":"gateway answer"}}`)},
		{Key: "reasoning", ParentKey: "answer", Item: []byte(`{"type":"reasoning","summary":[{"type":"summary_text","text":"private reasoning"}]}`)},
		{Key: "chat-tools", ParentKey: "reasoning", Item: []byte(`{"role":"assistant","tool_calls":[{"id":"synthetic-call","type":"function","function":{"name":"lookup","arguments":"{\"probe\":\"private tool arguments\"}"}}]}`)},
		{Key: "chat-reasoning", ParentKey: "chat-tools", Item: []byte(`{"role":"assistant","reasoning_content":"private chat reasoning"}`)},
		{Key: "image", ParentKey: "chat-reasoning", Item: []byte(`{"role":"user","block":{"type":"image","source":{"type":"base64","media_type":"image/png","data":"c3ludGhldGlj"}}}`)},
		{Key: "refusal", ParentKey: "image", Item: []byte(`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"cannot answer the synthetic request"}]}`)},
		{Key: "system", ParentKey: "refusal", Item: []byte(`{"role":"system","block":{"type":"text","text":"private system prompt"}}`)},
		{Key: "developer", ParentKey: "system", Item: []byte(`{"type":"message","role":"developer","content":"private developer prompt"}`)},
		{Key: "tool", ParentKey: "developer", Item: []byte(`{"role":"tool","tool_call_id":"synthetic-call","content":"private tool answer"}`)},
		{Key: "function", ParentKey: "tool", Item: []byte(`{"role":"function","name":"lookup","content":"private legacy function answer"}`)},
		{Key: "system-envelope", ParentKey: "function", Item: []byte(`{"instructions":"private Responses system prompt","tools":[]}`)},
	} {
		node.Type = sidecar.SessionNodeMessage
		node.FromHarness = true
		world.journalNodes(run, node)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	record := world.world.device(true).open()
	if _, err := record.SessionReader().Open(t.Context(), world.world.vaultId, run.RunId); err != nil {
		t.Fatal(err)
	}
	storage := testSessionSearchStorage(t, record, nil)
	result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "prompt answer"})
	if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != run.RunId || result.Incomplete != nil {
		t.Fatalf("gateway prompt and answer: %+v, %v", result, err)
	}
	result, err = storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: `"cannot answer"`})
	if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != run.RunId || result.Incomplete != nil {
		t.Fatalf("gateway refusal text: %+v, %v", result, err)
	}
	result, err = storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "private"})
	if err != nil || len(result.Runs) != 0 || result.Incomplete != nil {
		t.Fatalf("non-conversation gateway items: %+v, %v", result, err)
	}
}

// An over-budget log cannot establish retention coverage, even for an explicitly named run.
func TestSessionSearchHeaderBoundIncludesRetention(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	vault := world.world.vaultId
	if _, err := world.record.Retention().Set(t.Context(), &sidecar.RecordRetentionSetArgs{LogId: vault,
		Class: sidecar.RecordClassCapture, SearchableDays: 1, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	run, _ := testSessionContinueSource(t, world, "budgeted history", "local reply")
	phone := world.world.device(true)
	streams := &testSessionSearchStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams
	record := phone.cold()
	testSessionSearchOpen(t, record.SessionReader(), vault, run)

	entries := record.Reader().Entries(vault)
	if len(entries) < 2 || entries[0].Kind() != sidecar.RecordKindRetention {
		t.Fatal("the fixture must hold a retention entry older than the candidate headers")
	}
	query := &sidecar.SessionSearchFilter{Query: "budgeted", SessionSizesFilter: sidecar.SessionSizesFilter{RunId: &run.run.RunId}}
	before := streams.reads.Load()
	settings := sidecar.DefaultSessionSettings()
	settings.SearchEntryCount = len(entries) - 1
	result, err := testSessionSearchStorage(t, record, settings).Search(t.Context(), query)
	if err != nil || len(result.Runs) != 0 || result.Incomplete == nil ||
		!result.Incomplete.StoppedEarly || !result.Incomplete.HistoryUnavailable || streams.reads.Load() != before {
		t.Fatalf("search beyond the header bound: %+v, %v, %d stream reads", result, err, streams.reads.Load()-before)
	}

	settings = sidecar.DefaultSessionSettings()
	settings.SearchEntryCount = len(entries)
	result, err = testSessionSearchStorage(t, record, settings).Search(t.Context(), query)
	if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != run.run.RunId ||
		result.Incomplete != nil || streams.reads.Load() != before {
		t.Fatalf("search at the header bound: %+v, %v, %d stream reads", result, err, streams.reads.Load()-before)
	}
}

// A consented app with read and receipt-only access can search its member's held vault.
func TestSessionSearchAllowsReadOnlyMemberVault(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run, _ := testSessionContinueSource(t, world, "reader-side prompt", "reader-side answer")
	device := world.world.device(true)
	vault := world.world.vaultId
	repo := world.world.fixture.Repos[vault]
	repo.Writers = slices.DeleteFunc(repo.Writers, func(writerId sidecar.Id) bool { return writerId == device.sidecarId })
	repo.Depositors = append(repo.Depositors, device.sidecarId)
	repo.ReceiptOnly = append(repo.ReceiptOnly, device.sidecarId)
	if err := world.world.streams.Grant(vault, device.sidecarId, sidecartest.RecordStreamsScope{Read: true, Deposit: true, ReceiptOnly: true}); err != nil {
		t.Fatal(err)
	}
	world.world.publish()
	record := device.cold()
	testSessionSearchOpen(t, record.SessionReader(), vault, run)
	storage := testSessionSearchStorage(t, record, nil)
	query := &sidecar.SessionSearchFilter{Query: "reader-side prompt"}
	result, err := storage.Search(t.Context(), query)
	if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != run.run.RunId || result.Incomplete != nil {
		t.Fatalf("the read-only search failed: %+v, %v", result, err)
	}

	repo.Readers = slices.DeleteFunc(repo.Readers, func(readerId sidecar.Id) bool { return readerId == device.sidecarId })
	world.world.publish()
	if result, err := storage.Search(t.Context(), query); result != nil || err == nil {
		t.Fatalf("receipt-only access exposed cached text after read was revoked: %+v, %v", result, err)
	}
}

// Malformed but committed Pi nodes produce an incomplete result while their healthy siblings still match.
func TestSessionSearchMalformedPiDoesNotHideHeldSiblings(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	affected := map[sidecar.Id]bool{}
	for _, badContent := range []string{`[null]`, `null`, `true`, `[{"type":"text","text":null}]`, `[{"type":"text","text":{"unknown":"private marker"}}]`} {
		run := testSessionRun()
		world.world.runs.StartRun(run.RunId)
		prompt := testSessionMessage("prompt", "", "user", "healthy prompt")
		broken := testSessionMessage("broken", "prompt", "assistant", "placeholder")
		item := bytes.Replace(broken.Item, []byte(`[{"type":"text","text":"placeholder"}]`), []byte(badContent), 1)
		if bytes.Equal(item, broken.Item) {
			t.Fatalf("the malformed content fixture was not substituted: %s", badContent)
		}
		broken.Item = item
		sibling := testSessionMessage("sibling", "prompt", "assistant", "eligible reply")
		world.journalNodes(run, prompt, broken, sibling)
		affected[run.RunId] = true
	}
	healthy, _ := testSessionContinueSource(t, world, "healthy control", "eligible reply")
	record := world.world.device(true).open()
	for runId := range affected {
		if _, err := record.SessionReader().Open(t.Context(), world.world.vaultId, runId); err != nil {
			t.Fatal(err)
		}
	}
	testSessionSearchOpen(t, record.SessionReader(), world.world.vaultId, healthy)

	storage := testSessionSearchStorage(t, record, nil)
	result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "eligible reply"})
	if err != nil || len(result.Runs) != len(affected)+1 || result.Incomplete == nil ||
		len(result.Incomplete.PartiallySearched) != len(affected) || len(result.Incomplete.NotSearched) != 0 ||
		result.Incomplete.StoppedEarly || result.Incomplete.HistoryUnavailable {
		t.Fatalf("the malformed nodes interrupted healthy candidates: %+v, %v", result, err)
	}
	for _, runId := range result.Incomplete.PartiallySearched {
		if !affected[runId] {
			t.Fatalf("healthy run %s was marked incomplete", runId)
		}
	}
	result, err = storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: "private marker"})
	if err != nil || len(result.Runs) != 0 || result.Incomplete == nil || len(result.Incomplete.PartiallySearched) != len(affected) {
		t.Fatalf("malformed text was treated as a conversation: %+v, %v", result, err)
	}
}

// One committed Pi message retains searchable segments on both sides of a truly omitted or deferred part.
func TestSessionSearchPiMessageKeepsHeldTextAroundUnavailablePart(t *testing.T) {
	for _, omitted := range []bool{true, false} {
		settings := sidecar.DefaultSessionSettings()
		settings.Body.SessionItemByteCount = 1024
		if omitted {
			settings.Body.SessionPartWholeByteCount = 2048
		}
		world := newTestSessionJournalWorld(t, settings, nil)
		recorder := newTestSessionRecorder(t, world)
		middle := strings.Repeat("sealed middle ", 256)
		key := recorder.message("", sidecar.NewHarnessPiAssistantMessage(&sidecar.HarnessPiAssistant{
			Content: []*sidecar.HarnessPiBlock{
				sidecar.NewHarnessPiTextBlock("left anchor "),
				sidecar.NewHarnessPiTextBlock(middle),
				sidecar.NewHarnessPiTextBlock("right marker"),
			},
			StopReason: sidecar.HarnessPiStopStop, TimestampMs: world.world.clock.Now().UnixMilli(),
		}), "")
		parts := recorder.nodes[key].journaled.Parts
		if len(parts) != 1 || parts[0].GetPointer() != "/message/content/1/text" || parts[0].GetOmitted() != omitted {
			t.Fatalf("expected an actual journal part, omitted %v: %+v", omitted, parts)
		}
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		phone := world.world.device(true)
		streams := &testSessionSearchStreams{RecordStreams: phone.tap.RecordStreams}
		phone.tap.RecordStreams = streams
		record := phone.cold()
		vault := world.world.vaultId
		if err := record.Reader().Sync(t.Context(), vault); err != nil {
			t.Fatal(err)
		}
		fetched, err := record.Reader().FetchBodies(t.Context(), vault, func(entry *sidecar.RecordReadEntry) bool {
			return entry.Kind() == sidecar.RecordKindSessionEntry
		})
		if err != nil || fetched != 1 {
			t.Fatalf("opening only the message body, omitted %v: %d, %v", omitted, fetched, err)
		}

		storage := testSessionSearchStorage(t, record, nil)
		before := streams.reads.Load()
		for _, tc := range []struct {
			query string
			match bool
		}{
			{query: `"left anchor"`, match: true},
			{query: `"right marker"`, match: true},
			{query: "anchor marker", match: true},
			{query: `"anchor right"`},
			{query: "anchor -sealed"},
			{query: `"sealed middle"`},
		} {
			result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: tc.query})
			if err != nil || result.Incomplete == nil ||
				!slices.Equal(result.Incomplete.PartiallySearched, []sidecar.Id{recorder.run.RunId}) ||
				len(result.Incomplete.NotSearched) != 0 || result.Incomplete.StoppedEarly || result.Incomplete.HistoryUnavailable {
				t.Fatalf("query %q with omitted %v reported %+v, %v", tc.query, omitted, result, err)
			}
			if tc.match && (len(result.Runs) != 1 || result.Runs[0].RunId != recorder.run.RunId) ||
				!tc.match && len(result.Runs) != 0 {
				t.Fatalf("query %q with omitted %v gave %v", tc.query, omitted, result.Runs)
			}
		}
		if streams.reads.Load() != before {
			t.Fatalf("search read %d stream objects", streams.reads.Load()-before)
		}
		if !omitted {
			testSessionSearchOpen(t, record.SessionReader(), vault, recorder)
			result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: `"sealed middle"`})
			if err != nil || len(result.Runs) != 1 || result.Runs[0].RunId != recorder.run.RunId || result.Incomplete != nil {
				t.Fatalf("the middle becomes searchable after opening: %+v, %v", result, err)
			}
		}
	}
}

// Invalid recorded gateway roles, text and refusals are incomplete even when verified sibling text is held.
func TestSessionSearchReportsMalformedGatewayTextAsIncomplete(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	affected := map[sidecar.Id]bool{}
	for _, malformed := range []string{
		`{"type":"message","role":"user"}`,
		`{"role":"assistant","content":{"text":"private malformed marker"}}`,
		`{"role":"assistant","block":{"type":"text"}}`,
		`{"role":"assistant","block":{"type":"text","text":9}}`,
		`{"type":"message","role":"assistant","content":[{"type":"output_text","text":null},{"type":"output_text","text":"held gateway sibling"}]}`,
		`{"type":"message","content":[{"type":"output_text","text":"private malformed marker"}]}`,
		`{"type":"message","role":"model","content":"private malformed marker"}`,
		`{"block":{"type":"text","text":"private malformed marker"}}`,
		`{"role":9,"block":{"type":"text","text":"private malformed marker"}}`,
		`{"content":"private malformed marker"}`,
		`{"role":null,"content":"private malformed marker"}`,
		`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":null},{"type":"output_text","text":"held after refusal"}]}`,
		`{"type":"message","role":"assistant","content":[{"type":"refusal"},{"type":"output_text","text":"held after refusal"}]}`,
		`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":{"text":"private malformed marker"}},{"type":"output_text","text":"held after refusal"}]}`,
		`{"role":"assistant","content":"held Chat sibling","refusal":false}`,
		`{"role":"assistant","content":[{"type":"text","text":"held Chat sibling"}],"refusal":{"text":"private malformed marker"}}`,
	} {
		run := testSessionRun()
		world.world.runs.StartRun(run.RunId)
		world.journalNodes(run,
			&sidecar.SessionNode{Key: "malformed", Type: sidecar.SessionNodeMessage, FromHarness: true, Item: []byte(malformed)},
			&sidecar.SessionNode{Key: "sibling", ParentKey: "malformed", Type: sidecar.SessionNodeMessage, FromHarness: true,
				Item: []byte(`{"role":"assistant","content":"held gateway answer"}`)})
		affected[run.RunId] = true
	}
	unread := testSessionRun()
	world.world.runs.StartRun(unread.RunId)
	world.journalNodes(unread, &sidecar.SessionNode{Key: "unread", Type: sidecar.SessionNodeMessage, FromHarness: true,
		Item: []byte(`{"type":"message","role":"assistant","content":[{"type":"output_text"}]}`)})
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	record := world.world.device(true).open()
	vault := world.world.vaultId
	for runId := range affected {
		if _, err := record.SessionReader().Open(t.Context(), vault, runId); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := record.SessionReader().Open(t.Context(), vault, unread.RunId); err != nil {
		t.Fatal(err)
	}
	storage := testSessionSearchStorage(t, record, nil)
	for _, tc := range []struct {
		query string
		count int
	}{
		{query: `"held gateway answer"`, count: len(affected)},
		{query: `"held gateway sibling"`, count: 1},
		{query: `"held after refusal"`, count: 3},
		{query: `"held after refusal" -missing`},
		{query: `"held Chat sibling"`, count: 2},
		{query: `"held Chat sibling" -missing`},
		{query: `"private malformed marker"`},
	} {
		result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: tc.query})
		if err != nil || len(result.Runs) != tc.count || result.Incomplete == nil ||
			len(result.Incomplete.PartiallySearched) != len(affected) ||
			!slices.Equal(result.Incomplete.NotSearched, []sidecar.Id{unread.RunId}) ||
			result.Incomplete.StoppedEarly || result.Incomplete.HistoryUnavailable {
			t.Fatalf("query %q gave %+v, %v", tc.query, result, err)
		}
		for _, runId := range result.Incomplete.PartiallySearched {
			if !affected[runId] {
				t.Fatalf("unexpected partially searched run %s", runId)
			}
		}
	}
}

// A normalized Chat assistant refusal is searchable alone and alongside content, with each field a phrase boundary.
func TestSessionSearchMatchesRecordedChatRefusal(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	runs := map[string]sidecar.Id{}
	for _, fixture := range []struct {
		name string
		item string
	}{
		{name: "refusal only", item: `{"role":"assistant","refusal":"standalone refusal"}`},
		{name: "combined", item: `{"role":"assistant","content":"prepared answer tail ","refusal":"declined request safely"}`},
		{name: "combined blocks", item: `{"role":"assistant","content":[{"type":"text","text":"visible block tail "}],"refusal":"block refusal notice"}`},
		{name: "normalized tool", item: `{"role":"assistant","tool_calls":[{"id":"synthetic-call","type":"function","function":{"name":"lookup","arguments":"{}"}}]}`},
		{name: "null tool", item: `{"role":"assistant","content":null,"refusal":null,"tool_calls":[{"id":"synthetic-call","type":"function","function":{"name":"lookup","arguments":"{}"}}]}`},
		{name: "responses", item: `{"type":"message","role":"assistant","content":"responses answer","refusal":"outside refusal marker"}`},
		{name: "messages", item: `{"role":"assistant","block":{"type":"text","text":"messages answer"},"refusal":"outside refusal marker"}`},
		{name: "user", item: `{"role":"user","content":"user question","refusal":"outside refusal marker"}`},
	} {
		run := testSessionRun()
		world.world.runs.StartRun(run.RunId)
		world.journalNodes(run, &sidecar.SessionNode{Key: "message", Type: sidecar.SessionNodeMessage, FromHarness: true, Item: []byte(fixture.item)})
		runs[fixture.name] = run.RunId
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	record := world.world.device(true).open()
	for _, runId := range runs {
		if _, err := record.SessionReader().Open(t.Context(), world.world.vaultId, runId); err != nil {
			t.Fatal(err)
		}
	}
	storage := testSessionSearchStorage(t, record, nil)
	for _, tc := range []struct {
		query string
		run   string
	}{
		{query: `"standalone refusal"`, run: "refusal only"},
		{query: `"prepared answer"`, run: "combined"},
		{query: `"declined request"`, run: "combined"},
		{query: `"visible block"`, run: "combined blocks"},
		{query: `"block refusal"`, run: "combined blocks"},
		{query: "prepared declined", run: "combined"},
		{query: "prepared -unrelated", run: "combined"},
		{query: `"tail declined"`},
		{query: `"tail block refusal"`},
		{query: "prepared -declined"},
		{query: `"outside refusal marker"`},
	} {
		result, err := storage.Search(t.Context(), &sidecar.SessionSearchFilter{Query: tc.query})
		if err != nil || result.Incomplete != nil {
			t.Fatalf("Chat query %q gave %+v, %v", tc.query, result, err)
		}
		if tc.run == "" {
			if len(result.Runs) != 0 {
				t.Fatalf("Chat query %q unexpectedly matched %v", tc.query, result.Runs)
			}
			continue
		}
		if len(result.Runs) != 1 || result.Runs[0].RunId != runs[tc.run] {
			t.Fatalf("Chat query %q did not match %s: %v", tc.query, tc.run, result.Runs)
		}
	}
}
