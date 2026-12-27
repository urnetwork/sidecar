//go:build !ios_extension && !sidecar_http && !js

// The person's memory in the history rewrite (DESIGN-COMPUTE §37.9's places and versions rows; INTEGRATION.md SCRUB-4),
// over a vault that gives each version the key its chain has. Every value is made up.
package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

const testScrubMemoryValue = "violet-lantern"

// The memory file's vault with keys: a write goes on in its path's chain, so it shares the key of the version before, a
// CLOSURE seals the file under a key of its own, and an ERASE ends keys.
type testScrubMemoryVault struct {
	*harnessMemoryVault
	slotIds      map[uint64]Id
	erased       map[Id]bool
	closureCount int
	eraseCount   int
	eraseErr     error
	// the version a read of which fails, 0 for none
	unread uint64
	// versions name no key, as in a repo that keeps them beside the content
	keyless bool
}

// The versions at or below the one asked for, each with its key's slot.
func (self *testScrubMemoryVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	whole := *args
	whole.VersionCount = 0
	history, err := self.harnessMemoryVault.History(ctx, &whole)
	if err != nil {
		return nil, err
	}
	history.Versions = slices.DeleteFunc(history.Versions, func(version *EvsHistoryVersion) bool { return args.Version != 0 && args.Version < version.Version })
	if 0 < args.VersionCount && args.VersionCount < len(history.Versions) {
		history.Versions, history.Whole = history.Versions[:args.VersionCount], false
	}
	for _, version := range history.Versions {
		if !self.keyless && !version.Removed {
			version.SlotIds = []Id{self.slotIds[version.Version]}
		}
	}
	return history, nil
}

// One version's content, which goes with its key.
func (self *testScrubMemoryVault) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if self.erased[self.slotIds[args.Version]] {
		return nil, ErrEvsErased
	}
	if self.unread != 0 && self.unread == args.Version {
		return nil, ErrGkmUnavailable
	}
	return self.harnessMemoryVault.ReadHead(ctx, args, out)
}

// A write in the chain of the version before it.
func (self *testScrubMemoryVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	before := self.data.newest()
	written, err := self.harnessMemoryVault.WritePaths(ctx, args)
	if err == nil {
		slotId, chained := self.slotIds[before]
		if !chained || self.erased[slotId] {
			slotId = NewId()
		}
		self.slotIds[written.PathVersions[0]] = slotId
	}
	return written, err
}

// The same content under a key of its own. The chain it replaces is named.
func (self *testScrubMemoryVault) Closure(ctx context.Context, args *EvsClosureArgs) (*EvsWritePathsResult, error) {
	before := self.slotIds[self.data.newest()]
	if args.ErasureId == (Id{}) || len(args.Erased) != 1 || args.Erased[0].SlotId != before {
		return nil, errors.New("a CLOSURE names the chain it replaces")
	}
	written, err := self.harnessMemoryVault.WritePaths(ctx, &EvsWritePathsArgs{Writes: args.Writes})
	if err != nil {
		return nil, err
	}
	self.closureCount += 1
	self.slotIds[written.PathVersions[0]] = NewId()
	return written, nil
}

// Ends each key named.
func (self *testScrubMemoryVault) Erase(ctx context.Context, args *EvsEraseArgs) (*EvsEraseResult, error) {
	if self.eraseErr != nil {
		return nil, self.eraseErr
	}
	if args.ErasureId == (Id{}) || len(args.Keys) == 0 {
		return nil, errors.New("an ERASE of nothing")
	}
	self.eraseCount += 1
	for _, key := range args.Keys {
		self.erased[key.SlotId] = true
	}
	return &EvsEraseResult{Version: uint64(self.eraseCount)}, nil
}

// One member's memory, their list, and the rewrite of the one by the other.
type testScrubMemoryWorld struct {
	t       *testing.T
	vault   *testScrubMemoryVault
	storage *harnessMemoryStore
	list    *RedactionList
	memory  *scrubMemory
	maskErr error
}

// A member's list of hidden words, and the vault that a scrub reads its memory from.
func newTestScrubMemoryWorld(t *testing.T) *testScrubMemoryWorld {
	t.Helper()
	config := newTestMemberConfigWorld(t)
	place, _, err := config.store.place()
	if err != nil || place == nil {
		t.Fatal(err)
	}
	world := &testScrubMemoryWorld{t: t, list: newTestRedactionList(t, nil, 9), vault: &testScrubMemoryVault{
		harnessMemoryVault: &harnessMemoryVault{data: config.vault}, slotIds: map[uint64]Id{}, erased: map[Id]bool{},
	}}
	place.vault = world.vault
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	world.storage = &harnessMemoryStore{
		store: config.store, place: place, redactor: redactor,
		project: func(text []byte) ([]byte, int, error) {
			return scrubHistory{RedactionList: world.list, keptOnly: true}.projectHistory(text)
		},
		write: func(ctx context.Context, store *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return store.store.updateFileAt(ctx, store.place, harnessMemoryPath, nil, change, nil)
		},
	}
	world.memory = &scrubMemory{open: func() (*scrubMemoryFile, error) {
		return &scrubMemoryFile{vaultId: place.vaultId, vault: world.vault, maxByteCount: config.settings.ConfigMaxByteCount, mask: func(ctx context.Context) error {
			if world.maskErr != nil {
				return world.maskErr
			}
			_, err := world.storage.update(ctx, func(*HarnessMemory) error { return nil })
			return err
		}}, nil
	}}
	return world
}

// Remembers text.
func (self *testScrubMemoryWorld) note(text string) Id {
	self.t.Helper()
	note := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "cafefeed", Kind: harnessMemoryPreference, Text: text, Why: "asked", How: "each time"}
	if err := self.storage.append(self.t.Context(), self.storage.place.vaultId, []HarnessMemoryEntry{note}, DefaultHarnessSettings()); err != nil {
		self.t.Fatal(err)
	}
	return note.Id
}

// The person redacts value. Answers its entry's id.
func (self *testScrubMemoryWorld) redact(value string) string {
	self.t.Helper()
	decided, err := self.list.Redact([]byte(value))
	if err != nil {
		self.t.Fatal(err)
	}
	return decided.EntryIds[0]
}

// One pass over what the list redacts.
func (self *testScrubMemoryWorld) pass() (*scrubMemoryRewritten, error) {
	self.t.Helper()
	values, err := self.list.historyValues()
	if err != nil {
		self.t.Fatal(err)
	}
	return self.memory.rewrite(self.t.Context(), self.list, values, func() (Id, error) { return NewId(), nil })
}

// What still opens, by version.
func (self *testScrubMemoryWorld) opens() map[uint64]string {
	self.t.Helper()
	texts := map[uint64]string{}
	for version := range self.vault.slotIds {
		text := &strings.Builder{}
		_, err := self.vault.ReadHead(self.t.Context(), &EvsReadArgs{Path: harnessMemoryPath, Version: version}, text)
		if errors.Is(err, ErrEvsErased) {
			continue
		}
		if err != nil {
			self.t.Fatal(err)
		}
		texts[version] = text.String()
	}
	return texts
}

// SCRUB-9: the question before a redaction counts each note that holds the string once, over every version that still
// opens, writes nothing, and finds none once the rewrite is through.
func TestRedactionPreviewCountsTheMemorysNotes(t *testing.T) {
	world := newTestScrubMemoryWorld(t)
	world.note("the back door takes " + testScrubMemoryValue)
	world.note("answer in one line")
	world.note(testScrubMemoryValue + " is for deliveries")
	newest := world.vault.data.newest()
	count := func(want int) {
		t.Helper()
		memory := &scrubMemory{open: world.memory.open}
		if held, err := memory.count(t.Context(), []byte(testScrubMemoryValue), DefaultScrubSettings()); err != nil || held != want {
			t.Fatalf("%d notes hold the string, not %d: %v", held, want, err)
		}
	}
	count(2)
	if world.vault.data.newest() != newest || world.vault.closureCount != 0 || world.vault.eraseCount != 0 {
		t.Error("counting wrote to the memory")
	}
	world.redact(testScrubMemoryValue)
	if _, err := world.pass(); err != nil {
		t.Fatal(err)
	}
	count(0)
}

// SCRUB-4: a redacted value leaves the person's memory and every older version of it, the notes stay with the marker in
// its place, and a pass with nothing new writes and opens nothing, and still names the note the value was in: the first
// pass on the device that decided comes before it may say anything.
func TestRedactionRewriteOfTheMemory(t *testing.T) {
	world := newTestScrubMemoryWorld(t)
	held := world.note("the back door takes " + testScrubMemoryValue)
	kept := world.note("answer in one line")
	id := world.redact(testScrubMemoryValue)
	result, err := world.pass()
	if err != nil || len(result.places) != 1 || len(result.places[id]) != 1 || !result.places[id][held] || len(result.left) != 0 {
		t.Fatalf("the pass came to %+v, %v", result, err)
	}
	texts := world.opens()
	newest := world.vault.data.newest()
	if len(texts) != 1 || strings.Contains(texts[newest], testScrubMemoryValue) || !strings.Contains(texts[newest], "[REDACTED:redact:"+id[:8]+"]") ||
		!strings.Contains(texts[newest], held.String()) || !strings.Contains(texts[newest], kept.String()) || !strings.Contains(texts[newest], "answer in one line") {
		t.Fatalf("%d versions still open: %+v", len(texts), texts)
	}
	if world.vault.closureCount != 1 || world.vault.eraseCount != 1 {
		t.Fatalf("%d CLOSUREs and %d ERASEs", world.vault.closureCount, world.vault.eraseCount)
	}
	reads := world.vault.data.contentReads.Load()
	if result, err := world.pass(); err != nil || len(result.places[id]) != 1 || !result.places[id][held] || world.vault.data.newest() != newest || world.vault.data.contentReads.Load() != reads {
		t.Fatalf("a pass with nothing new came to %+v, %v", result, err)
	}

	// a device that had not heard of the redaction yet writes the value once more
	late := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "cafefeed", Kind: harnessMemoryPreference, Text: "still " + testScrubMemoryValue}
	project := world.storage.project
	world.storage.project = func(text []byte) ([]byte, int, error) { return text, 0, nil }
	if err := world.storage.append(t.Context(), world.storage.place.vaultId, []HarnessMemoryEntry{late}, DefaultHarnessSettings()); err != nil {
		t.Fatal(err)
	}
	world.storage.project = project
	if result, err = world.pass(); err != nil || len(result.places[id]) != 2 || !result.places[id][late.Id] || world.vault.closureCount != 2 || world.vault.eraseCount != 2 {
		t.Fatalf("the later note's pass came to %+v, %v", result, err)
	}
	for version, text := range world.opens() {
		if strings.Contains(text, testScrubMemoryValue) {
			t.Errorf("version %d holds the value", version)
		}
	}

	// another value starts over, and one the memory never held changes nothing
	newest = world.vault.data.newest()
	other := world.redact("amber-anchor")
	if result, err := world.pass(); err != nil || len(result.places[other]) != 0 || world.vault.data.newest() != newest || world.vault.eraseCount != 2 {
		t.Fatalf("a value not in the memory came to %+v, %v", result, err)
	}
}

// A pass that stops goes on where it stood: the memory already sealed again is not sealed twice, and nothing counts as
// gone until its key is.
func TestRedactionRewriteOfTheMemoryGoesOn(t *testing.T) {
	world := newTestScrubMemoryWorld(t)
	held := world.note("the back door takes " + testScrubMemoryValue)
	id := world.redact(testScrubMemoryValue)
	world.vault.eraseErr = errors.New("the store is away")
	if _, err := world.pass(); !errors.Is(err, world.vault.eraseErr) {
		t.Fatalf("with no ERASE: %v", err)
	}
	newest := world.vault.data.newest()
	if texts := world.opens(); len(texts) < 2 || strings.Contains(texts[newest], testScrubMemoryValue) {
		t.Fatalf("before the ERASE: %+v", texts)
	}
	world.vault.eraseErr, world.vault.unread = nil, 1
	if _, err := world.pass(); !errors.Is(err, errScrubMemoryUnread) || world.vault.eraseCount != 0 {
		t.Fatalf("a version that does not read now was passed over: %v", err)
	}
	world.vault.unread = 0
	result, err := world.pass()
	if err != nil || !result.places[id][held] || world.vault.closureCount != 1 || world.vault.eraseCount != 1 || world.vault.data.newest() != newest {
		t.Fatalf("the next pass came to %+v, %v", result, err)
	}
	if texts := world.opens(); len(texts) != 1 || strings.Contains(texts[newest], testScrubMemoryValue) {
		t.Fatalf("after the ERASE: %+v", texts)
	}
}

// SCRUB-4: a daemon that restarts after it rewrote the memory, and before it said in how many places the value was, still
// counts the notes that held it. The list keeps them only until the redaction is done.
func TestRedactionRewriteOfTheMemoryCountsAfterARestart(t *testing.T) {
	world := newTestScrubMemoryWorld(t)
	store := &testRedactionListStore{}
	world.list = newTestRedactionList(t, store, 9)
	held := []Id{world.note("the back door takes " + testScrubMemoryValue), world.note("so does the side door: " + testScrubMemoryValue)}
	id := world.redact(testScrubMemoryValue)
	if result, err := world.pass(); err != nil || len(result.places[id]) != len(held) || len(result.left[id]) != 0 {
		t.Fatalf("the first pass came to %+v, %v", result, err)
	}
	restart := func() {
		world.list = newTestRedactionList(t, store, 9)
		world.memory = &scrubMemory{open: world.memory.open}
	}
	restart()
	result, err := world.pass()
	if err != nil || len(result.places[id]) != len(held) || !result.places[id][held[0]] || !result.places[id][held[1]] || len(result.left[id]) != 0 {
		t.Fatalf("after a restart the pass came to %+v, %v", result, err)
	}
	world.list.setProgress(map[string]*RedactionProgress{id: {Done: true}})
	world.note("the shed takes amber-anchor")
	other := world.redact("amber-anchor")
	if _, err := world.pass(); err != nil {
		t.Fatal(err)
	}
	restart()
	if result, err := world.pass(); err != nil || len(result.places[id]) != 0 || len(result.places[other]) != 1 {
		t.Fatalf("once the first redaction was done the list kept %+v, %v", result, err)
	}
}

// What cannot go is counted, so the redaction stays open: a memory nothing here can write again, and versions with no key
// to end.
func TestRedactionRewriteOfTheMemoryNamesWhatItLeaves(t *testing.T) {
	world := newTestScrubMemoryWorld(t)
	held := world.note("the back door takes " + testScrubMemoryValue)
	id := world.redact(testScrubMemoryValue)
	world.maskErr = errHarnessMemoryInvalid
	if result, err := world.pass(); err != nil || !result.left[id][held] || world.vault.eraseCount != 0 {
		t.Fatalf("a memory that cannot be masked came to %+v, %v", result, err)
	}
	world.maskErr, world.vault.keyless = nil, true
	result, err := world.pass()
	if err != nil || !result.left[id][held] || world.vault.eraseCount != 0 {
		t.Fatalf("versions with no key came to %+v, %v", result, err)
	}
	world.vault.keyless = false
	if result, err := world.pass(); err != nil || len(result.left) != 0 || world.vault.eraseCount != 1 {
		t.Fatalf("once the key can go: %+v, %v", result, err)
	}
	empty := newTestScrubMemoryWorld(t)
	empty.redact(testScrubMemoryValue)
	if result, err := empty.pass(); err != nil || len(result.places)+len(result.left) != 0 {
		t.Fatalf("a member with no memory came to %+v, %v", result, err)
	}
}

// SCRUB-4, SCRUB-16: no token is ever remembered. The record holds a value nobody has answered for as written, and the
// memory its marker from the first version on, in a new note and an edited one, with no question of its own. So Redact
// finds nothing in the memory to rewrite and counts no place there. What the person keeps, a later note holds as written.
func TestMemoryHoldsTheMarkerUntilThePersonAnswers(t *testing.T) {
	token := testScrubToken("ghp_", testScrubAlnum, 36, 401)
	text := "push with " + token
	for _, answer := range []string{RedactionAnswerRedact, RedactionAnswerKeep} {
		world := newTestScrubMemoryWorld(t)
		world.storage.redactor.SetList(world.list, func() bool { return true })
		runId := NewId()
		if sealed, _ := world.storage.redactor.RedactAt(&RedactWhere{RunId: &runId, Place: "prompt"}, []byte(text)); string(sealed) != text {
			t.Fatalf("before an answer the record holds %q", sealed)
		}
		noteId, edited := world.note(text), "always "+text
		if _, err := world.storage.edit(t.Context(), &HarnessMemoryEdit{Vault: world.storage.place.vaultId, Version: world.vault.data.newest(),
			Entry: noteId, Text: &edited}, DefaultHarnessSettings()); err != nil {
			t.Fatal(err)
		}
		texts := world.opens()
		if len(texts) != 2 {
			t.Fatalf("a note and its edit left %d versions", len(texts))
		}
		for version, held := range texts {
			if strings.Contains(held, token) || !strings.Contains(held, "push with [REDACTED:github-pat:") {
				t.Errorf("before an answer version %d of the memory holds %s", version, held)
			}
		}
		view, err := world.list.List()
		if err != nil || len(view.Entries) != 1 || len(view.Asks) != 1 || view.Asks[0].RunId == nil || *view.Asks[0].RunId != runId {
			t.Fatalf("the memory changed the run's one question: %+v, %v", view, err)
		}
		testAnswerAll(t, world.list, answer)
		if answer == RedactionAnswerKeep {
			world.note(text)
			if held := world.opens()[world.vault.data.newest()]; !strings.Contains(held, `"`+text+`"`) {
				t.Errorf("once kept, the memory holds %s", held)
			}
			continue
		}
		id, newest := view.Entries[0].Id, world.vault.data.newest()
		result, err := world.pass()
		if err != nil || len(result.places[id]) != 0 || len(result.left[id]) != 0 {
			t.Errorf("the redaction counts %d places in the memory and leaves %d: %v", len(result.places[id]), len(result.left[id]), err)
		}
		if world.vault.data.newest() != newest || world.vault.closureCount != 0 || world.vault.eraseCount != 0 {
			t.Error("the redaction wrote to a memory that never held the value")
		}
	}
}

// What a checked run leaves is cut to its limit. A value the person kept stands there whole or not at all, or a Redact
// they choose later would leave its first half (§37.8's cut row).
func TestMemoryIsCutBeforeAKeptValue(t *testing.T) {
	world := newTestScrubMemoryWorld(t)
	redactor, token := world.storage.redactor, testScrubToken("ghp_", testScrubAlnum, 36, 402)
	redactor.SetList(world.list, func() bool { return true })
	const opening = "it pushes with "
	text := opening + token + " each night"
	redactor.Redact([]byte(text))
	testAnswerAll(t, world.list, RedactionAnswerKeep)
	for limit, want := range map[int]string{len(opening) + 12: opening, len(opening) + len(token): opening + token, len(text): text} {
		work, err := world.storage.checkedEntry(HarnessMemoryEntry{Text: text, Why: text, How: text}, limit)
		if err != nil || work.Text != want || work.Why != want || work.How != want {
			t.Errorf("cut at %d a checked run leaves %+v, not %q: %v", limit, work, want, err)
		}
		repair := HarnessMemoryEntry{Kind: harnessMemoryRepair, Text: text, Why: text, How: text, PassedCheck: text}
		repair.boundRepair(limit, world.storage.cut)
		if repair.Text != want || repair.Why != want || repair.How != want || repair.PassedCheck != want || repair.Ambiguous != (limit < len(text)) {
			t.Errorf("cut at %d a repair leaves %+v, not %q", limit, repair, want)
		}
	}
}

// Gives the pass a person's memory that holds notes. The answer says whether any version of it that opens holds text.
func (self *ScrubShareForTest) HoldMemoryForTest(t *testing.T, notes ...string) func(text string) bool {
	t.Helper()
	world := newTestScrubMemoryWorld(t)
	world.list = self.list
	for _, note := range notes {
		world.note(note)
	}
	self.share.memory = world.memory
	return func(text string) bool {
		t.Helper()
		for _, held := range world.opens() {
			if strings.Contains(held, text) {
				return true
			}
		}
		return false
	}
}
