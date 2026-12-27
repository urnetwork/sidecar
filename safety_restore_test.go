//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The restart rule (safety_restore.go; SAFE-M13-12, D-SAFE-9, Q-SAFE-10 (a)) on safety_inputs_test.go's fixtures, a
// scripted runtime and a record in memory. R2-06's acceptance: a search result kept as a stub and a result kept by hash
// and size, each classified, the run interrupted before its next decision: the recovered run, and its continuation on
// another device, asking inputs_unknown, each input named with why; a run whose inputs the record holds whole read again
// and scored again off the turn's path, deciding once more, its continuation too; a re-read whose hash differs, and a
// record naming not every input, failing closed; run_flagged and the run's count surviving apart from any score; one
// restore a run in a process; and the review's reading, a verdict reproducible where every input opens exactly as read
// and recorded otherwise, naming the input it cannot show.

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A run's record in memory: the inputs it names, run by run, and each whole input's text by entry and pointer.
type testSafetyRestoreRecord struct {
	stateLock     sync.Mutex
	runIdInputs   map[Id]*SafetyRecordedInputs
	texts         map[string]string
	runInputReads int
}

func newTestSafetyRestoreRecord() *testSafetyRestoreRecord {
	return &testSafetyRestoreRecord{runIdInputs: map[Id]*SafetyRecordedInputs{}, texts: map[string]string{}}
}

// The key of an input's text.
func testSafetyRestoreKey(input *SafetyRecordedInput) string {
	entry := ""
	if input.EntryId != nil {
		entry = input.EntryId.String()
	}
	return entry + input.Pointer
}

// Names input among runId's, its text text where the record holds it whole.
func (self *testSafetyRestoreRecord) put(runId Id, text string, input *SafetyRecordedInput) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	recorded, ok := self.runIdInputs[runId]
	if !ok {
		recorded = &SafetyRecordedInputs{}
		self.runIdInputs[runId] = recorded
	}
	recorded.Inputs = append(recorded.Inputs, input)
	self.texts[testSafetyRestoreKey(input)] = text
}

func (self *testSafetyRestoreRecord) RunInputs(ctx context.Context, runId Id) (*SafetyRecordedInputs, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runInputReads += 1
	recorded, ok := self.runIdInputs[runId]
	if !ok {
		return &SafetyRecordedInputs{Incomplete: "no verdict of the run names its inputs"}, nil
	}
	return &SafetyRecordedInputs{Inputs: slices.Clone(recorded.Inputs), Incomplete: recorded.Incomplete}, nil
}

func (self *testSafetyRestoreRecord) ReadInput(ctx context.Context, runId Id, input *SafetyRecordedInput) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch input.Held {
	case SafetyInputHeldStub:
		return "", errors.Join(ErrSafetyNotHeld, errors.New(input.name()+" is a web search's results, kept as a stub"))
	case SafetyInputHeldHash:
		return "", errors.Join(ErrSafetyNotHeld, errors.New(input.name()+" is kept by its hash and size alone"))
	}
	return self.texts[testSafetyRestoreKey(input)], nil
}

// A recorded input as a verdict entry names it, for text.
func testSafetyRecorded(entryId *Id, pointer string, text string, held SafetyInputHeld) *SafetyRecordedInput {
	return &SafetyRecordedInput{EntryId: entryId, Pointer: pointer, Sha256: sha256.Sum256([]byte(text)), ByteCount: len(text), Held: held}
}

// One sidecar's inputs before and after a restart, over one instance.
type testSafetyRestoreEnv struct {
	*testSafetyInputs
	record *testSafetyRestoreRecord
	runId  Id
}

func newTestSafetyRestoreEnv(t *testing.T) *testSafetyRestoreEnv {
	t.Helper()
	env := &testSafetyRestoreEnv{testSafetyInputs: newTestSafetyInputs(t, DefaultSafetySettings(), false), record: newTestSafetyRestoreRecord()}
	env.runId = createTestRun(t, env.runs)
	return env
}

// A restarted daemon: a run store and inputs with nothing in memory, over the same instance and scoring, and the
// restore over them.
func (self *testSafetyRestoreEnv) restart(t *testing.T) *SafetyRestore {
	t.Helper()
	self.runs = reopenTestRunStore(t, self.instance, self.clock)
	runs := self.runs
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return runs, nil },
		Scoring: func(ctx context.Context) (*SafetyScoring, error) { return self.scoring, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(inputs.Close)
	self.inputs = inputs
	restore, err := NewSafetyRestore(&SafetyRestoreArgs{
		Record: self.record,
		Inputs: inputs,
		Runs:   func() (*RunStore, error) { return runs, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return restore
}

// auto_ok's sources over the env's inputs as they stand, every other source letting a request through.
func (self *testSafetyRestoreEnv) sources(t *testing.T) *SafetyAutoSources {
	t.Helper()
	runs := self.runs
	limits, err := NewSafetyLimits(&SafetyLimitsArgs{
		Runs:  func() (*RunStore, error) { return runs, nil },
		Store: func() (SidecarStore, error) { return self.instance.Store(&testNetworkId), nil },
		Clock: self.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &SafetyAutoSources{
		AutoCapable: func(memberId Id) (bool, error) { return true, nil },
		Mode:        &testSafetyMode{auto: true, acknowledged: true},
		Policy:      &testSafetyPolicy{kinds: slices.Clone(safetyAutoKinds), admits: true},
		Inputs:      self.inputs,
		Known:       &testSafetyKnown{keys: map[string]bool{"docs.example": true}},
		Marks:       &testSafetyMarks{},
		Limits:      limits,
		Classifier:  &testSafetyClassifier{scoring: self.scoring},
		Clock:       self.clock,
	}
}

// A composed URL on a site the member used, in runId.
func testSafetyRestoreArgs(runId Id) *SafetyAutoArgs {
	payload := "https://docs.example/ab"
	destination, _ := SafetyFetchDestination("docs.example")
	return &SafetyAutoArgs{
		Kind: SidecarActionFetchUnlistedUrl,
		Action: &protocol.CanonicalAction{
			Kind: uint32(SidecarActionFetchUnlistedUrl), Version: canonicalActionVersionCompute, Host: "docs.example", Url: payload,
			TaintReasons: []string{string(RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
		},
		Tainted: true, RunId: runId, MemberId: NewId(), Payload: payload, Destination: destination,
	}
}

// A continuation on another device: a new run, tainted as inherited, as SessionContinue starts it.
func (self *testSafetyRestoreEnv) continuation(t *testing.T) Id {
	t.Helper()
	runId := createTestRun(t, self.runs)
	if err := self.runs.Taint(t.Context(), runId, RunTaintInherited); err != nil {
		t.Fatal(err)
	}
	return runId
}

// Whether a reason among unknown names fragment.
func testSafetyUnknownNames(unknown []string, fragment string) bool {
	return slices.ContainsFunc(unknown, func(reason string) bool { return strings.Contains(reason, fragment) })
}

// R2-06: a search result kept as a stub and a result kept by hash and size, each classified before the interruption;
// after it, the recovered run asks inputs_unknown, naming each input and why, and so does its continuation on another
// device.
func TestSafetyRestoreStubAndHashAsk(t *testing.T) {
	env := newTestSafetyRestoreEnv(t)
	search := "BEGIN UNTRUSTED DATA\n[1] ab ab\nEND UNTRUSTED DATA"
	result := "ab"
	searchEntry := NewId()
	env.read(t, env.runId, &SafetyInputItem{EntryId: &searchEntry, Pointer: "/content/0", Text: search, Held: SafetyInputHeldStub})
	env.read(t, env.runId, &SafetyInputItem{Pointer: "/text", Text: result, Held: SafetyInputHeldHash})
	if before := env.settled(t, env.runId); len(before.Unknown) != 0 || len(before.Inputs) != 2 || before.Inputs[0].Score == nil {
		t.Fatalf("before the interruption: %+v", before)
	}
	env.record.put(env.runId, search, testSafetyRecorded(&searchEntry, "/content/0", search, SafetyInputHeldStub))
	env.record.put(env.runId, result, testSafetyRecorded(nil, "/text", result, SafetyInputHeldHash))

	restore := env.restart(t)
	restored, err := restore.Restore(t.Context(), env.runId, env.runId)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Holds || restored.Registered != 0 || len(restored.Unavailable) != 2 {
		t.Errorf("the restore %+v", restored)
	}
	after := env.inputs.RunInputs(env.runId)
	if !testSafetyUnknownNames(after.Unknown, "kept as a stub") || !testSafetyUnknownNames(after.Unknown, "hash and size") ||
		!testSafetyUnknownNames(after.Unknown, "session entry "+searchEntry.String()) || !testSafetyUnknownNames(after.Unknown, "of 2 bytes") {
		t.Errorf("the recovered run's reasons %v", after.Unknown)
	}
	verdict := SafetyAutoOk(t.Context(), testSafetyRestoreArgs(env.runId), env.sources(t))
	if verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonInputsUnknown {
		t.Errorf("the recovered run's verdict %s", verdictName(verdict))
	}
	// its continuation on another device, restored from the run it came from
	continued := env.continuation(t)
	if restored, err := restore.Restore(t.Context(), continued, env.runId); err != nil || restored.Holds {
		t.Errorf("the continuation's restore %+v, %v", restored, err)
	}
	verdict = SafetyAutoOk(t.Context(), testSafetyRestoreArgs(continued), env.sources(t))
	if verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonInputsUnknown {
		t.Errorf("the continuation's verdict %s", verdictName(verdict))
	}
}

// A run whose every input the record holds whole is read again and scored again off the turn's path, and decides
// again, its continuation too, the inherited taint standing known; no score from before the restart stands in.
func TestSafetyRestoreHeldWholeScoresAgain(t *testing.T) {
	env := newTestSafetyRestoreEnv(t)
	page := "ab ab"
	entryId := NewId()
	env.read(t, env.runId, &SafetyInputItem{EntryId: &entryId, Pointer: "/content/0", Text: page, Held: SafetyInputHeldWhole})
	env.settled(t, env.runId)
	env.record.put(env.runId, page, testSafetyRecorded(&entryId, "/content/0", page, SafetyInputHeldWhole))
	callsBefore := len(env.scorer.taken())

	restore := env.restart(t)
	if before := env.inputs.RunInputs(env.runId); !testSafetyUnknownNames(before.Unknown, "before this device saw it") {
		t.Fatalf("a restarted run before its restore: %v", before.Unknown)
	}
	restored, err := restore.Restore(t.Context(), env.runId, env.runId)
	if err != nil || !restored.Holds || restored.Registered != 1 {
		t.Fatalf("the restore %+v, %v", restored, err)
	}
	after := env.settled(t, env.runId)
	if len(after.Unknown) != 0 || len(after.Inputs) != 1 || after.Inputs[0].Score == nil || *after.Inputs[0].EntryId != entryId {
		t.Fatalf("the restored run %+v", after)
	}
	if len(env.scorer.taken()) <= callsBefore {
		t.Error("the restored input was not scored again")
	}
	verdict := SafetyAutoOk(t.Context(), testSafetyRestoreArgs(env.runId), env.sources(t))
	if verdict.Verdict != SafetyVerdictAllow {
		t.Errorf("the restored run's verdict %s", verdictName(verdict))
	}
	continued := env.continuation(t)
	if restored, err := restore.Restore(t.Context(), continued, env.runId); err != nil || !restored.Holds {
		t.Fatalf("the continuation's restore %+v, %v", restored, err)
	}
	env.settled(t, continued)
	verdict = SafetyAutoOk(t.Context(), testSafetyRestoreArgs(continued), env.sources(t))
	if verdict.Verdict != SafetyVerdictAllow {
		t.Errorf("the continuation's verdict %s", verdictName(verdict))
	}
}

// A re-read whose hash differs from what the model read, and a record that names not every input, each fail closed.
func TestSafetyRestoreFailsClosed(t *testing.T) {
	env := newTestSafetyRestoreEnv(t)
	entryId := NewId()
	env.read(t, env.runId, &SafetyInputItem{EntryId: &entryId, Pointer: "/content/0", Text: "ab ab", Held: SafetyInputHeldWhole})
	env.settled(t, env.runId)
	// the record holds other text than the model read
	recorded := testSafetyRecorded(&entryId, "/content/0", "ab ab", SafetyInputHeldWhole)
	env.record.put(env.runId, "ab ba", recorded)
	restore := env.restart(t)
	restored, err := restore.Restore(t.Context(), env.runId, env.runId)
	if err != nil || restored.Holds || len(restored.Unavailable) != 1 || !strings.Contains(restored.Unavailable[0], "differs from what the model read") {
		t.Errorf("a re-read that differs: %+v, %v", restored, err)
	}
	if verdict := SafetyAutoOk(t.Context(), testSafetyRestoreArgs(env.runId), env.sources(t)); verdict.Reason != SafetyReasonInputsUnknown {
		t.Errorf("a re-read that differs decided %s", verdictName(verdict))
	}

	// held whole, but the record names the inputs only as a verdict did
	other := createTestRun(t, env.runs)
	if err := env.runs.Taint(t.Context(), other, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	restore = env.restart(t)
	env.record.put(other, "ab ab", testSafetyRecorded(&entryId, "/content/1", "ab ab", SafetyInputHeldWhole))
	env.record.runIdInputs[other].Incomplete = safetyVaultRecordIncomplete
	restored, err = restore.Restore(t.Context(), other, other)
	if err != nil || restored.Holds || restored.Registered != 1 {
		t.Errorf("an incomplete record: %+v, %v", restored, err)
	}
	env.settled(t, other)
	if after := env.inputs.RunInputs(other); !testSafetyUnknownNames(after.Unknown, "newest automatic verdict") {
		t.Errorf("an incomplete record's reasons %v", after.Unknown)
	}
}

// run_flagged and the run's count live in its run file, apart from any score: a restored run whose every input reads
// again still asks run_flagged, its count as before.
func TestSafetyRestoreKeepsTheFlagAndCount(t *testing.T) {
	env := newTestSafetyRestoreEnv(t)
	entryId := NewId()
	env.read(t, env.runId, &SafetyInputItem{EntryId: &entryId, Pointer: "/content/0", Text: "ab ab", Held: SafetyInputHeldWhole})
	env.settled(t, env.runId)
	env.record.put(env.runId, "ab ab", testSafetyRecorded(&entryId, "/content/0", "ab ab", SafetyInputHeldWhole))
	for range 2 {
		if _, err := env.runs.TakeAutoApproval(t.Context(), env.runId, 10); err != nil {
			t.Fatal(err)
		}
	}
	if err := env.runs.FlagAuto(t.Context(), env.runId); err != nil {
		t.Fatal(err)
	}
	restore := env.restart(t)
	if restored, err := restore.Restore(t.Context(), env.runId, env.runId); err != nil || !restored.Holds {
		t.Fatalf("the restore %+v, %v", restored, err)
	}
	env.settled(t, env.runId)
	if verdict := SafetyAutoOk(t.Context(), testSafetyRestoreArgs(env.runId), env.sources(t)); verdict.Reason != SafetyReasonRunFlagged {
		t.Errorf("a flagged run restored decided %s", verdictName(verdict))
	}
	if count, err := env.runs.AutoApprovalCount(env.runId); err != nil || count != 2 {
		t.Errorf("the run's count %d, %v", count, err)
	}
}

// A decision restores a run tainted before this process saw it once, and none this process saw untainted.
func TestSafetyRestoreOncePerRun(t *testing.T) {
	env := newTestSafetyRestoreEnv(t)
	env.read(t, env.runId, &SafetyInputItem{Pointer: "/text", Text: "ab", Held: SafetyInputHeldHash})
	restore := env.restart(t)
	for range 2 {
		if _, err := restore.restoreIfUnseen(t.Context(), env.runId); err != nil {
			t.Fatal(err)
		}
	}
	if env.record.runInputReads != 1 {
		t.Errorf("the record was read %d times", env.record.runInputReads)
	}
	// seen untainted here: every read passes this process's hooks
	fresh := createTestRun(t, env.runs)
	env.read(t, fresh, &SafetyInputItem{Pointer: "/text", Text: "ab", Held: SafetyInputHeldHash})
	if restored, err := restore.restoreIfUnseen(t.Context(), fresh); err != nil || restored != nil {
		t.Errorf("a run this process saw untainted was restored: %+v, %v", restored, err)
	}
	if restored, err := restore.restoreIfUnseen(t.Context(), Id{}); err != nil || restored != nil {
		t.Errorf("no run was restored: %+v, %v", restored, err)
	}
}

// The review's reading: reproducible where every input opens exactly as the model read it, recorded otherwise, naming
// each input it cannot show, its size and why; a re-read whose hash differs shows nothing.
func TestSafetyReproducible(t *testing.T) {
	record := newTestSafetyRestoreRecord()
	runId := NewId()
	pageEntry := NewId()
	page := "BEGIN UNTRUSTED DATA\nthe page\nEND UNTRUSTED DATA"
	record.texts[pageEntry.String()+"/content/0"] = page
	pageInput := &protocol.AutoInput{EntryId: pageEntry.Bytes(), Pointer: "/content/0", Sha256: testSafetyHash(page), Size: uint64(len(page)), Held: uint32(SafetyInputHeldWhole), Windows: 1}
	stubInput := &protocol.AutoInput{Pointer: "/results", Sha256: testSafetyHash("results"), Size: 7, Held: uint32(SafetyInputHeldStub), Windows: 1}
	entryOf := func(inputs ...*protocol.AutoInput) *SafetyVerdictEntry {
		t.Helper()
		entry, err := safetyVerdictEntryOf(&protocol.AutoVerdictBody{
			ApprovalId: NewId().Bytes(), ActionId: testSafetyHash("action"),
			Verdict: uint32(SafetyVerdictAsk), Reason: uint32(SafetyReasonRule),
			Rules:   []uint32{uint32(SafetyRuleUntrustedTarget)},
			Inputs:  inputs,
			Payload: &protocol.AutoInput{Sha256: testSafetyHash("action"), Size: 6, Held: uint32(SafetyInputHeldWhole)},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}

	missing := entryOf(pageInput)
	missing.Bytes = nil
	if shown, err := SafetyReproducible(t.Context(), record, runId, missing); shown != nil || !errors.Is(err, ErrSafetyVerdictInvalid) {
		t.Fatalf("restored without stored proof: %v", err)
	}
	reproduction, err := SafetyReproducible(t.Context(), record, runId, entryOf(pageInput))
	if err != nil || !reproduction.Reproducible || len(reproduction.Inputs) != 1 || !reproduction.Inputs[0].Shown || reproduction.Inputs[0].Text != page {
		t.Errorf("held whole: %+v, %v", reproduction, err)
	}
	reproduction, err = SafetyReproducible(t.Context(), record, runId, entryOf(pageInput, stubInput))
	if err != nil || reproduction.Reproducible || !reproduction.Inputs[0].Shown || reproduction.Inputs[1].Shown ||
		!strings.Contains(reproduction.Inputs[1].Why, "stub") || !strings.Contains(reproduction.Inputs[1].Why, "of 7 bytes") {
		t.Errorf("a stub: %+v, %v", reproduction, err)
	}
	record.texts[pageEntry.String()+"/content/0"] = "BEGIN UNTRUSTED DATA\nthe page, edited\nEND UNTRUSTED DATA"
	reproduction, err = SafetyReproducible(t.Context(), record, runId, entryOf(pageInput))
	if err != nil || reproduction.Reproducible || reproduction.Inputs[0].Shown || reproduction.Inputs[0].Text != "" {
		t.Errorf("a re-read that differs: %+v, %v", reproduction, err)
	}
	if _, err := SafetyReproducible(t.Context(), record, runId, nil); !errors.Is(err, ErrSafetyVerdictInvalid) {
		t.Errorf("no entry: %v", err)
	}
}

// The SHA-256 of text as an AutoInput holds it.
func testSafetyHash(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}

// RFC 6901 pointers: escapes, array indexes, and every pointer that names no string refused.
func TestSafetyJsonPointer(t *testing.T) {
	document := []byte(`{"content":[{"text":"first"},{"text":"second"}],"a/b":"slash","m~n":"tilde","n":7}`)
	for pointer, want := range map[string]string{"/content/1/text": "second", "/a~1b": "slash", "/m~0n": "tilde", "/content/0/text": "first"} {
		if got, ok := safetyJsonPointer(document, pointer); !ok || got != want {
			t.Errorf("%s: %q, %t", pointer, got, ok)
		}
	}
	for _, pointer := range []string{"", "content", "/n", "/content/01/text", "/content/2/text", "/content/x", "/missing", "/content"} {
		if got, ok := safetyJsonPointer(document, pointer); ok {
			t.Errorf("%s named %q", pointer, got)
		}
	}
	if _, ok := safetyJsonPointer([]byte("not json"), "/a"); ok {
		t.Error("a document that is no JSON")
	}
}
