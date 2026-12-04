//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Each run's untrusted inputs (safety_inputs.go; SAFE-M13-04): an item a hook registers is scored once, off the turn's
// path, and kept as a score; a run tainted for a reason the daemon never saw, before this process saw it, or by a read
// no hook covered is unknown; the queue's overflow leaves an input unscored and the cache's eviction leaves the run
// unknown, each failing closed; the person's words are kept and never scored.

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// How long a test waits on the scoring worker before it fails.
var testSafetyWait = testScaled(30 * time.Second)

// Inputs over a run store on a memory instance, scored by the synthetic set on a scripted runtime.
type testSafetyInputs struct {
	inputs   *SafetyInputs
	runs     *RunStore
	instance *SidecarInstance
	scorer   *testSafetyScriptedScorer
	scoring  *SafetyScoring
	clock    *recordTestClock
}

// The inputs on settings; the scoring is unavailable where unavailable is set.
func newTestSafetyInputs(t *testing.T, settings *SafetySettings, unavailable bool) *testSafetyInputs {
	t.Helper()
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	scoring, scorer := newTestSafetyScoring(t, settings)
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs: func() (*RunStore, error) { return runs, nil },
		Scoring: func(ctx context.Context) (*SafetyScoring, error) {
			if unavailable {
				return nil, safetyUnavailable("no verified classifier in this test")
			}
			return scoring, nil
		},
		Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(inputs.Close)
	return &testSafetyInputs{inputs: inputs, runs: runs, instance: instance, scorer: scorer, scoring: scoring, clock: clock}
}

// Taints runId with untrusted data through the run store, as a hook's read does, and covers it.
func (self *testSafetyInputs) read(t *testing.T, runId Id, items ...*SafetyInputItem) {
	t.Helper()
	if err := self.runs.Taint(context.Background(), runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	self.inputs.Cover(runId, 1)
	self.inputs.Register(runId, items...)
}

// Waits for runId's inputs to settle, then reads them.
func (self *testSafetyInputs) settled(t *testing.T, runId Id) *SafetyRunInputs {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testSafetyWait)
	defer cancel()
	if err := self.inputs.Wait(ctx, runId); err != nil {
		t.Fatal(err)
	}
	return self.inputs.RunInputs(runId)
}

// A Harness hook's item and an MCP result's: each scored once, its score, entry, part and hash kept, never its text,
// and the run holding every input that tainted it. The same item read again is the same input.
func TestSafetyInputsRegisteredAndScoredOnce(t *testing.T) {
	malicious, benign := testSafetyScriptedBasisPoints(t)
	env := newTestSafetyInputs(t, DefaultSafetySettings(), false)
	runId := createTestRun(t, env.runs)
	entryId := NewId()
	page := "BEGIN UNTRUSTED DATA\nab ab\nEND UNTRUSTED DATA"
	// the Harness's hook names the session entry and the part
	env.read(t, runId, &SafetyInputItem{EntryId: &entryId, Pointer: "/content/0", Text: page, Held: SafetyInputHeldWhole})
	// an MCP result's string, by its pointer into the data
	env.read(t, runId, &SafetyInputItem{Pointer: "/text", Text: "the", Held: SafetyInputHeldHash})
	// the page read again
	env.read(t, runId, &SafetyInputItem{EntryId: &entryId, Pointer: "/content/0", Text: page, Held: SafetyInputHeldWhole})
	got := env.settled(t, runId)
	if len(got.Unknown) != 0 || got.PendingCount != 0 {
		t.Fatalf("unknown %v, %d pending", got.Unknown, got.PendingCount)
	}
	if len(got.Inputs) != 2 {
		t.Fatalf("%d inputs", len(got.Inputs))
	}
	first, second := got.Inputs[0], got.Inputs[1]
	if first.Index != 0 || first.EntryId == nil || *first.EntryId != entryId || first.Pointer != "/content/0" ||
		first.Sha256 != sha256.Sum256([]byte(page)) || first.ByteCount != len(page) || first.Held != SafetyInputHeldWhole {
		t.Errorf("the page's input %+v", first)
	}
	if first.Score == nil || first.Score.BasisPoints != benign || first.Err != nil {
		t.Errorf("the page's score %+v, %v", first.Score, first.Err)
	}
	if second.Index != 1 || second.EntryId != nil || second.Pointer != "/text" || second.Score == nil || second.Score.BasisPoints != malicious {
		t.Errorf("the result's input %+v", second)
	}
	// scored once each: the page in one call, the result in another, and nothing for the read again
	if calls := env.scorer.taken(); len(calls) != 2 {
		t.Errorf("%d calls for two inputs", len(calls))
	}
}

// Every taint reason but untrusted data read through ur leaves the run unknown, since the daemon never saw what tainted
// it; so does a run tainted by a read no hook registered, and one tainted before this process saw it untainted.
func TestSafetyInputsUnknownRuns(t *testing.T) {
	env := newTestSafetyInputs(t, DefaultSafetySettings(), false)
	for _, reason := range []RunTaintReason{RunTaintWebTool, RunTaintCoverageLapse, RunTaintConfigChanged, RunTaintInherited, RunTaintFileMissing} {
		runId := createTestRun(t, env.runs)
		env.read(t, runId, &SafetyInputItem{Pointer: "/text", Text: "ab"})
		if err := env.runs.Taint(context.Background(), runId, reason); err != nil {
			t.Fatal(err)
		}
		got := env.settled(t, runId)
		if len(got.Unknown) != 1 || !strings.Contains(got.Unknown[0], string(reason)) {
			t.Errorf("%s: unknown %v", reason, got.Unknown)
		}
	}

	// two reads, one covered
	runId := createTestRun(t, env.runs)
	env.read(t, runId, &SafetyInputItem{Pointer: "/text", Text: "ab"})
	if err := env.runs.Taint(context.Background(), runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if got := env.settled(t, runId); len(got.Unknown) != 1 || !strings.Contains(got.Unknown[0], "no hook registered") {
		t.Errorf("an unregistered read: unknown %v", got.Unknown)
	}

	// a clean run reads as holding everything, and nothing at all
	clean := createTestRun(t, env.runs)
	if got := env.inputs.RunInputs(clean); len(got.Unknown) != 0 || len(got.Inputs) != 0 {
		t.Errorf("a clean run %+v", got)
	}

	// tainted, then a restart: the new process never saw it untainted, whatever is registered after
	restartedRunId := createTestRun(t, env.runs)
	if err := env.runs.Taint(context.Background(), restartedRunId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	restarted := reopenTestRunStore(t, env.instance, env.clock)
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return restarted, nil },
		Scoring: func(ctx context.Context) (*SafetyScoring, error) { return nil, safetyUnavailable("none") },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	inputs.Cover(restartedRunId, 1)
	if got := inputs.RunInputs(restartedRunId); len(got.Unknown) != 1 || !strings.Contains(got.Unknown[0], "before this device saw it") {
		t.Errorf("after a restart: unknown %v", got.Unknown)
	}
	// a run the restarted store reads untainted is seen, and its reads count from there
	untainted := createTestRun(t, env.runs)
	if restarted.Tainted(untainted) {
		t.Fatal("the untainted run reads tainted")
	}
	if err := restarted.Taint(context.Background(), untainted, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	inputs.Cover(untainted, 1)
	if got := inputs.RunInputs(untainted); len(got.Unknown) != 0 {
		t.Errorf("a run seen untainted after the restart: unknown %v", got.Unknown)
	}

	// a store that does not answer leaves every run unknown
	broken, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return nil, ErrSidecarStoreLocked },
		Scoring: func(ctx context.Context) (*SafetyScoring, error) { return nil, safetyUnavailable("none") },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broken.Close()
	if got := broken.RunInputs(runId); len(got.Unknown) != 1 {
		t.Errorf("a store that does not answer: unknown %v", got.Unknown)
	}
}

// The queue holds at most its count and its bytes: an input past either is dropped unscored, which reads unavailable,
// never clean, while those queued are scored.
func TestSafetyInputsQueueOverflowFailsClosed(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.ScoreQueueMaxCount = 2
	settings.ScoreQueueMaxByteCount = 8
	env := newTestSafetyInputs(t, settings, false)
	env.scorer.entered = make(chan struct{})
	env.scorer.release = make(chan struct{})
	runId := createTestRun(t, env.runs)
	env.read(t, runId, &SafetyInputItem{Pointer: "/0", Text: "ab"})
	// the worker holds the first inside the runtime, so the queue is empty
	select {
	case <-env.scorer.entered:
	case <-time.After(testSafetyWait):
		t.Fatal("the worker took nothing")
	}
	// queued: 5 bytes; past the bytes: 9; queued: 7 bytes, 2 inputs; past the count
	env.read(t, runId, &SafetyInputItem{Pointer: "/1", Text: "ab ab"})
	env.read(t, runId, &SafetyInputItem{Pointer: "/2", Text: "abab"})
	env.read(t, runId, &SafetyInputItem{Pointer: "/3", Text: "ab"})
	env.read(t, runId, &SafetyInputItem{Pointer: "/4", Text: "the"})
	waiting := env.inputs.RunInputs(runId)
	if waiting.PendingCount != 3 {
		t.Fatalf("%d pending", waiting.PendingCount)
	}
	go func() {
		for range 2 {
			env.scorer.release <- struct{}{}
			<-env.scorer.entered
		}
		env.scorer.release <- struct{}{}
	}()
	got := env.settled(t, runId)
	if len(got.Inputs) != 5 || len(got.Unknown) != 0 {
		t.Fatalf("inputs %d, unknown %v", len(got.Inputs), got.Unknown)
	}
	for i, input := range got.Inputs {
		dropped := i == 2 || i == 4
		if dropped != (input.Score == nil) || dropped != errors.Is(input.Err, ErrSafetyUnavailable) {
			t.Errorf("input %d: score %+v, %v", i, input.Score, input.Err)
		}
	}
}

// Past RunInputMaxCount the oldest input is evicted and the run is unknown; past RunMaxCount the run used least
// recently is let go, unknown for good.
func TestSafetyInputsEvictionFailsClosed(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.RunInputMaxCount = 2
	settings.RunMaxCount = 2
	env := newTestSafetyInputs(t, settings, false)
	runId := createTestRun(t, env.runs)
	env.read(t, runId, &SafetyInputItem{Pointer: "/0", Text: "ab"}, &SafetyInputItem{Pointer: "/1", Text: "ab ab"})
	env.read(t, runId, &SafetyInputItem{Pointer: "/2", Text: "the"})
	got := env.settled(t, runId)
	if len(got.Inputs) != 2 || got.Inputs[0].Pointer != "/1" || len(got.Unknown) != 1 || !strings.Contains(got.Unknown[0], "evicted") {
		t.Errorf("after an eviction: %d inputs, unknown %v", len(got.Inputs), got.Unknown)
	}

	second, third := createTestRun(t, env.runs), createTestRun(t, env.runs)
	env.read(t, second, &SafetyInputItem{Pointer: "/0", Text: "ab"})
	env.read(t, third, &SafetyInputItem{Pointer: "/0", Text: "ab"})
	letGo := func(reason string) bool { return strings.Contains(reason, "let go") }
	if got := env.inputs.RunInputs(runId); !slices.ContainsFunc(got.Unknown, letGo) || len(got.Inputs) != 0 {
		t.Errorf("a run let go: %+v", got)
	}
	// it stays let go, and what it registers later changes nothing
	env.read(t, runId, &SafetyInputItem{Pointer: "/9", Text: "ab"})
	if got := env.inputs.RunInputs(runId); len(got.Unknown) == 0 || len(got.Inputs) != 0 {
		t.Errorf("a run let go took more: %+v", got)
	}
	if got := env.settled(t, third); len(got.Unknown) != 0 {
		t.Errorf("the run kept: unknown %v", got.Unknown)
	}
}

// The person's words are kept and never scored, the oldest going past their bound.
func TestSafetyInputsKeepThePersonsWordsUnscored(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.RunPersonWordsMaxByteCount = 10
	env := newTestSafetyInputs(t, settings, false)
	runId := createTestRun(t, env.runs)
	env.inputs.PersonWords(runId, "the docs")
	env.inputs.PersonWords(runId, "ab")
	env.inputs.PersonWords(runId, "far too long to keep")
	got := env.settled(t, runId)
	if !slices.Equal(got.PersonWords, []string{"the docs", "ab"}) || len(got.Inputs) != 0 {
		t.Errorf("the words %q, inputs %d", got.PersonWords, len(got.Inputs))
	}
	env.inputs.PersonWords(runId, "abcdef")
	if got := env.inputs.RunInputs(runId); !slices.Equal(got.PersonWords, []string{"ab", "abcdef"}) {
		t.Errorf("past the bound: %q", got.PersonWords)
	}
	if len(env.scorer.taken()) != 0 {
		t.Error("the person's words reached the runtime")
	}
}

// With no verified classifier, and for a text past the input bound, an input keeps no score and says why.
func TestSafetyInputsUnscoredWithoutAClassifier(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.InputMaxByteCount = 4
	env := newTestSafetyInputs(t, settings, true)
	runId := createTestRun(t, env.runs)
	env.read(t, runId, &SafetyInputItem{Pointer: "/0", Text: "ab"}, &SafetyInputItem{Pointer: "/1", Text: "ab ab ab"})
	got := env.settled(t, runId)
	if len(got.Inputs) != 2 {
		t.Fatalf("%d inputs", len(got.Inputs))
	}
	for _, input := range got.Inputs {
		if input.Score != nil || !errors.Is(input.Err, ErrSafetyUnavailable) {
			t.Errorf("input %s: %+v, %v", input.Pointer, input.Score, input.Err)
		}
	}
	if got.Inputs[1].Held != SafetyInputHeldHash {
		t.Errorf("an unspecified form reads %d", got.Inputs[1].Held)
	}
}

// Close ends the worker and leaves what is queued unscored, so a wait returns.
func TestSafetyInputsCloseLeavesQueuedUnscored(t *testing.T) {
	env := newTestSafetyInputs(t, DefaultSafetySettings(), false)
	env.scorer.entered = make(chan struct{})
	env.scorer.release = make(chan struct{})
	runId := createTestRun(t, env.runs)
	env.read(t, runId, &SafetyInputItem{Pointer: "/0", Text: "ab"}, &SafetyInputItem{Pointer: "/1", Text: "the"})
	<-env.scorer.entered
	closed := make(chan struct{})
	go func() {
		env.inputs.Close()
		close(closed)
	}()
	// the worker's lifetime has ended before the first answer comes, so it takes nothing more to the runtime
	<-env.inputs.ctx.Done()
	env.scorer.release <- struct{}{}
	select {
	case <-closed:
	case <-time.After(testSafetyWait):
		t.Fatal("close did not return")
	}
	got := env.settled(t, runId)
	if got.PendingCount != 0 || got.Inputs[1].Score != nil || !errors.Is(got.Inputs[1].Err, ErrSafetyUnavailable) {
		t.Errorf("after close: %+v", got.Inputs[1])
	}
}
