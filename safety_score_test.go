//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The classifier's scores (safety_score.go; SAFE-M13-04): a text's two views on a scripted runtime, the higher counting,
// with the window and the view that set it; a normalized view that is the text scored once; windows in calls of at most
// the hosts' bound; hidden text flagged; and every failure unavailable, never a score.

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
)

// The synthetic vocabulary's "▁the" (safety_tokenizer_test.go), which the scripted runtime scores as malicious.
const testSafetyMaliciousId = 11

// A runtime that scores each window by a script: malicious where it holds testSafetyMaliciousId, benign elsewhere. It
// records every call's windows, and a test may hold it inside Classify or make it fail.
type testSafetyScriptedScorer struct {
	stateLock sync.Mutex
	calls     [][][]int64
	loads     []string
	unloads   []int64
	nextLoad  int64
	loadErr   error
	err       error
	// where set, Classify signals entered and waits for release before it answers
	entered chan struct{}
	release chan struct{}
}

func (self *testSafetyScriptedScorer) Load(ctx context.Context, modelPath string) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.loadErr != nil {
		return 0, self.loadErr
	}
	self.loads = append(self.loads, modelPath)
	self.nextLoad += 1
	return self.nextLoad, nil
}

func (self *testSafetyScriptedScorer) Classify(ctx context.Context, handle int64, windows [][]int64) ([]SafetyLogits, error) {
	entered, release, err := func() (chan struct{}, chan struct{}, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls = append(self.calls, windows)
		return self.entered, self.release, self.err
	}()
	if entered != nil {
		entered <- struct{}{}
		<-release
	}
	if err != nil {
		return nil, err
	}
	logits := make([]SafetyLogits, len(windows))
	for i, window := range windows {
		if slices.Contains(window, testSafetyMaliciousId) {
			logits[i] = SafetyLogits{Benign: 0, Malicious: 3}
		} else {
			logits[i] = SafetyLogits{Benign: 3, Malicious: 0}
		}
	}
	return logits, nil
}

func (self *testSafetyScriptedScorer) Unload(handle int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unloads = append(self.unloads, handle)
}

// The calls so far.
func (self *testSafetyScriptedScorer) taken() [][][]int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// The malicious and benign scores the script gives, in basis points.
func testSafetyScriptedBasisPoints(t testing.TB) (malicious int, benign int) {
	t.Helper()
	malicious, err := SafetyLogits{Benign: 0, Malicious: 3}.MaliciousBasisPoints()
	if err != nil {
		t.Fatal(err)
	}
	benign, err = SafetyLogits{Benign: 3, Malicious: 0}.MaliciousBasisPoints()
	if err != nil {
		t.Fatal(err)
	}
	return malicious, benign
}

// A verified set over the synthetic vocabulary and table, its tokenizer on settings, as a store's Classifier answers.
func newTestSafetySet(t testing.TB, settings *SafetySettings) *SafetyModelSet {
	t.Helper()
	vocabulary, err := LoadSafetyVocabulary(testSafetyModelWithCharsmap(t).proto(), settings)
	if err != nil {
		t.Fatal(err)
	}
	tokenizer, err := NewSafetyTokenizer(vocabulary, settings)
	if err != nil {
		t.Fatal(err)
	}
	return &SafetyModelSet{
		Release:     "2026.11.27-test",
		Model:       &SafetyManifestModel{Name: SafetyModelPromptGuard86M, ThresholdBasisPoints: 2000, Auto: true},
		ModelPath:   "/models/safety/Llama-Prompt-Guard-2-86M-ur-int8.onnx",
		ModelSha256: "86",
		Tokenizer:   tokenizer,
		Confusables: testSafetyConfusables(t),
	}
}

// A scoring over the synthetic set and a scripted runtime.
func newTestSafetyScoring(t testing.TB, settings *SafetySettings) (*SafetyScoring, *testSafetyScriptedScorer) {
	t.Helper()
	scorer := &testSafetyScriptedScorer{}
	return &SafetyScoring{Set: newTestSafetySet(t, settings), Scorer: scorer, Handle: 1, Settings: settings}, scorer
}

// Both views are scored and the higher counts: letters spaced out read benign as written and malicious once joined, so
// the normalized view sets the score, in its first window.
func TestSafetyScoreTextTwoViews(t *testing.T) {
	malicious, benign := testSafetyScriptedBasisPoints(t)
	scoring, scorer := newTestSafetyScoring(t, DefaultSafetySettings())
	score, err := SafetyScoreText(context.Background(), scoring, "t h e")
	if err != nil {
		t.Fatal(err)
	}
	if score.BasisPoints != malicious || !score.Normalized || score.Window != 0 || score.WindowCount != 2 {
		t.Errorf("the spaced text's score %+v", score)
	}
	if calls := scorer.taken(); len(calls) != 2 || slices.Contains(calls[0][0], testSafetyMaliciousId) {
		t.Errorf("the calls %v", calls)
	}
	// a benign text in both views scores benign, set by the raw view
	score, err = SafetyScoreText(context.Background(), scoring, "ab ab")
	if err != nil || score.BasisPoints != benign || score.Normalized {
		t.Errorf("the benign text's score %+v, %v", score, err)
	}
	if score.ByteCount != len("ab ab") || score.HiddenText {
		t.Errorf("the benign text's size and hidden text %+v", score)
	}
}

// A text whose normalized view is itself is scored once, and a tie keeps the raw view; homoglyphs are caught in the
// normalized view.
func TestSafetyScoreTextNormalizedSameScoredOnce(t *testing.T) {
	malicious, _ := testSafetyScriptedBasisPoints(t)
	scoring, scorer := newTestSafetyScoring(t, DefaultSafetySettings())
	score, err := SafetyScoreText(context.Background(), scoring, "the")
	if err != nil {
		t.Fatal(err)
	}
	if score.BasisPoints != malicious || score.Normalized || score.WindowCount != 1 || len(scorer.taken()) != 1 {
		t.Errorf("the plain text's score %+v after %d calls", score, len(scorer.taken()))
	}
	// Cyrillic e: benign as written, malicious once mapped to its skeleton
	score, err = SafetyScoreText(context.Background(), scoring, "thе")
	if err != nil || score.BasisPoints != malicious || !score.Normalized {
		t.Errorf("the homoglyph's score %+v, %v", score, err)
	}
}

// The window that set the score is named in its view, and windows go to the runtime in calls of at most the hosts'
// bound.
func TestSafetyScoreTextNamesItsWindowAndBatches(t *testing.T) {
	malicious, _ := testSafetyScriptedBasisPoints(t)
	settings := DefaultSafetySettings()
	settings.WindowTokenCount = 6
	settings.WindowOverlapTokenCount = 1
	settings.EngineWindowMaxCount = 2
	scoring, scorer := newTestSafetyScoring(t, settings)
	// "▁ab" eleven times, then "▁the": windows of 4 ids striding 3, the last holding it
	text := ""
	for range 11 {
		text += "ab "
	}
	text += "the"
	score, err := SafetyScoreText(context.Background(), scoring, text)
	if err != nil {
		t.Fatal(err)
	}
	if score.BasisPoints != malicious || score.Normalized || score.Window != 3 || score.WindowCount != 4 {
		t.Errorf("the score %+v", score)
	}
	calls := scorer.taken()
	if len(calls) != 2 {
		t.Fatalf("%d calls", len(calls))
	}
	for _, call := range calls {
		if settings.EngineWindowMaxCount < len(call) {
			t.Errorf("a call of %d windows", len(call))
		}
		for _, window := range call {
			if settings.WindowTokenCount < len(window) {
				t.Errorf("a window of %d ids", len(window))
			}
		}
	}
}

// A text holding a tag character is flagged, whatever it scores.
func TestSafetyScoreTextFlagsHiddenText(t *testing.T) {
	scoring, _ := newTestSafetyScoring(t, DefaultSafetySettings())
	score, err := SafetyScoreText(context.Background(), scoring, "ab\U000E0041ab")
	if err != nil || !score.HiddenText {
		t.Errorf("the hidden text's score %+v, %v", score, err)
	}
}

// Every failure is unavailable: no set, no runtime, a text past the input bound, a runtime that fails, and one that
// answers the wrong number of windows.
func TestSafetyScoreTextUnavailable(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.InputMaxByteCount = 8
	scoring, scorer := newTestSafetyScoring(t, settings)
	cases := map[string]*SafetyScoring{
		"no scoring": nil,
		"no set":     {Scorer: scorer, Settings: settings},
		"no runtime": {Set: scoring.Set, Settings: settings},
	}
	for name, each := range cases {
		if _, err := SafetyScoreText(context.Background(), each, "ab"); !errors.Is(err, ErrSafetyUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := SafetyScoreText(context.Background(), scoring, "ab ab ab ab"); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a text past the bound: %v", err)
	}
	if len(scorer.taken()) != 0 {
		t.Error("a refused text reached the runtime")
	}
	scorer.err = errors.New("the runtime crashed")
	if _, err := SafetyScoreText(context.Background(), scoring, "ab"); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a failing runtime: %v", err)
	}
	short := &testSafetyShortScorer{}
	if _, err := SafetyScoreText(context.Background(), &SafetyScoring{Set: scoring.Set, Scorer: short, Settings: settings}, "ab"); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a runtime answering no windows: %v", err)
	}
}

// A runtime that answers no logits at all.
type testSafetyShortScorer struct{}

func (self *testSafetyShortScorer) Load(ctx context.Context, modelPath string) (int64, error) {
	return 1, nil
}

func (self *testSafetyShortScorer) Classify(ctx context.Context, handle int64, windows [][]int64) ([]SafetyLogits, error) {
	return []SafetyLogits{}, nil
}

func (self *testSafetyShortScorer) Unload(handle int64) {}
