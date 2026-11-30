//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The app's classifier as the core's runtime (safety_host.go; SAFE-M13-04): windows go to the host as the hosts' JSON in
// calls of at most their bound and its logits come back; a refusal, an answer that does not parse and a call or load
// past its time each answer unavailable, a model loaded after its load was given up is unloaded as it lands; and
// Sidecar.SetSafetyClassifierHost makes the host the Sidecar's runtime, nil taking it away.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// An app's reduced ONNX Runtime: each window answers [3, 0], benign, unless a test sets an answer or an error; Load and
// Classify wait on hold where it is set.
type testSafetyAppHost struct {
	stateLock sync.Mutex
	loads     []string
	idsJsons  []string
	unloads   []int64
	answer    string
	err       error
	hold      chan struct{}
	// each Unload, as it comes
	unloaded chan int64
}

func newTestSafetyAppHost() *testSafetyAppHost {
	return &testSafetyAppHost{unloaded: make(chan int64, 16)}
}

func (self *testSafetyAppHost) held() chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hold
}

func (self *testSafetyAppHost) Load(modelPath string) (int64, error) {
	if hold := self.held(); hold != nil {
		<-hold
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loads = append(self.loads, modelPath)
	return int64(40 + len(self.loads)), self.err
}

func (self *testSafetyAppHost) Classify(handle int64, idsJson string) (string, error) {
	if hold := self.held(); hold != nil {
		<-hold
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.idsJsons = append(self.idsJsons, idsJson)
	if self.err != nil || self.answer != "" {
		return self.answer, self.err
	}
	windows := [][]int64{}
	if err := json.Unmarshal([]byte(idsJson), &windows); err != nil {
		return "", err
	}
	pairs := make([]string, len(windows))
	for i := range windows {
		pairs[i] = "[3,0]"
	}
	return "[" + strings.Join(pairs, ",") + "]", nil
}

func (self *testSafetyAppHost) Unload(handle int64) {
	self.stateLock.Lock()
	self.unloads = append(self.unloads, handle)
	self.stateLock.Unlock()
	self.unloaded <- handle
}

// The windows a test sends: count of them, each [CLS] 5 [SEP].
func testSafetyHostWindows(count int) [][]int64 {
	windows := [][]int64{}
	for range count {
		windows = append(windows, []int64{1, 5, 2})
	}
	return windows
}

// Load, Classify in calls of at most EngineWindowMaxCount as the hosts' JSON, the logits back in order, and Unload.
func TestSafetyHostScorerPassesWindowsAndLogits(t *testing.T) {
	host := newTestSafetyAppHost()
	settings := DefaultSafetySettings()
	settings.EngineWindowMaxCount = 2
	scorer := newSafetyHostScorer(host, settings, nil)
	handle, err := scorer.Load(context.Background(), "/models/safety/m.onnx")
	if err != nil || handle != 41 || !slices.Equal(host.loads, []string{"/models/safety/m.onnx"}) {
		t.Fatalf("the load %d, %v, %v", handle, err, host.loads)
	}
	logits, err := scorer.Classify(context.Background(), handle, testSafetyHostWindows(3))
	if err != nil || len(logits) != 3 || logits[2] != (SafetyLogits{Benign: 3, Malicious: 0}) {
		t.Fatalf("the logits %v, %v", logits, err)
	}
	if !slices.Equal(host.idsJsons, []string{"[[1,5,2],[1,5,2]]", "[[1,5,2]]"}) {
		t.Errorf("the host's calls %q", host.idsJsons)
	}
	scorer.Unload(handle)
	if !slices.Equal(host.unloads, []int64{41}) {
		t.Errorf("the unloads %v", host.unloads)
	}
}

// A host's error, an answer that does not parse or counts the wrong windows, a non-finite logit and windows a runtime
// may not be given each answer unavailable.
func TestSafetyHostScorerRefusalsAnswerUnavailable(t *testing.T) {
	cases := map[string]func(host *testSafetyAppHost){
		"an error":         func(host *testSafetyAppHost) { host.err = errors.New("the runtime refused") },
		"not JSON":         func(host *testSafetyAppHost) { host.answer = "[[3,0" },
		"too few":          func(host *testSafetyAppHost) { host.answer = "[]" },
		"three logits":     func(host *testSafetyAppHost) { host.answer = "[[3,0,1]]" },
		"something after":  func(host *testSafetyAppHost) { host.answer = "[[3,0]] []" },
		"a string logit":   func(host *testSafetyAppHost) { host.answer = `[["3",0]]` },
		"a huge logit":     func(host *testSafetyAppHost) { host.answer = "[[1e999,0]]" },
		"no logits at all": func(host *testSafetyAppHost) { host.answer = "null" },
	}
	for name, fault := range cases {
		host := newTestSafetyAppHost()
		fault(host)
		scorer := newSafetyHostScorer(host, nil, nil)
		if _, err := scorer.Classify(context.Background(), 1, testSafetyHostWindows(1)); !errors.Is(err, ErrSafetyUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	host := newTestSafetyAppHost()
	scorer := newSafetyHostScorer(host, nil, nil)
	for name, windows := range map[string][][]int64{
		"none":       {},
		"too short":  {{1}},
		"too long":   {slices.Repeat([]int64{5}, DefaultSafetySettings().WindowTokenCount+1)},
		"a negative": {{1, -5, 2}},
	} {
		if _, err := scorer.Classify(context.Background(), 1, windows); !errors.Is(err, ErrSafetyUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(host.idsJsons) != 0 {
		t.Errorf("refused windows reached the host: %q", host.idsJsons)
	}
	host.err = errors.New("no model")
	if _, err := scorer.Load(context.Background(), "/m"); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a failed load: %v", err)
	}
}

// A call past DecisionTimeout answers unavailable on the clock, and a load past EngineLoadTimeout too, the model the
// host loads after it was given up unloaded as it lands.
func TestSafetyHostScorerTimeoutsAnswerUnavailable(t *testing.T) {
	settings := DefaultSafetySettings()
	clock := newTestSafetyClock()
	host := newTestSafetyAppHost()
	host.hold = make(chan struct{})
	scorer := newSafetyHostScorer(host, settings, clock)

	classified := make(chan error, 1)
	go func() {
		_, err := scorer.Classify(context.Background(), 1, testSafetyHostWindows(1))
		classified <- err
	}()
	clock.awaitArmed(t, settings.DecisionTimeout)
	clock.Advance(settings.DecisionTimeout)
	select {
	case err := <-classified:
		if !errors.Is(err, ErrSafetyUnavailable) {
			t.Errorf("a call past its time: %v", err)
		}
	case <-time.After(testSafetyWait):
		t.Fatal("the call did not end")
	}

	loaded := make(chan error, 1)
	go func() {
		_, err := scorer.Load(context.Background(), "/m")
		loaded <- err
	}()
	clock.awaitArmed(t, settings.EngineLoadTimeout)
	clock.Advance(settings.EngineLoadTimeout)
	select {
	case err := <-loaded:
		if !errors.Is(err, ErrSafetyUnavailable) {
			t.Errorf("a load past its time: %v", err)
		}
	case <-time.After(testSafetyWait):
		t.Fatal("the load did not end")
	}
	// the host lands both: the late model goes at once
	close(host.hold)
	select {
	case handle := <-host.unloaded:
		if handle != 41 {
			t.Errorf("unloaded %d", handle)
		}
	case <-time.After(testSafetyWait):
		t.Fatal("the late model was not unloaded")
	}
}

// The Sidecar's setter makes the host its runtime: loads and windows reach the host; nil takes it away.
func TestSetSafetyClassifierHostOnTheSidecar(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	host := newTestSafetyAppHost()
	// a Sidecar that cannot make the app's store still takes the runtime
	if err := sidecar.SetSafetyClassifierHost(host); err != nil && !errors.Is(err, ErrSafetyUnavailable) {
		t.Fatal(err)
	}
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	runtime := component.Runtime()
	if runtime == nil {
		t.Fatal("no runtime after the host was set")
	}
	handle, err := runtime.Load(context.Background(), "/m")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Classify(context.Background(), handle, testSafetyHostWindows(1)); err != nil || len(host.idsJsons) != 1 {
		t.Errorf("a call: %v, %q", err, host.idsJsons)
	}
	if err := sidecar.SetSafetyClassifierHost(nil); err != nil {
		t.Fatal(err)
	}
	if component.Runtime() != nil {
		t.Error("a runtime after the host was taken away")
	}
	if _, err := component.Scoring(context.Background()); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("scoring with no host: %v", err)
	}
}
