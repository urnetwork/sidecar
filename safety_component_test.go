//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A Sidecar's automatic approvals (safety_component.go; SAFE-M13-04): the component on every compute Sidecar, its inputs
// reachable; no runtime or no verified files leaving every scoring unavailable; the model loaded once its file is the
// device's verified one, reused, and unloaded when the runtime changes; and an input registered on the Sidecar's own
// runs scored through it.

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A running Sidecar of an enrolled network, with its compute components.
func newTestSafetySidecar(t *testing.T) *Sidecar {
	t.Helper()
	instance, enrollment := newTestEnrolledInstance(t)
	return newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
}

// A phone's store on a local release host, fetched, so its set is verified.
func newTestSafetyFetchedStore(t *testing.T) *SafetyModelStore {
	t.Helper()
	host := newTestSafetyReleaseHost(t)
	store := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", true), "ios/arm64", InferDeviceClassPhone, t.TempDir())
	if err := store.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	return store
}

// Every compute Sidecar holds the component and its inputs; with no runtime, or a runtime and no files, every scoring
// is unavailable.
func TestSafetyComponentOnEverySidecar(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := sidecar.SafetyInputs()
	if err != nil || inputs != component.Inputs() {
		t.Fatalf("the inputs %p, %v", inputs, err)
	}
	if component.Runtime() != nil {
		t.Error("a runtime before any is set")
	}
	if _, err := component.Scoring(context.Background()); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("scoring with no runtime: %v", err)
	}
	scorer := &testSafetyScriptedScorer{}
	if err := component.SetRuntime(scorer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := component.ScoreText(context.Background(), "ab"); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("scoring with no files: %v", err)
	}
	if err := component.Fetch(context.Background(), nil); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a fetch with no store: %v", err)
	}
	if len(scorer.loads) != 0 {
		t.Error("a model loaded with no files")
	}
}

// The model loads into the runtime only once the store verifies it, once, and again into a new runtime, the old one's
// unloaded; a store whose files are not in place is unavailable and loads nothing.
func TestSafetyComponentLoadsTheVerifiedModel(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	malicious, _ := testSafetyScriptedBasisPoints(t)

	// files not fetched: the check finds none
	host := newTestSafetyReleaseHost(t)
	unfetched := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", true), "ios/arm64", InferDeviceClassPhone, t.TempDir())
	scorer := &testSafetyScriptedScorer{}
	component.SetRuntime(scorer, unfetched)
	if _, err := component.Scoring(context.Background()); !errors.Is(err, ErrSafetyUnavailable) || len(scorer.loads) != 0 {
		t.Fatalf("before a fetch: %v, loads %v", err, scorer.loads)
	}
	if err := component.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	scoring, err := component.Scoring(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(scorer.loads, []string{scoring.Set.ModelPath}) || scoring.Handle != 1 || scoring.Set.Model.Name != SafetyModelPromptGuard22M {
		t.Errorf("the load %v, handle %d, model %s", scorer.loads, scoring.Handle, scoring.Set.Model.Name)
	}
	score, err := component.ScoreText(context.Background(), "the")
	if err != nil || score.BasisPoints != malicious || len(scorer.loads) != 1 {
		t.Errorf("a score %+v, %v after %d loads", score, err, len(scorer.loads))
	}

	other := &testSafetyScriptedScorer{}
	component.SetRuntime(other, unfetched)
	if !slices.Equal(scorer.unloads, []int64{1}) {
		t.Errorf("the first runtime's unloads %v", scorer.unloads)
	}
	if _, err := component.Scoring(context.Background()); err != nil || len(other.loads) != 1 {
		t.Errorf("the new runtime: %v, loads %v", err, other.loads)
	}
	component.SetRuntime(nil, nil)
	if !slices.Equal(other.unloads, []int64{1}) || component.Runtime() != nil {
		t.Errorf("taken away: unloads %v", other.unloads)
	}
}

// The release's switch off answers unavailable, whatever is verified.
func TestSafetyComponentSwitchOffUnavailable(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	host := newTestSafetyReleaseHost(t)
	store := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", false), "ios/arm64", InferDeviceClassPhone, t.TempDir())
	if err := store.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	scorer := &testSafetyScriptedScorer{}
	component.SetRuntime(scorer, store)
	if _, err := component.Scoring(context.Background()); !errors.Is(err, ErrSafetyUnavailable) || len(scorer.loads) != 0 {
		t.Errorf("the switch off: %v, loads %v", err, scorer.loads)
	}
}

// An item a hook registers on the Sidecar's own runs is scored through the component's runtime, and the run holds
// every input that tainted it.
func TestSafetyComponentScoresTheSidecarsRuns(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	malicious, _ := testSafetyScriptedBasisPoints(t)
	scorer := &testSafetyScriptedScorer{}
	component.SetRuntime(scorer, newTestSafetyFetchedStore(t))
	runs, err := sidecar.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId := createTestRun(t, runs)
	if err := runs.Taint(context.Background(), runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	component.Inputs().Cover(runId, 1)
	component.Inputs().Register(runId, &SafetyInputItem{Pointer: "/text", Text: "the"})
	ctx, cancel := context.WithTimeout(context.Background(), testSafetyWait)
	defer cancel()
	if err := component.Inputs().Wait(ctx, runId); err != nil {
		t.Fatal(err)
	}
	got := component.Inputs().RunInputs(runId)
	if len(got.Unknown) != 0 || len(got.Inputs) != 1 || got.Inputs[0].Score == nil || got.Inputs[0].Score.BasisPoints != malicious {
		t.Errorf("the run's inputs %+v", got)
	}
}

// The first tainted run in auto mode has the device's files fetched, off its own path: it asks, and what comes after is
// scored. A person whose mode asks, and a build that pins no classifier, fetch nothing.
func TestSafetyComponentFetchesAtTheFirstTaintedRun(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	component.settings.FetchRetryInterval, component.settings.FetchLookInterval = 0, 0
	asked, wanted := 0, false
	component.wantsFetch = func(ctx context.Context) bool {
		asked += 1
		return wanted
	}
	host := newTestSafetyReleaseHost(t)
	store := func(manifest *SafetyManifest) *SafetyModelStore {
		return newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, t.TempDir())
	}
	runs, err := sidecar.Runs()
	if err != nil {
		t.Fatal(err)
	}
	// registers one input of a new tainted run, and answers its score once the fetch it started has ended
	read := func(when string) *SafetyScore {
		t.Helper()
		runId := createTestRun(t, runs)
		if err := runs.Taint(context.Background(), runId, RunTaintUntrustedData); err != nil {
			t.Fatal(err)
		}
		component.Inputs().Cover(runId, 1)
		component.Inputs().Register(runId, &SafetyInputItem{Pointer: "/text", Text: "the"})
		ctx, cancel := context.WithTimeout(context.Background(), testSafetyWait)
		defer cancel()
		if err := component.Inputs().Wait(ctx, runId); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		component.fetches.Wait()
		got := component.Inputs().RunInputs(runId)
		if len(got.Inputs) != 1 {
			t.Fatalf("%s, the run's inputs are %+v", when, got)
		}
		return got.Inputs[0].Score
	}

	component.SetRuntime(&testSafetyScriptedScorer{}, store(&SafetyManifest{Version: safetyManifestVersion}))
	if score := read("with nothing pinned"); score != nil || asked != 0 {
		t.Fatalf("a build that pins no classifier scored %+v and read the mode %d times", score, asked)
	}
	component.SetRuntime(&testSafetyScriptedScorer{}, store(testSafetyStoreManifest(t, host, "linux/amd64", true)))
	if score := read("in ask mode"); score != nil || asked != 1 || len(host.taken()) != 0 {
		t.Fatalf("a person whose mode asks: score %+v after %d looks at the mode", score, asked)
	}
	wanted = true
	if score := read("at the first tainted run"); score != nil {
		t.Fatalf("the first run was scored before the files were here: %+v", score)
	}
	if requests := host.taken(); len(requests) == 0 {
		t.Fatal("the first tainted run in auto mode fetched nothing")
	}
	if score := read("at the second"); score == nil || asked != 2 {
		t.Fatalf("a run after the fetch has the score %+v after %d looks at the mode", score, asked)
	}
	if requests := host.taken(); len(requests) != 0 {
		t.Fatalf("files in place were asked for again: %q", requests)
	}
}

// A tainted run in ask mode has the mode read once a while, and nothing fetched. The first one after the person turns
// auto on brings the files, though it comes well within the wait that follows a fetch.
func TestSafetyComponentFetchesSoonAfterAutoIsTurnedOn(t *testing.T) {
	sidecar := newTestSafetySidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	clock := newIdentityTestClock()
	component.clock = clock
	asked, wanted := 0, false
	component.wantsFetch = func(ctx context.Context) bool {
		asked += 1
		return wanted
	}
	host := newTestSafetyReleaseHost(t)
	store := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", true), "ios/arm64", InferDeviceClassPhone, t.TempDir())
	if err := component.SetRuntime(&testSafetyScriptedScorer{}, store); err != nil {
		t.Fatal(err)
	}
	look := func() int {
		component.fetchForRun()
		component.fetches.Wait()
		return asked
	}
	if first, second := look(), look(); first != 1 || second != 1 {
		t.Fatalf("two inputs of a run in ask mode had the mode read %d and %d times", first, second)
	}
	wanted = true
	clock.advance(component.settings.FetchLookInterval)
	if component.settings.FetchRetryInterval <= component.settings.FetchLookInterval {
		t.Fatal("a look waits as long as a fetch that failed")
	}
	if count := look(); count != 2 || len(host.taken()) == 0 || !store.Ready() {
		t.Fatalf("after auto was turned on the mode was read %d times and the files are here: %t", count, store.Ready())
	}
}

// The files are fetched only where the member's mode, their device and the network all let the check decide.
func TestSafetyFetchFollowsWhoDecides(t *testing.T) {
	for _, c := range []struct {
		capable bool
		mode    testSafetyMode
		kinds   []SidecarActionKind
		want    bool
	}{
		{capable: true, mode: testSafetyMode{auto: true, acknowledged: true}, kinds: safetyAutoKinds, want: true},
		{capable: true, mode: testSafetyMode{auto: true}, kinds: safetyAutoKinds, want: true},
		{capable: true, mode: testSafetyMode{acknowledged: true}, kinds: safetyAutoKinds},
		{capable: true, mode: testSafetyMode{auto: true, err: errors.New("unread")}, kinds: safetyAutoKinds},
		{capable: true, mode: testSafetyMode{auto: true, acknowledged: true}},
		{mode: testSafetyMode{auto: true, acknowledged: true}, kinds: safetyAutoKinds},
	} {
		sources := &SafetyAutoSources{
			AutoCapable: func(memberId Id) (bool, error) { return c.capable, nil },
			Mode:        &c.mode,
			Policy:      &testSafetyPolicy{kinds: c.kinds},
		}
		if got := safetyDecidesAlone(t.Context(), NewId(), sources); got != c.want {
			t.Errorf("a device that may decide %t, mode %+v, with %d kinds allowed: fetches %t, want %t", c.capable, c.mode, len(c.kinds), got, c.want)
		}
	}
}

// The Sidecar's own approver asks its calendar component for a calendar write's facts: a request of any other kind has
// none.
func TestSafetyAutoApproverReadsCalendarFacts(t *testing.T) {
	approver, err := newTestSafetySidecar(t).SafetyAutoApprover()
	if err != nil {
		t.Fatal(err)
	}
	if approver.args.Calendar == nil {
		t.Fatal("the approver has no reader of a calendar write's facts, so every tainted one asks")
	}
	if facts, err := approver.args.Calendar(t.Context(), &StoredApprovalRequest{}); err == nil {
		t.Fatalf("a request naming no calendar write has facts: %+v", facts)
	}
}
