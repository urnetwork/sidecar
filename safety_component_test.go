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
