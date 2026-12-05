//go:build !ios_extension && !sidecar_http && !js

// A local ask persists even if the call is canceled. A stop made while an ordinary
// action is scored also takes priority over the eventual verdict and its limits.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Publishes an ask on the first payload classification call, before the benign
// scorer returns. It is local to the test's scoring instance.
type testSafetyAskDuringScoring struct {
	SafetyScorer
	once sync.Once
	ask  func()
}

// Runs the consent transition between the decision's early flag read and its
// final admission without relying on scheduling or sleeps.
func (self *testSafetyAskDuringScoring) Classify(ctx context.Context, handle int64, windows [][]int64) ([]SafetyLogits, error) {
	self.once.Do(self.ask)
	return self.SafetyScorer.Classify(ctx, handle, windows)
}

// A separate request's ask stops an in-flight clean verdict in the same run,
// without taking device capacity or affecting another run.
func TestSafetyAutoOkAskDuringScoringStopsCleanVerdict(t *testing.T) {
	testSafetyAskWhileDeciding(t, false)
}

// The same stop takes priority when another ordinary run fills the local
// minute limit while the first payload is scoring.
func TestSafetyAutoOkAskDuringScoringTakesPriorityOverFullLimit(t *testing.T) {
	testSafetyAskWhileDeciding(t, true)
}

// Keeps the scoring order deterministic in the open and full device cases.
func testSafetyAskWhileDeciding(t *testing.T, fillMinute bool) {
	t.Helper()
	ctx := t.Context()
	settings := DefaultSafetySettings()
	if fillMinute {
		settings.MinuteAutoMaxCount = 1
	}
	env := newTestSafetyAutoEnv(t, settings)
	siblingRunId := createTestRun(t, env.runs)
	env.read(t, siblingRunId, &SafetyInputItem{Pointer: "/text", Text: "ab ab"})
	env.settled(t, siblingRunId)
	siblingArgs := *env.args
	siblingArgs.RunId = siblingRunId
	const (
		reviewHost = "observatory.example"
		reviewUrl  = "https://observatory.example/schedule"
	)
	reviewDestination, err := SafetyFetchDestination(reviewHost)
	if err != nil {
		t.Fatal(err)
	}
	reviewAction, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionFetchUnlistedUrl), Version: canonicalActionVersionCompute,
		Host: reviewHost, Url: reviewUrl, TaintReasons: []string{string(RunTaintUntrustedData)},
		Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
	})
	if err != nil {
		t.Fatal(err)
	}
	reviewArgs := *env.args
	reviewArgs.Action, reviewArgs.Destination, reviewArgs.Payload = reviewAction.Action, reviewDestination, reviewUrl

	var review, sibling *SafetyVerdict
	scoring := *env.scoring
	scoring.Scorer = &testSafetyAskDuringScoring{
		SafetyScorer: env.scoring.Scorer,
		ask: func() {
			if fillMinute {
				sibling = SafetyAutoOk(ctx, &siblingArgs, env.sources)
			}
			review = SafetyAutoOk(ctx, &reviewArgs, env.sources)
		},
	}
	inFlightSources := *env.sources
	inFlightSources.Classifier = &testSafetyClassifier{scoring: &scoring}

	verdict := SafetyAutoOk(ctx, env.args, &inFlightSources)
	if review == nil || review.Verdict != SafetyVerdictAsk || review.Reason != SafetyReasonRule || !review.AutoMode ||
		!slices.Equal(review.Rules, []SafetyRule{SafetyRuleNewDestination}) {
		t.Fatalf("the unfamiliar destination did not require review: %+v", review)
	}
	if verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonRunFlagged || !verdict.AutoMode ||
		verdict.Payload == nil || verdict.Payload.Score == nil || verdict.Score >= verdict.Threshold {
		t.Fatalf("the ordinary scored action did not stay pending after the ask: %+v", verdict)
	}
	if run, err := env.runs.Get(env.runId); err != nil || !run.AutoFlagged || run.AutoApprovalCount != 0 {
		t.Fatalf("the stored run did not retain only its stop flag: %+v, %v", run, err)
	}
	counts, err := env.limits.Check(env.runId)
	wantCounts := SafetyLimitCounts{}
	if fillMinute {
		wantCounts.MinuteCount, wantCounts.DayCount = 1, 1
		if !errors.Is(err, ErrSafetyLimit) {
			t.Fatalf("the separate run did not fill the device minute: %+v, %v", counts, err)
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		sibling = SafetyAutoOk(ctx, &siblingArgs, env.sources)
	}
	if counts == nil || *counts != wantCounts {
		t.Fatalf("the ask or stopped verdict consumed approval capacity: %+v, want %+v", counts, wantCounts)
	}
	if sibling == nil || sibling.Verdict != SafetyVerdictAllow || sibling.Reason != SafetyReasonClean ||
		sibling.RunCount != 1 || sibling.DayCount != 1 {
		t.Fatalf("the unrelated ordinary run lost eligibility: %+v", sibling)
	}
}

// Cancels the caller at the point the destination is found to need review.
type testSafetyCancelOnDestinationReview struct {
	cancel context.CancelFunc
}

// Cancels after the input scores have been read, just before the local ask.
func (self *testSafetyCancelOnDestinationReview) Known(_ Id, _ *SafetyDestination, _ []string) (bool, error) {
	self.cancel()
	return false, nil
}

// Cancellation does not discard a local stop discovered while considering a
// benign action. The stop is both visible immediately and saved for reopening.
func TestSafetyAutoOkCancelledAskStillStopsRun(t *testing.T) {
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sources := *env.sources
	sources.Known = &testSafetyCancelOnDestinationReview{cancel: cancel}

	verdict := SafetyAutoOk(ctx, env.args, &sources)
	if !errors.Is(ctx.Err(), context.Canceled) || verdict.Verdict != SafetyVerdictAsk ||
		verdict.Reason != SafetyReasonRule || !verdict.AutoMode ||
		!slices.Equal(verdict.Rules, []SafetyRule{SafetyRuleNewDestination}) ||
		len(verdict.Inputs) != 1 || verdict.Inputs[0].Score == nil {
		t.Fatalf("the canceled call did not reach review with scored inputs: %+v, %v", verdict, ctx.Err())
	}
	if !env.runs.autoFlaggedInMemory(env.runId) {
		t.Fatal("the local stop was not published when the call canceled")
	}
	reopened := reopenTestRunStore(t, env.instance, env.clock)
	if run, err := reopened.Get(env.runId); err != nil || !run.AutoFlagged || run.AutoApprovalCount != 0 {
		t.Fatalf("the canceled ask did not save its stop without counting: %+v, %v", run, err)
	}
	if counts, err := env.limits.Check(env.runId); err != nil || counts == nil || *counts != (SafetyLimitCounts{}) {
		t.Fatalf("the canceled ask consumed approval capacity: %+v, %v", counts, err)
	}
	if repeat := SafetyAutoOk(t.Context(), env.args, env.sources); repeat.Verdict != SafetyVerdictAsk ||
		repeat.Reason != SafetyReasonRunFlagged {
		t.Fatalf("a later clean action did not see the stop: %+v", repeat)
	}
}

// The final run-file admission refuses after a write-ahead stop, both before
// persistence and when a reopened store reads only the saved flag.
func TestRunStoreDoesNotTakeAutomaticApprovalAfterStop(t *testing.T) {
	ctx := t.Context()
	env := newTestSafetyLimits(t, DefaultSafetySettings())
	runId := createTestRun(t, env.runs)
	if _, err := env.limits.Take(ctx, runId); err != nil {
		t.Fatal(err)
	}
	// The stop is visible before FlagAuto has completed its file write.
	env.runs.flagAutoInMemory(runId)
	if count, err := env.runs.TakeAutoApproval(ctx, runId, env.settings.RunAutoMaxCount); !errors.Is(err, errRunAutoFlagged) || count != 1 {
		t.Fatalf("final admission before the stop has persisted: %d, %v", count, err)
	}
	if err := env.limits.Flag(ctx, runId); err != nil {
		t.Fatal(err)
	}

	env.restart(t)
	if count, err := env.runs.TakeAutoApproval(ctx, runId, env.settings.RunAutoMaxCount); !errors.Is(err, errRunAutoFlagged) || count != 1 {
		t.Fatalf("final admission after reopening the flagged run: %d, %v", count, err)
	}
	if count, err := env.runs.AutoApprovalCount(runId); err != nil || count != 1 {
		t.Fatalf("the stopped run's stored count changed: %d, %v", count, err)
	}
}
