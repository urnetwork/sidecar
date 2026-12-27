//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The model an approval lets an agent move to (approval_compute_fallback.go).

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"
)

// The card names the model an agent moves to with the disclosure it acknowledges, and a card without one keeps the
// bytes it had.
func TestStandingApprovalNamesFallback(t *testing.T) {
	legacy, err := testStandingApproval().Body(nil)
	if err != nil || bytes.Contains(legacy, []byte("fallback")) {
		t.Fatalf("a card with no fallback reads %s, %v", legacy, err)
	}
	card := testStandingApproval()
	fallback := ProgramStandingFallback{Model: "third/model-c", Label: "none", DisclosureId: "inference:third", DisclosureVersion: 2}
	card.Agents[0].Fallback = fallback
	body, err := card.Body(nil)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ParseProgramStandingBody(body, nil)
	if err != nil || read.Agents[0].Fallback != fallback || read.Agents[1].Fallback != (ProgramStandingFallback{}) {
		t.Fatalf("the signed body reads back as %+v, %v", read, err)
	}
	const want = "Agent entry moves to model third/model-c, label none, when its checks keep failing, acknowledging disclosure inference:third version 2 for these runs alone"
	if !slices.Contains(read.Lines(), want) {
		t.Fatalf("the card reads %q", read.Lines())
	}
	if widens := ProgramStandingWidens(testStandingApproval(), read); len(widens) != 1 || !bytes.Contains([]byte(widens[0]), []byte(want)) {
		t.Fatalf("a new fallback widens the approval as %q", widens)
	}
	for _, bad := range []ProgramStandingFallback{
		{Model: card.Agents[0].Model, Label: "A1"}, {Model: "third/model-c"}, {Model: "third/model-c", Label: "secret"}, {Label: "A1"},
		{Model: "third/model-c", Label: "none"}, {Model: "third/model-c", Label: "none", DisclosureId: "inference:third"},
		{Model: "third/model-c", Label: "A1", DisclosureId: "inference:third", DisclosureVersion: 2},
	} {
		card.Agents[0].Fallback = bad
		if _, err := card.Body(nil); !errors.Is(err, ErrProgramActionInvalid) {
			t.Fatalf("a card took the fallback %+v: %v", bad, err)
		}
	}
}

// A scheduled run moves to the fallback its approval names, under the label it was approved with, and to no other.
func TestScheduledRunMovesToApprovedFallback(t *testing.T) {
	const fallback = "engy-second-high"
	for _, tc := range []struct {
		approved ProgramStandingFallback
		moves    bool
	}{
		{approved: ProgramStandingFallback{Model: fallback, Label: string(ComputeLabelA1)}, moves: true},
		{approved: ProgramStandingFallback{Model: fallback, Label: string(ComputeLabelAp)}},
		{},
	} {
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "second", ComputeLabelA1, InferEffortHigh))
		agent := newHarnessTestWorld(t, router, nil, nil).agent(t, &HarnessAgentSpec{Fallback: fallback}).(*harnessAgent)
		start := testScheduledOrigin()
		start.Approval.Agents = []*ProgramStandingAgent{{Name: agent.spec.Name, Model: harnessTestModel, Label: string(ComputeLabelA1), Fallback: tc.approved}}
		schedule := start.origin()
		agent.run.schedule = schedule
		if err := agent.SetModel("engy-glm-5.2-low"); !errors.Is(err, ErrProgramScheduleRefused) {
			t.Fatalf("a scheduled run took a model nobody approved: %v", err)
		}
		if model := agent.scheduledContext(t.Context()).Value(programScheduledModelKey{}); model != nil {
			t.Fatalf("before any move the run's calls are held to %v", model)
		}
		err := agent.SetModel(fallback)
		if !tc.moves {
			if !errors.Is(err, ErrProgramScheduleRefused) {
				t.Fatalf("a run approved with the fallback %+v moved: %v", tc.approved, err)
			}
			continue
		}
		if model := agent.scheduledContext(t.Context()).Value(programScheduledModelKey{}); err != nil || model != fallback {
			t.Fatalf("after the move the run's calls are held to %v: %v", model, err)
		}
	}
}

// The fallback's disclosure is acknowledged at its approved version, for the scheduled run alone.
func TestScheduledFallbackDisclosure(t *testing.T) {
	const fallback = "fallback/model"
	world := newTestDisclosureAckWorld(t)
	start := testScheduledOrigin()
	start.Approval.Agents[1].Fallback = ProgramStandingFallback{Model: fallback, Label: string(ComputeLabelNone), DisclosureId: "inference:engy", DisclosureVersion: 1}
	run := start.origin()
	if err := world.check.Require(run.modelContext(t.Context(), fallback), "inference:engy", ""); err != nil {
		t.Fatalf("the approved fallback still asks: %v", err)
	}
	if err := world.check.Require(t.Context(), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("the approval acknowledged the disclosure for the person: %v", err)
	}
	if err := world.check.Require(testScheduledOrigin().origin().modelContext(t.Context(), fallback), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("a run approved with no fallback was let call one: %v", err)
	}
	testDisclosureSetVersion(world.source.policy, "inference:engy", 2, world.clock.Now().Add(-time.Hour), 14)
	world.source.policy = testDisclosurePolicyCopy(world.source.policy)
	if err := world.check.Require(run.modelContext(t.Context(), fallback), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("a newer disclosure passed as the approved one: %v", err)
	}
}
