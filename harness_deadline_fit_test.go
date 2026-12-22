//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// End-to-end clock and plan fixtures use only a local scripted world.
package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The twentieth observation replaces the catalog figure for its exact key.
// Replayed measurements never count twice.
func TestHarnessDeadlineCorrectionByHostAndKind(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.controls.DeadlineEstimatePercent = 120
	plan := &AgentWorkPlan{Steps: []AgentWorkStep{{Id: "A", Title: "implement", Estimate: 10}, {Id: "B", Title: "test", Estimate: 5, After: []string{"A"}}}}
	if d := agent.correctedPath(plan); d != 18*time.Minute {
		t.Fatalf("catalog %v", d)
	}
	key := agent.durationKey(plan.Steps[0])
	for i := 0; i < 20; i++ {
		sample := harnessDurationSample{Key: key, Start: world.clock.Now(), End: world.clock.Now().Add(8 * time.Minute), Estimate: 10}
		for range 2 {
			world.harness.durations.add(fmt.Sprint(i), sample, 20)
		}
		if i < 19 && agent.correctedPath(plan) != 18*time.Minute {
			t.Fatal("the catalog correction expired before twenty steps")
		}
	}
	if d := agent.correctedPath(plan); d != 14*time.Minute {
		t.Fatalf("observed %v", d)
	}
	key.Host = "other"
	if world.harness.durations.correction(key, 20, 120) != 120 {
		t.Fatal("another host inherited a correction")
	}
}

// DUE-15 and DUE-16. The forecast includes review time and the pooled
// reserve. Cuts can only remove low-ranked leaves, preserving test dependencies.
func TestHarnessDeadlineCutOnlyOptionalLeaves(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	start := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: start, text: "in 1 day", origin: HarnessPersonOrigin()})
	steps := []AgentWorkStep{
		{Id: "core", Title: "wire login", State: AgentWorkDoing, Skeleton: true, Estimate: 600},
		{Id: "test", Title: "verify login", State: AgentWorkTodo, After: []string{"core"}, Estimate: 60},
		{Id: "oauth", Title: "alternate login", State: AgentWorkTodo, After: []string{"test"}, Estimate: 540},
	}
	work := &agent.run.work
	work.stateLock.Lock()
	work.current = &agentWorkGoal{goal: "Login", steps: []agentWorkStepState{{step: steps[0]}, {step: steps[1]}, {step: steps[2]}}}
	work.stateLock.Unlock()
	before := agent.deadlineFit(start)
	if before.Fits || before.EstimateMinutes != 1200 || before.ReviewMinutes != 144 || before.ForecastMinutes != 2000 {
		t.Fatalf("forecast %+v", before)
	}
	original, _ := work.deadlinePlan()
	after, _ := work.deadlinePlan()
	for i := range after.Steps {
		after.Steps[i].Pass = AgentWorkLater
		after.Steps[i].State = AgentWorkTodo
	}
	cuts := agent.permittedCuts(original, after, start)
	if len(cuts) != 1 || !cuts["oauth"] {
		t.Fatalf("permitted %v", cuts)
	}
	work.stateLock.Lock()
	work.current.steps[2].step.Pass = AgentWorkLater
	work.stateLock.Unlock()
	if fit := agent.deadlineFit(start); !fit.Fits || fit.EstimateMinutes != 660 {
		t.Fatalf("after cut %+v", fit)
	}
	if got := agent.deadlineSnapshot(start).Due; !got.Equal(start.Add(24 * time.Hour)) {
		t.Fatalf("cut changed deadline to %s", got)
	}
}

// DUE-26. Only choices matching the continuation rule are answered. More
// work becomes an offer. A real release choice still reaches its owner.
func TestHarnessDeadlineAgreedQuestions(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	questions := []HarnessQuestion{{Question: "Continue with the remaining steps, or stop here for now?", Options: []HarnessQuestionOption{{Label: "Continue"}, {Label: "Stop here for now"}}}}
	if agent.deadlineQuestion(questions) != nil {
		t.Fatal("unagreed plan was continued")
	}
	agent.deadline.scope = &agentWorkIntent{FirstPass: []string{"login"}}
	for _, strength := range []HarnessStrength{HarnessStrengthStrong, HarnessStrengthWeak} {
		agent.strength = strength
		if answer := agent.deadlineQuestion(questions); answer == nil || !strings.Contains(answer.Text, "Go on: the plan is agreed, due") {
			t.Fatalf("continuation %+v", answer)
		}
		if answer := agent.deadlineQuestion([]HarnessQuestion{{Question: "Should I also fix the flaky cache test?"}}); answer == nil || answer.Text != "Noted under later" {
			t.Fatalf("offer %+v", answer)
		}
		if agent.deadlineQuestion([]HarnessQuestion{{Question: "Which release?", Options: questions[0].Options}}) != nil {
			t.Fatal("a substantive choice was answered")
		}
		if agent.deadlineQuestion([]HarnessQuestion{{Question: "Shall I go on?", Options: []HarnessQuestionOption{{Label: "Continue and approve"}, {Label: "Stop"}}}}) != nil {
			t.Fatal("an authorization was inferred")
		}
	}
	items, err := world.harness.LaterItems(agent.id, agent.run.Id())
	if err != nil || len(items) != 1 || !strings.Contains(items[0], "offer") {
		t.Fatalf("offers %v, %v", items, err)
	}
	// Her card ranks the offer after the plan's own later items, once however
	// often it was asked.
	agent.run.work.stateLock.Lock()
	agent.run.work.current = &agentWorkGoal{goal: "login", intent: &agentWorkIntent{FirstPass: []string{"login"},
		Later: []agentWorkLaterItem{{Text: "docs", Why: "after login", Kind: agentWorkIntentDo}}}}
	agent.run.work.stateLock.Unlock()
	card, err := world.harness.RunCard(t.Context(), agent.id, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	if want := []HarnessCardLater{{Text: "docs", Why: "after login", Kind: agentWorkIntentDo},
		{Text: "fix the flaky cache test", Why: "Outside the agreed first pass", Kind: agentWorkIntentOffer}}; !slices.Equal(card.Later, want) {
		t.Fatalf("the card's later items %+v", card.Later)
	}
	// The taught paragraph names the rule itself: "go on" alone read as advice to
	// skip a question the person should have had.
	if !strings.Contains(harnessDeadlineGuidance, "Don't ask whether to go on with agreed work") {
		t.Fatalf("the paragraph omits the going-on rule: %q", harnessDeadlineGuidance)
	}
}

// DUE-7. A first-pass key resets the consecutive drift count. At the
// threshold one steer is issued, and continuing the same drift does not repeat it.
func TestHarnessDeadlineConsecutiveDrift(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now})
	agent.deadline.scope = &agentWorkIntent{FirstPass: []string{"login"}}
	agent.run.work.current = &agentWorkGoal{goal: "login", steps: []agentWorkStepState{{step: AgentWorkStep{Id: "login", Title: "Fix login", State: AgentWorkDoing, Makes: []string{"auth"}}}}}
	step := func(name string) string {
		call := &HarnessPiToolCall{Id: "edit", Name: "edit", Arguments: []byte(fmt.Sprintf(`{"path":%q}`, name))}
		agent.observeDeadlineDrift(NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(call)}}), nil)
		return agent.deadlineSteer(now)
	}
	for _, name := range []string{"doc", "doc", "auth/login.go", "doc", "doc"} {
		if got := step(name); got != "" {
			t.Fatalf("early steer %q", got)
		}
	}
	// the next action is the plan's own words, which the model reads as data
	if got := step("doc"); !strings.HasSuffix(got, "Next in the first pass: "+HarnessUntrustedText("the plan", "login: Fix login")) {
		t.Fatalf("missing steer %q", got)
	}
	for range 4 {
		if step("doc") != "" {
			t.Fatal("repeated steer")
		}
	}
}
