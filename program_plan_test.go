//go:build !js && !ios_extension && !sidecar_http

// Personal selections on imported, derived and scheduled programs (§30.11).
package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Even a trusted exported definition with a picked marker does not grant
// authority on import. The person must pick from the current local list.
func TestProgramImportNamingPlanAsks(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	program := testImportProgram()
	program.Agents[0].Spec.Model = "chatgpt-example"
	program.Agents[0].planModelPicked = true
	data := testImportFile(t, program, nil)
	sheet := world.review(t, data)
	if !slices.ContainsFunc(sheet.Agents, func(row ProgramImportSheetAgent) bool {
		return row.Name == "lead" && row.PlanChoice && row.ModelRefused
	}) {
		t.Fatal("kept the archive's choice")
	}
	choices := testImportChoices()
	if _, err := world.importer.Import(t.Context(), sheet.ReviewId, choices, true); !errors.Is(err, ErrProgramImportModelChoice) {
		t.Fatalf("generic confirmation: %v", err)
	}
	sheet = world.review(t, data)
	choices.Models["lead"] = testImportOtherModel
	result, err := world.importer.Import(t.Context(), sheet.ReviewId, choices, true)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.store.program(result.ProgramId)
	if stored.Agents[0].Spec.Model != testImportOtherModel || stored.Agents[0].planModelPicked {
		t.Fatal("did not save the local choice")
	}
}

// The signed body binds the exact choice. Neither a previous program's
// selection nor a stale marker for a changed model survives a new save.
func TestProgramDerivedNamingPlanAsksAtSave(t *testing.T) {
	program := testRunProgram(true)
	parent := NewId()
	program.Kind = ProgramKindDerived
	program.Parent = &parent
	program.Agents[0].Spec.Model = "grok-example"
	program.Agents[0].planModelPicked = true
	if err := programPlanSelections(program, nil, RecordSourceApprover, nil); !errors.Is(err, ErrProgramPlanChoice) {
		t.Fatal("inherited the parent's choice")
	}
	asks := ProgramPlanChoices(program)
	if len(asks) != 1 || asks[0].Agent != "lead" || asks[0].Model != "grok-example" {
		t.Fatalf("wrong choices: %+v", asks)
	}
	old, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	if err := programPlanSelections(program, nil, RecordSourceApprover, map[string]string{"lead": "grok-example"}); err != nil {
		t.Fatal(err)
	}
	body, err := programBodyOf(program, nil, DefaultProgramSettings())
	if err != nil || !body.GetAgents()[0].GetPlanModelPicked() || bytes.Equal(body.ManifestSha256, old[:]) {
		t.Fatalf("unsigned selection: %v", err)
	}
	replayed, err := programFromBody(body, DefaultProgramSettings())
	if err != nil || checkProgramPlans(replayed) != nil {
		t.Fatalf("did not replay: %v", err)
	}
	next := replayed.clone()
	next.Favorite = true
	if err := programPlanSelections(next, replayed, RecordSourceApprover, nil); err != nil || !next.Agents[0].planModelPicked {
		t.Fatal("lost a personal edit")
	}
	next.Agents[0].Spec.Model = "chatgpt-different"
	if err := programPlanSelections(next, replayed, RecordSourceApprover, nil); !errors.Is(err, ErrProgramPlanChoice) {
		t.Fatal("silently changed the selected plan")
	}
	body.Agents[0].PlanModelPicked = false
	if _, err := programFromBody(body, DefaultProgramSettings()); err == nil {
		t.Fatal("ignored manifest mismatch")
	}
}

// A selection cannot be changed after the person approved the preview.
// A new preview with no choices also forgets the previous answers.
func TestProgramEditorPlanSelectionSnapshot(t *testing.T) {
	program := testRunProgram(true)
	agent := &program.Agents[0]
	agent.Spec.Model = "chatgpt-example"
	if !agent.programEditorPlan() {
		t.Fatal("personal model missing from the preview")
	}
	choices := map[string]string{agent.Spec.Name: agent.Spec.Model}
	args := &ProgramPutArgs{Program: program, Source: RecordSourceApprover, Confirmed: true}
	args.programEditorSelections(choices)
	choices[agent.Spec.Name] = "grok-example"
	if err := programPlanSelections(program, nil, args.Source, args.PlanModels); err != nil {
		t.Fatalf("the caller changed the reviewed model: %v", err)
	}
	args.programEditorSelections(nil)
	if err := programPlanSelections(program, nil, args.Source, args.PlanModels); !errors.Is(err, ErrProgramPlanChoice) {
		t.Fatal("carried authorization to another preview")
	}
}

// The additional warning is shown once, irrespective of the agent count.
func TestScheduleCardCarriesThePlanLine(t *testing.T) {
	card := &ProgramStandingApproval{Agents: []*ProgramStandingAgent{{Name: "one", Model: "engy-example"}}}
	if slices.Contains(card.Lines(), ProgramPlanScheduleWarning) {
		t.Fatal("unexpected warning")
	}
	card.Agents = append(card.Agents, &ProgramStandingAgent{Name: "two", Model: "grok-example"}, &ProgramStandingAgent{Name: "three", Model: "chatgpt-example"})
	if strings.Count(strings.Join(card.Lines(), "\n"), "Nobody is watching these runs. Your plan's terms apply, and following them is up to you.") != 1 {
		t.Fatal("missing or repeated warning")
	}
}

// A scheduled failure reaches the terminal callback with a bounded notice.
// A later prompt or retry cannot reserve any work on this execution.
func testScheduledPlanRefusal(t *testing.T, failure error, want error) {
	t.Helper()
	scheduled := &programScheduledRun{}
	scheduled.life.started = true
	scheduled.life.changed = make(chan struct{}, 1)
	if err := scheduled.enter(); err != nil {
		t.Fatal(err)
	}
	if stop := scheduled.stopPlan("engy-example", failure); stop != nil {
		t.Fatal("changed an unrelated run")
	}
	if stop := scheduled.stopPlan("chatgpt-example", failure); !errors.Is(stop, want) {
		t.Fatalf("notice: %v", stop)
	}
	if scheduled.enter() == nil {
		t.Fatal("retry admitted")
	}
	scheduled.leave(ErrProgramScheduledStopped)
	if err := scheduled.wait(t.Context()); !errors.Is(err, want) || strings.Contains(err.Error(), "private-reason") {
		t.Fatalf("terminal report: %v", err)
	}
}

// A standing preference to wait is only for attended calls.
func TestScheduledPlanLimitStopsAndTells(t *testing.T) {
	testScheduledPlanRefusal(t, &InferError{Code: InferErrorPlanLimit, Message: "private-reason", planWait: true}, ErrScheduledPlanLimit)
}

// Ending a login stops a run before or during its model call.
func TestScheduledPlanLoginEndedStopsAndTells(t *testing.T) {
	testScheduledPlanRefusal(t, &InferError{Code: InferErrorPlanNotAllowed, Message: "private-reason"}, ErrScheduledPlanEnded)
	testScheduledPlanRefusal(t, ErrPlanNotConnected, ErrScheduledPlanEnded)
}

// An earlier import may contain a reserved prefix. A new login on the
// device never authorizes that program by itself.
func TestProgramPlanNotPickedRefused(t *testing.T) {
	program := testRunProgram(true)
	program.Agents[1].Spec.Model = "chatgpt-example"
	world := newTestProgramRunWorld(t, program, nil)
	_, err := world.run.Start(t.Context(), &ProgramRunArgs{Program: program.Id, Inputs: testRunInputs(), Confirmed: true})
	if !errors.Is(err, ErrProgramPlanChoice) {
		t.Fatalf("unchecked model: %v", err)
	}
	world.nothingStarted(t, "personal plan")
}

// A text to keep names each agent whose personal plan the person chooses again, so that an app asks before it saves.
func TestProgramTextsToKeepNameTheirPlans(t *testing.T) {
	onPlan, onNone := testRunProgram(true), testRunProgram(true)
	onPlan.Agents[0].Spec.Model = "grok-example"
	texts := (&ProgramUncheckedVersion{Unchecked: &ProgramVersion{EntryId: NewId(), Program: onPlan}, Checked: &ProgramVersion{EntryId: NewId(), Program: onNone}}).texts()
	if len(texts) != 2 || !texts[0].Unchecked || len(texts[0].Plans) != 1 || texts[0].Plans[0] != (ProgramPlanChoice{Agent: "lead", Model: "grok-example"}) {
		t.Fatalf("the texts: %+v", texts)
	}
	if texts[1].Unchecked || len(texts[1].Plans) != 0 {
		t.Errorf("the checked text names %+v", texts[1].Plans)
	}
}
