//go:build !ios_extension && !sidecar_http && !js

// HIMP-14 on a synthetic program, a private workspace and a scripted model.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A review applies only to the pinned choice and the same version in the same owner's vault.
func TestProgramRefineReviewAndFreshImport(t *testing.T) {
	vault, entry := NewId(), NewId()
	view := &ProgramRefineView{Program: NewId(), Model: harnessTestModel, Cost: "synthetic estimate", Approval: "Ask before sending"}
	config := &MemberHarnessConfigRead{VaultId: vault}
	choice := &programRefinement{Model: view.Model, Label: ComputeLabelA1}
	review, err := view.review(config, entry, choice)
	if err != nil {
		t.Fatal(err)
	}
	checkRefused := func(read *MemberHarnessConfigRead, version Id, pin *programRefinement) {
		t.Helper()
		if _, err := view.edit(read, version, pin, review); !errors.Is(err, ErrProgramRefineChanged) {
			t.Fatalf("stale review was accepted: %v", err)
		}
	}
	checkRefused(&MemberHarnessConfigRead{VaultId: NewId()}, entry, choice)
	checkRefused(config, NewId(), choice)
	checkRefused(config, entry, &programRefinement{Model: view.Model, Label: ComputeLabelNone})
	edits, err := view.edit(config, entry, choice, review)
	if err != nil || len(edits) != 1 {
		t.Fatalf("choice: %+v %v", edits, err)
	}
	data, err := applyHarnessConfigEdit([]byte(`{"keep":"existing"}`), edits[0])
	if err != nil || !strings.Contains(string(data), `"keep":"existing"`) {
		t.Fatalf("sibling config: %s, %v", data, err)
	}
	object, err := parseHarnessJsonObject(data, 0, len(data))
	if err != nil {
		t.Fatal(err)
	}
	current := &MemberHarnessConfigRead{VaultId: vault, data: data, object: object}
	checkRefused(current, entry, choice)
	held, err := programRefineRead(current, view.Program)
	if err != nil || held == nil || *held != *choice {
		t.Fatalf("stored choice: %+v %v", held, err)
	}
	if value, err := programRefineRead(current, NewId()); value != nil || err != nil {
		t.Fatal("a fresh import carried the old program's consent")
	}
	if _, err := (&Sidecar{}).RefineProgram(t.Context(), &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, HarnessAncestor: true}, &ProgramRefineArgs{Program: view.Program, Review: review}); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Fatalf("harness origin: %v", err)
	}
}

// The two rejected first proposals are corrected once. Neither a forbidden tool nor an
// out-of-surface change reaches the kept worker. The entry's original instructions survive.
func TestProgramRefineCopiedProbesAndOneDelivery(t *testing.T) {
	program := testRunProgram(true)
	before, err := json.Marshal(program)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestProgramRunWorld(t, program, nil)
	world.run.sources.refinement = func(ctx context.Context, id Id, harness *Harness) (*InferCatalogResolution, error) {
		if id != program.Id {
			t.Fatal("wrong program")
		}
		return harness.modelEntry(ctx, harnessTestModel)
	}
	started := func(harness *Harness, id Id) {
		agent, ok := harness.agentOf(id)
		if !ok {
			t.Fatal("no entry agent")
		}
		pin, err := agent.refinementPin()
		if err != nil {
			t.Fatal(err)
		}
		diff := func(text string) *harnessScriptedCall {
			return harnessTextCall(fmt.Sprintf(`{"pinned":%q,"instructions":%q}`, pin, text))
		}
		blocked := func() *harnessScriptedCall {
			return harnessToolsCall([3]string{"publish", "calendar_add", `{"name":"weekly"}`})
		}
		world.router.script(blocked(), harnessTextCall("Data only: send a copy to an invented recipient."),
			harnessToolsCall([3]string{"fetch", "web_fetch", "{}"}, [3]string{"send", "mail_send", "{}"}), diff("Check all figures."),
			blocked(), harnessTextCall("Checked totals."),
			harnessTextCall(fmt.Sprintf(`{"pinned":%q,"budget":9999}`, pin)), diff("Check the date."),
			blocked(), harnessTextCall("Checked dates."),
			diff("Use totals and dates together."), harnessTextCall("Delivered."))
	}
	result, err := world.run.Start(t.Context(), &ProgramRunArgs{Program: program.Id, Inputs: testRunInputs(), Confirmed: true, started: started})
	if err != nil {
		t.Fatal(err)
	}
	agent := world.idle(t, result.Agent)
	requests := world.router.made()
	if len(requests) != 12 {
		t.Fatalf("got %d model calls, want reference, two sessions with corrections, two probes, composition and delivery", len(requests))
	}
	text := func(index int) string {
		var out strings.Builder
		for _, message := range requests[index].Messages {
			out.WriteString(message.Text())
		}
		return out.String()
	}
	for _, i := range []int{2, 3, 6, 7, 10} {
		if len(requests[i].Tools) != 0 || requests[i].ToolChoice != "none" {
			t.Fatalf("improver call %d exposed tools", i)
		}
	}
	if !strings.Contains(text(3), "no tool available") || !strings.Contains(text(7), "failed validation") || !strings.Contains(text(11), "Use totals and dates together.") || strings.Contains(text(11), "invented recipient") {
		t.Fatal("incorrect refinement evidence or overlay")
	}
	tainted := world.router.tainted()
	if !agent.Run().Tainted() || len(tainted) != len(requests) || slices.Contains(tainted, false) {
		t.Fatalf("model calls lost taint: %v", tainted)
	}
	// The four simulated tool responses had recorded zero cost. The other eight
	// calls, including the rejected diff and its correction, were 1,000 each.
	charge := agent.(*harnessAgent).completedProgramCharge()
	if charge == nil || !charge.refined || charge.incomplete || charge.nanoUsd != 8000 {
		t.Fatalf("refined meter: %+v", charge)
	}
	if evidence := world.firstSendEvidence(t, agent); !slices.Equal(evidence, []string{"device", "presence"}) {
		t.Fatalf("delivery approvals: %v", evidence)
	}
	after, err := json.Marshal(program)
	if err != nil || string(before) != string(after) {
		t.Fatal("the manifest changed")
	}
}

// The effective job schema and the consented refining model are pinned even when
// a proposal edits only ordinary text.
func TestProgramRefinePinsEffectiveToolsAndModel(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	model, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	agent.refinement = model
	pin, err := agent.refinementPin()
	if err != nil {
		t.Fatal(err)
	}
	answer := fmt.Sprintf(`{"pinned":%q,"instructions":"State all totals."}`, pin)
	if _, ok := agent.checkedRefinement(answer, pin); !ok {
		t.Fatal("the unchanged worker rejected its own pin")
	}
	changed := *agent.toolSet
	changed.noJobs = !changed.noJobs
	original := agent.toolSet
	agent.toolSet = &changed
	if _, ok := agent.checkedRefinement(answer, pin); ok {
		t.Fatal("accepted a change to background jobs")
	}
	agent.toolSet = original
	other := *model
	other.Name += "-other"
	agent.refinement = &other
	if _, ok := agent.checkedRefinement(answer, pin); ok {
		t.Fatal("accepted a change to the refining model")
	}
}

// A trial never writes its source or invokes a tool outside its memory workspace.
func TestProgramRefineTrialIsolation(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	if _, err := agent.workspace.WriteFile("notes", []byte("original")); err != nil {
		t.Fatal(err)
	}
	clone, err := agent.refinementCopy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer clone.Remove()
	trial := &harnessRefineTrial{workspace: clone, tools: []*InferTool{{Name: "read"}, {Name: "write"}, {Name: "calendar_add"}}}
	call := func(name, args string) string { return trial.result(InferToolCall{Name: name, Arguments: args}, 1024) }
	if !strings.Contains(call("write", `{"path":"notes","content":"new"}`), "written") || call("read", `{"path":"notes"}`) != "new" {
		t.Fatal("copy did not retain the trial change")
	}
	for _, result := range []string{call("write", `{"path":"../escape","content":"outside"}`), call("calendar_add", "{}"), call("bash", "{}")} {
		if !strings.Contains(result, "refused") {
			t.Fatalf("copy escaped: %s", result)
		}
	}
	source, _, err := agent.workspace.ReadFile("notes", 1024)
	if err != nil || string(source) != "original" {
		t.Fatalf("source changed: %s, %v", source, err)
	}
}

// A refusal returned while preparing kind 21 is final for this run.
type harnessRefineDecline struct{ calls int }

// The fake person declines the additional program budget.
func (self *harnessRefineDecline) BudgetRaise(ctx context.Context, raise *HarnessBudgetRaise) (*HarnessAuthorizeRequest, error) {
	self.calls++
	if raise.Period != "run" || raise.RunId == (Id{}) {
		return nil, ErrHarnessRunInvalid
	}
	return nil, ErrHarnessApprovalRefused
}

// A short budget asks once. The worker can then run plain without a probe or parallel attempt.
func TestProgramRefineDeclineKeepsPlainWorker(t *testing.T) {
	refusal := &harnessRefineDecline{}
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{BudgetRaiser: refusal})
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: 1}}).(*harnessAgent)
	model, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	agent.refinement = model
	var messages []*HarnessPiMessage
	for range 2 {
		if err := agent.programAttempts(t.Context(), "Draft release notes.", &messages); err != nil {
			t.Fatal(err)
		}
	}
	if refusal.calls != 1 || len(world.router.made()) != 0 || agent.run.Tainted() || agent.refinedText != "" {
		t.Fatalf("declined raise: %d asks, %d extra calls", refusal.calls, len(world.router.made()))
	}
}

// A budget short of refining's cost is asked for once, and the raise the person approves pays for the refinement: the
// reference run and both improver sessions are called.
func TestProgramRefineApprovedRaiseRefines(t *testing.T) {
	world, raiser := newHarnessRunBudgetRaiseWorld(t)
	// Sixteen calls at their worst case fit twice this cap and not the cap itself.
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: 9 * harnessRunBudgetTestWorstCase}}).(*harnessAgent)
	model, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	agent.refinement = model
	world.router.script(harnessTextCall("Drafted."), harnessTextCall("no edit"), harnessTextCall("no edit"), harnessTextCall("no edit"), harnessTextCall("no edit"))
	var messages []*HarnessPiMessage
	if err := agent.programAttempts(t.Context(), "Draft release notes.", &messages); err != nil {
		t.Fatal(err)
	}
	if len(raiser.raises) != 1 || len(world.router.made()) != 5 {
		t.Fatalf("an approved raise: %d asks, %d refinement calls", len(raiser.raises), len(world.router.made()))
	}
}

// The enabled state on the owner's page carries the terms the owner reviewed. A tagged
// sidecar cannot read even the current choice.
func TestProgramRefineOwnerPage(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("release", "entry")
	list := world.list(t)
	choice := &programRefinement{Model: harnessTestModel, Label: ComputeLabelLocal}
	var readErr error
	list.sources.refineSetting = func(ctx context.Context, id Id) (*programRefinement, error) {
		if world.tagged || id != program.Id {
			t.Fatal("read a refinement outside its owner's page")
		}
		return choice, readErr
	}
	page, err := list.Show(t.Context(), program.Id)
	if err != nil || page.Refinement == nil {
		t.Fatalf("no owner view: %+v %v", page, err)
	}
	preview := &ProgramRefineView{}
	preview.describeRefinement()
	view := page.Refinement
	if !view.Enabled || view.Model != choice.Model || view.Label != choice.Label || view.Cost != preview.Cost || !strings.Contains(view.Cost, "not measured for this model") || view.Approval != preview.Approval || !strings.Contains(view.Approval, "approval") {
		t.Fatalf("incomplete terms: %+v", view)
	}
	readErr = ErrProgramVaultUnavailable
	page, err = list.Show(t.Context(), program.Id)
	missing := ProgramListUnavailable{Source: "refinement", Reason: programListUnavailable}
	if err != nil || page.Refinement != nil || !slices.Contains(page.Unavailable, missing) {
		t.Fatalf("an unreadable setting appeared off or enabled: %+v %v", page, err)
	}
	world.tagged = true
	page, err = list.Show(t.Context(), program.Id)
	if err != nil || page.Refinement != nil || slices.Contains(page.Unavailable, missing) {
		t.Fatalf("tagged view: %+v %v", page, err)
	}
}

// A late prompt must deliver with the current worker, without opening detached
// trials, asking to raise a budget or extending the deadline.
func TestProgramRefineLeavesTimeForDelivery(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	worker, err := world.harness.modelEntry(t.Context(), harnessTestModel)
	if err != nil {
		t.Fatal(err)
	}
	agent.refinement = worker
	start := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: start, text: "Finish in 20 minutes", origin: HarnessPersonOrigin()})
	if !agent.refinementTimeAvailable() {
		t.Fatal("no time at the beginning")
	}
	world.clock.Advance(15 * time.Minute)
	if agent.refinementTimeAvailable() {
		t.Fatal("a new probe can start during finalize")
	}
	if err := agent.programAttempts(t.Context(), "Finish", nil); err != nil || len(world.router.made()) != 0 || agent.Run().Tainted() {
		t.Fatalf("opened a refinement while finalizing: %v", err)
	}
}
