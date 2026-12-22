//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind

// T25 drags and restores use the same live goal and journal as work_plan.
package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A person can change the order without granting an offer, replaying an
// old plan revision, or editing the active clock.
func TestHarnessDeadlineMoveLater(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	ctx := t.Context()
	const plan = `{"goal":"Prepare the report","ask":"Write a report","asks":[{"text":"Summarize","answered":"report.json"},{"text":"List sources"}],"also":[{"text":"Compare","kind":"offer"}],"unclear":[{"text":"Language","default":"English"},{"text":"Scope","question":"How many years?"}],"done":"The report parses","first_pass":["report"],"estimate":8,"deadline":"20 minutes","later":[{"text":"Index","kind":"do","why":"navigation"},{"text":"Archive","kind":"offer","why":"backup"}],"steps":[{"id":"report","title":"Report","state":"doing","makes":["report.json"],"estimate":8},{"id":"index","title":"Index","state":"todo","pass":"later","estimate":1,"makes":["index.json"]},{"id":"archive","title":"Archive","state":"todo","pass":"later","estimate":1,"makes":["archive.json"]}]}`
	harnessWorkPrompt(t, world, value, [3]string{"report-plan", AgentToolWorkPlan, plan})
	card, err := world.harness.RunCard(ctx, agent.id, agent.run.Id())
	if err != nil || len(card.Steps) != 3 {
		t.Fatalf("plan %+v, %v", card, err)
	}
	if card.Goal != "Prepare the report" || card.Estimate != 8 || len(card.FirstPass) != 1 || card.FirstPass[0] != "report" ||
		len(card.Later) != 2 || card.Later[0].Kind != "do" || card.Later[1].Kind != "offer" || card.Later[1].Text != "Archive" || card.Later[1].Why != "backup" {
		t.Fatalf("incomplete plan %+v", card)
	}
	if card.Ask != "Write a report" || card.Done != "The report parses" || len(card.Asks) != 2 ||
		card.Asks[0].Answered != "report.json" || card.Asks[1].Text != "List sources" || card.Asks[1].Answered != "" ||
		len(card.Also) != 1 || card.Also[0].Kind != "offer" || card.Also[0].Text != "Compare" ||
		len(card.Unclear) != 2 || card.Unclear[0].Default != "English" || card.Unclear[1].Question != "How many years?" {
		t.Fatalf("incomplete intent %+v", card)
	}
	card.Asks[1].Answered = "changed on screen"
	card.Unclear[1].Question = "changed on screen"
	card.Also[0].Kind = "do"
	card.FirstPass[0] = "changed on screen"
	card.Later[1].Text = "changed on screen"
	fresh, err := world.harness.RunCard(ctx, agent.id, agent.run.Id())
	if err != nil || fresh.FirstPass[0] != "report" || fresh.Later[1].Text != "Archive" ||
		fresh.Asks[1].Answered != "" || fresh.Unclear[1].Question != "How many years?" || fresh.Also[0].Kind != "offer" {
		t.Fatal("plan changed through a stale reference")
	}
	move := &HarnessPlanMove{Revision: card.Clock.Revision, WorkRevision: card.WorkRevision, Step: "archive", Before: "index"}
	params := &HarnessDeadlineParams{Agent: agent.id.String(), Run: card.Clock.Run, Card: true, Move: move}
	for _, invalid := range []*HarnessPlanMove{
		{Revision: move.Revision, WorkRevision: move.WorkRevision, Step: "archive", MoveBack: true},
		{Revision: move.Revision, WorkRevision: move.WorkRevision, Step: "report", Before: "index"},
		{Revision: move.Revision, WorkRevision: move.WorkRevision, Step: "index", Before: "report"},
		{Revision: move.Revision + 1, WorkRevision: move.WorkRevision, Step: "archive", Before: "index"},
	} {
		params.Move = invalid
		if _, err := world.harness.RunCardAction(ctx, value, params); !errors.Is(err, errHarnessPlanMove) {
			t.Fatalf("invalid move %+v: %v", invalid, err)
		}
	}
	params.Move = move
	world.journal.stateLock.Lock()
	world.journal.gate = func(*HarnessJournalNode) error { return errors.New("no journal") }
	world.journal.stateLock.Unlock()
	if _, err := world.harness.RunCardAction(ctx, value, params); err == nil {
		t.Fatal("move survived journal refusal")
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	changed, err := world.harness.RunCardAction(ctx, value, params)
	if err != nil || changed.WorkRevision != card.WorkRevision+1 || changed.Steps[1].Id != "archive" || !changed.Clock.Due.Equal(card.Clock.Due) {
		t.Fatalf("move %+v, %v", changed, err)
	}
	if _, err := world.harness.RunCardAction(ctx, value, params); err == nil {
		t.Fatal("accepted stale card")
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(ctx, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	replayed := &HarnessRun{runId: agent.run.Id(), agentId: agent.id}
	if _, err := replayed.replayWork(ctx, nodes, 1, world.harness.workSettings()); err != nil {
		t.Fatal(err)
	}
	reopened := &harnessAgent{id: agent.id, harness: world.harness, run: replayed}
	if err := reopened.restoreDeadline(nodes); err != nil {
		t.Fatal(err)
	}
	recovered := reopened.deadline.scope
	if recovered == nil || len(recovered.Later) != 2 || recovered.Later[0].Text != "Archive" || recovered.Later[0].Kind != agentWorkIntentOffer || recovered.Done != "The report parses" {
		t.Fatalf("clock lost admitted scope: %+v", recovered)
	}
	for _, run := range []*HarnessRun{agent.run, replayed} {
		work, intent := run.work.deadlinePlan()
		if work.Steps[1].Id != "archive" || intent.Later[0].Text != "Archive" || intent.Later[0].Kind != agentWorkIntentOffer {
			t.Fatalf("drag changed a grant: %+v, %+v", work, intent)
		}
	}
}

// A dependent cut cannot jump ahead of a prerequisite left in Later.
// A valid restore never changes the checks or lengthens the deadline.
func TestHarnessDeadlineMoveBack(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	intent := &agentWorkIntent{FirstPass: []string{"core"}, Done: "tests pass", Deadline: "20 minutes", Later: []agentWorkLaterItem{
		{Text: "Index", Why: "navigation", Kind: agentWorkIntentDo},
	}}
	core := agentWorkStepState{step: AgentWorkStep{Id: "core", Title: "Core", State: AgentWorkDoing, Estimate: 4}}
	cut := agentWorkStepState{step: AgentWorkStep{Id: "index", Title: "Index", State: AgentWorkTodo, Pass: AgentWorkLater, Estimate: 5, After: []string{"core"}}}
	cut.cut = harnessStepCut(agentWorkStepState{step: AgentWorkStep{Id: "index", Pass: AgentWorkFirstPass}}, cut.step, now)
	work := &agent.run.work
	work.stateLock.Lock()
	work.revision = 3
	work.current = &agentWorkGoal{goal: "Report", revision: 1, intent: intent, steps: []agentWorkStepState{core, cut}}
	work.stateLock.Unlock()
	state := &agent.deadline
	state.lock.Lock()
	state.scope = intent.clone()
	state.cuts = []HarnessPlanCut{*cut.cut}
	reading := state.current
	state.lock.Unlock()
	move := &HarnessPlanMove{Revision: reading.Revision, WorkRevision: 3, Step: "index", MoveBack: true}
	blocked := cut
	blocked.step.After = []string{"prerequisite"}
	prerequisite := agentWorkStepState{step: AgentWorkStep{Id: "prerequisite", Title: "Import", State: AgentWorkTodo, Pass: AgentWorkLater}}
	staged := &agentWorkRun{revision: 3, current: &agentWorkGoal{goal: "Report", revision: 1, intent: intent.clone(), steps: []agentWorkStepState{core, prerequisite, blocked}}}
	if err := staged.applyPlanMove(*move, now, intent.clone()); !errors.Is(err, errHarnessPlanMove) || staged.revision != 3 || staged.current.steps[2].cut == nil {
		t.Fatalf("restored a dependent cut: %v", err)
	}
	params := &HarnessDeadlineParams{Agent: agent.id.String(), Run: agent.run.Id(), Card: true, Move: move}
	changed, err := world.harness.RunCardAction(t.Context(), value, params)
	if err != nil || len(changed.Fit.Cuts) != 0 || changed.Steps[1].Later || changed.Clock.FirstCount != 2 || changed.Clock.Due.Sub(now) != 20*time.Minute {
		t.Fatalf("restore %+v, %v", changed, err)
	}
	_, updated := work.deadlinePlan()
	if len(updated.FirstPass) != 2 || updated.FirstPass[1] != "index" || len(updated.Later) != 0 || updated.Done != intent.Done {
		t.Fatalf("scope %+v", updated)
	}
}

// DUE-15. The step the person moved back stays in the first pass: the agent
// hears of it by its id once, and a cut makes its room elsewhere.
func TestHarnessDeadlineMoveBackKeepsThePersonsPick(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	step := func(id string, pass AgentWorkPass) agentWorkStepState {
		return agentWorkStepState{step: AgentWorkStep{Id: id, Title: id, State: AgentWorkTodo, Pass: pass, Estimate: 30}}
	}
	cut := step("index", AgentWorkLater)
	cut.cut = &HarnessPlanCut{Step: "index", Why: "Least used", At: now}
	work := &agent.run.work
	work.stateLock.Lock()
	work.revision = 3
	work.current = &agentWorkGoal{goal: "Report", revision: 1, intent: &agentWorkIntent{FirstPass: []string{"core", "charts"}, Done: "It parses", Deadline: "20 minutes"},
		steps: []agentWorkStepState{step("core", AgentWorkFirstPass), step("charts", AgentWorkFirstPass), cut}}
	work.stateLock.Unlock()
	state := &agent.deadline
	state.lock.Lock()
	state.scope = work.current.intent.clone()
	state.cuts = []HarnessPlanCut{*cut.cut}
	revision := state.current.Revision
	state.lock.Unlock()
	params := &HarnessDeadlineParams{Agent: agent.id.String(), Run: agent.run.Id(), Card: true, Move: &HarnessPlanMove{Revision: revision, WorkRevision: 3, Step: "index", MoveBack: true}}
	if _, err := world.harness.RunCardAction(t.Context(), value, params); err != nil {
		t.Fatal(err)
	}
	if told := agent.restoredSteer(); !strings.HasSuffix(told, "\n[\"index\"]") || agent.restoredSteer() != "" {
		t.Fatalf("the agent hears %q", told)
	}
	current, _ := work.deadlinePlan()
	for _, id := range []string{"index", "charts"} {
		next, _ := work.deadlinePlan()
		for i := range next.Steps {
			if next.Steps[i].Id == id {
				next.Steps[i].Pass = AgentWorkLater
			}
		}
		if cuts := agent.permittedCuts(current, next, now); cuts[id] != (id == "charts") || cuts["index"] {
			t.Fatalf("cutting %s is permitted as %v", id, cuts)
		}
	}
}
