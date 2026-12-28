//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind

// T25 drags and restores use the same live goal and journal as work_plan.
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

// Calls before with the number of calls the model already answered, ahead of each new one.
type testLaterRouter struct {
	*harnessScriptedRouter
	before func(int)
}

// See harnessScriptedRouter.Infer.
func (self *testLaterRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	self.before(len(self.made()))
	return self.harnessScriptedRouter.Infer(ctx, request)
}

// A run whose first pass is a report and whose later items each write a file.
type testLaterOrder struct {
	world   *harnessTestWorld
	agent   *harnessAgent
	results []HarnessPassResult
}

// The plan with these later items, in this order, each kind as given.
func testLaterOrderPlan(report string, done map[string]bool, items ...string) string {
	later, steps := []string{}, []string{fmt.Sprintf(`{"id":"report","title":"Report","state":"%s","makes":["report.json"],"estimate":4}`, report)}
	for _, item := range items {
		name, kind, _ := strings.Cut(item, ":")
		if kind == "" {
			kind = "do"
		}
		state := "todo"
		if done[name] {
			state = "done"
		}
		later = append(later, fmt.Sprintf(`{"text":"%s","kind":"%s","why":"useful"}`, name, kind))
		steps = append(steps, fmt.Sprintf(`{"id":"%s","title":"%s","state":"%s","pass":"later","estimate":1,"makes":["%s.json"]}`, strings.ToLower(name), name, state, strings.ToLower(name)))
	}
	return `{"goal":"Prepare the report","done":"The report parses","first_pass":["report"],"estimate":4,"deadline":"40 minutes","later":[` + strings.Join(later, ",") +
		`],"steps":[` + strings.Join(steps, ",") + `]}`
}

// Runs the agent through the first pass, planned with the later items of planned, and through those named in taken, in
// that order, each at its place among all of them. first is called as the first of them starts, and that one's report
// then lists the items as again does.
func testRunLaterOrder(t *testing.T, planned, again, taken []string, places []int, first func(*testLaterOrder)) *testLaterOrder {
	t.Helper()
	router := newHarnessScriptedRouter(t)
	order := &testLaterOrder{}
	hooked := &testLaterRouter{harnessScriptedRouter: router, before: func(index int) {
		// the call that starts the first later item: the plan, the write, the report, the answer and its check came before
		if index == 5 {
			first(order)
		}
	}}
	order.world = newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, &HarnessArgs{Router: hooked})
	t.Cleanup(func() { order.world.clock.Advance(time.Second) })
	order.agent = order.world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, order.agent)
	router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testLaterOrderPlan("doing", nil, planned...)}),
		harnessToolsCall([3]string{"write-report", "write", `{"path":"report.json","content":"{}"}`}),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testLaterOrderPlan("done", nil, planned...)}),
		harnessTextCall("The report is ready."),
		harnessTextCall(`[{"criterion":"report parses","met":true,"evidence":"{}"}]`),
	)
	for i, name := range taken {
		router.script(harnessToolsCall([3]string{"write-" + name, "write", fmt.Sprintf(`{"path":"%s.json","content":"{}"}`, strings.ToLower(name))}))
		if i == 0 {
			router.script(harnessToolsCall([3]string{"again", AgentToolWorkPlan, testLaterOrderPlan("done", map[string]bool{name: true}, again...)}))
		}
		router.script(harnessTextCall(name + " is ready."))
	}
	harnessPromptIdle(t, order.agent, "Prepare the report in 40 minutes")
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		var result HarnessPassResult
		if event.Type == HarnessEventLaterStep && event.Decode("later_step", &result) {
			order.results = append(order.results, result)
		}
	}
	if err := order.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := router.made()
	if want := 6 + 2*len(taken); len(calls) != want || len(order.results) != len(taken) {
		t.Fatalf("the run took %d calls for %d later items, want %d for %d", len(calls), len(order.results), want, len(taken))
	}
	for i, name := range taken {
		// the first item's report is a call of its own
		at := 5 + 2*i + min(i, 1)
		asked, err := json.Marshal(calls[at].Messages[len(calls[at].Messages)-1])
		if err != nil || !strings.Contains(string(asked), "Work on just this agreed later item") || !strings.Contains(string(asked), name) {
			t.Fatalf("later item %d is %s, want %s: %v", i+1, asked, name, err)
		}
		if result := order.results[i]; result.Stage != "kept" || result.Index != places[i] {
			t.Fatalf("%s came to %+v, want it kept at place %d", name, result, places[i])
		}
	}
	return order
}

// The later items' names in the order the plan view ranks them.
func (self *testLaterOrder) shown(t *testing.T) []string {
	t.Helper()
	card, err := self.world.harness.RunCard(t.Context(), self.agent.id, self.agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	var names, steps []string
	for _, item := range card.Later {
		names = append(names, item.Text)
	}
	for _, step := range card.Steps {
		if step.Later {
			steps = append(steps, step.Title)
		}
	}
	if !slices.Equal(names, steps) {
		t.Fatalf("the plan view ranks %q and lists %q", names, steps)
	}
	return names
}

// DUE-5. The person reorders what is left of the later work once the first pass is delivered. The item in hand keeps
// its place, nothing goes back into the first pass, and the agent's next report in its old order undoes nothing.
func TestHarnessDeadlineMoveLaterAfterDelivery(t *testing.T) {
	planned := []string{"Index", "Archive", "Notes"}
	order := testRunLaterOrder(t, planned, planned, []string{"Index", "Notes", "Archive"}, []int{1, 2, 3}, func(order *testLaterOrder) {
		card, err := order.world.harness.RunCard(t.Context(), order.agent.id, order.agent.run.Id())
		if err != nil || card.Clock.FirstReady.IsZero() {
			t.Fatalf("no first pass was delivered: %+v, %v", card, err)
		}
		for _, move := range []struct {
			step, before string
			back, taken  bool
		}{{step: "notes", before: "index"}, {step: "index"}, {step: "notes", back: true}, {step: "notes", before: "archive", taken: true}} {
			_, err := order.world.harness.RunCardAction(t.Context(), order.agent, &HarnessDeadlineParams{Agent: order.agent.id.String(), Run: card.Clock.Run, Card: true,
				Move: &HarnessPlanMove{Revision: card.Clock.Revision, WorkRevision: card.WorkRevision, Step: move.step, Before: move.before, MoveBack: move.back}})
			if (err == nil) != move.taken || err != nil && !errors.Is(err, errHarnessPlanMove) {
				t.Fatalf("moving %+v after the first pass: %v", move, err)
			}
		}
		if shown := order.shown(t); !slices.Equal(shown, []string{"Index", "Notes", "Archive"}) {
			t.Fatalf("the plan view ranks %q", shown)
		}
	})
	if shown := order.shown(t); !slices.Equal(shown, []string{"Index", "Notes", "Archive"}) {
		t.Fatalf("the agent's report put the plan view back to %q", shown)
	}
	reader := &harnessTestRunReader{journal: order.world.journal}
	nodes, err := reader.Nodes(t.Context(), order.agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	replayed := &HarnessRun{runId: order.agent.run.Id(), agentId: order.agent.id}
	if _, err := replayed.replayWork(t.Context(), nodes, 1, order.world.harness.workSettings()); err != nil {
		t.Fatal(err)
	}
	if work, intent := replayed.work.deadlinePlan(); work.Steps[2].Title != "Notes" || intent.Later[1].Text != "Notes" {
		t.Fatalf("the reopened run ranks %+v", intent.Later)
	}
}

// DUE-5. A later step that no agreed item names moves in the plan, and the agreed items keep their order. An agreed step put
// before such a one goes before the next that is agreed.
func TestHarnessDeadlineMovesAStepWithoutAnItem(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	step := func(id string, title string) string {
		return fmt.Sprintf(`{"id":"%s","title":"%s","state":"todo","pass":"later","estimate":1}`, id, title)
	}
	plan := `{"goal":"Paint","ask":"Paint the house","done":"It is blue","first_pass":["walls"],"estimate":8,"deadline":"20 minutes",` +
		`"later":[{"text":"Fence","kind":"do","why":"it can wait"},{"text":"Gate","kind":"offer","why":"it can wait"}],` +
		`"steps":[{"id":"walls","title":"Walls","state":"doing","estimate":8},` + step("fence", "Fence") + `,` + step("shed", "Shed") + `,` + step("gate", "Gate") + `]}`
	harnessWorkPrompt(t, world, value, [3]string{"paint-plan", AgentToolWorkPlan, plan})
	for _, next := range []struct {
		step, before string
		steps, items []string
	}{
		{step: "shed", before: "fence", steps: []string{"walls", "shed", "fence", "gate"}, items: []string{"Fence", "Gate"}},
		{step: "gate", before: "shed", steps: []string{"walls", "gate", "shed", "fence"}, items: []string{"Gate", "Fence"}},
		{step: "shed", steps: []string{"walls", "gate", "fence", "shed"}, items: []string{"Gate", "Fence"}},
	} {
		card, err := world.harness.RunCard(t.Context(), agent.id, agent.run.Id())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.harness.RunCardAction(t.Context(), value, &HarnessDeadlineParams{Agent: agent.id.String(), Run: card.Clock.Run, Card: true,
			Move: &HarnessPlanMove{Revision: card.Clock.Revision, WorkRevision: card.WorkRevision, Step: next.step, Before: next.before}}); err != nil {
			t.Fatalf("moving %s: %v", next.step, err)
		}
		work, intent := agent.run.work.deadlinePlan()
		steps, items := []string{}, []string{}
		for _, step := range work.Steps {
			steps = append(steps, step.Id)
		}
		for _, item := range intent.Later {
			items = append(items, item.Text)
		}
		if !slices.Equal(steps, next.steps) || !slices.Equal(items, next.items) {
			t.Fatalf("after %s moved, the steps are %q and the agreed items %q", next.step, steps, items)
		}
	}
}

// DUE-5. The agent ranks what is left of its later work again in its next report, as its mentor may have it do. An offer
// it now calls agreed work stays an offer, passed over at the place it now has.
func TestHarnessDeadlineRanksLaterAgain(t *testing.T) {
	order := testRunLaterOrder(t, []string{"Index", "Archive", "Notes", "Backup:offer"}, []string{"Backup:do", "Notes", "Index", "Archive"},
		[]string{"Index", "Notes", "Archive"}, []int{1, 3, 4}, func(*testLaterOrder) {})
	order.agent.deadline.lock.Lock()
	defer order.agent.deadline.lock.Unlock()
	names := []string{}
	for _, item := range order.agent.deadline.scope.Later {
		names = append(names, item.Text+":"+item.Kind)
	}
	if !slices.Equal(names, []string{"Index:do", "Backup:offer", "Notes:do", "Archive:do"}) {
		t.Fatalf("the run now ranks %q", names)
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
