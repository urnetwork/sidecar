//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a person reads about each cut, and that it survives the journal.
package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// DUE-16. A step still running at one and a half times its estimate has the
// fit checked. The cut names the step's title, the reason and how far behind
// the forecast stood, a replayed run keeps all three, and the person's own
// Move back is shown as its opposite. The deadline stays where it was.
func TestHarnessDeadlineCutShown(t *testing.T) {
	var world *harnessTestWorld
	build := harnessLoopTool("build", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
		world.clock.Advance(90 * time.Minute)
		return &HarnessToolResult{Text: "still building", Trust: HarnessToolTrusted}, nil
	})
	world = newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], build.Name: build,
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	value := world.agent(t, nil)
	agent := value.(*harnessAgent)
	agent.strength = HarnessStrengthStrong
	log := harnessCollect(t, value)
	started := world.clock.Now()
	const plan = `{"goal":"Ship login","done":"Login works","first_pass":["form","session","oauth"],"deadline":"10 hours","estimate":294,"steps":[` +
		`{"id":"form","title":"Login form","state":"doing","estimate":60,"skeleton":true,"makes":["form.json"]},` +
		`{"id":"session","title":"Sessions","state":"todo","estimate":174,"after":["form"],"makes":["session.json"]},` +
		`{"id":"oauth","title":"OAuth login","state":"todo","estimate":60,"after":["session"],"makes":["oauth.json"]}]}`
	cut := strings.NewReplacer(`"first_pass":["form","session","oauth"]`, `"first_pass":["form","session"]`,
		`"id":"oauth","title":"OAuth login"`, `"id":"oauth","pass":"later","note":"Passwords are enough to sign in","title":"OAuth login"`).Replace(plan)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}),
		harnessToolsCall([3]string{"build", "build", `{}`}),
		harnessToolsCall([3]string{"cut", AgentToolWorkPlan, cut}), harnessTextCall("Cut."))
	harnessPromptIdle(t, value, "Build the login in 10 hours")
	var cuts []HarnessPlanCut
	collect := func() {
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			var shown HarnessPlanCut
			if event.Type == HarnessEventPlanCut && event.Decode("cut", &shown) {
				cuts = append(cuts, shown)
			}
		}
	}
	collect()
	if err := value.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	const line = "Cut: OAuth login → later; 40 min behind · Passwords are enough to sign in"
	if len(cuts) != 1 || cuts[0].Line() != line || cuts[0].Step != "oauth" || !cuts[0].At.Equal(started.Add(90*time.Minute)) {
		t.Fatalf("cuts %+v", cuts)
	}
	card, err := world.harness.RunCard(t.Context(), agent.id, agent.run.Id())
	if err != nil || !card.Fit.Fits || !strings.Contains(strings.Join(card.Lines(), "\n"), line) {
		t.Fatalf("card %+v, %v", card, err)
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(t.Context(), agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	replayed := &HarnessRun{runId: agent.run.Id(), agentId: agent.id}
	if _, err := replayed.replayWork(t.Context(), nodes, 0, world.harness.workSettings()); err != nil {
		t.Fatal(err)
	}
	reopened := &harnessAgent{id: agent.id, harness: world.harness, run: replayed}
	if err := reopened.restoreDeadline(nodes); err != nil {
		t.Fatal(err)
	}
	if len(reopened.deadline.cuts) != 1 || reopened.deadline.cuts[0].Line() != line {
		t.Fatalf("replayed cuts %+v", reopened.deadline.cuts)
	}

	move := &HarnessPlanMove{Revision: card.Clock.Revision, WorkRevision: card.WorkRevision, Step: "oauth", MoveBack: true}
	back, err := world.harness.RunCardAction(t.Context(), value, &HarnessDeadlineParams{Agent: agent.id.String(), Run: card.Clock.Run, Card: true, Move: move})
	if err != nil || len(back.Fit.Cuts) != 0 || !back.Clock.Due.Equal(started.Add(10*time.Hour)) {
		t.Fatalf("moved back %+v, %v", back, err)
	}
	cuts = nil
	world.router.script(harnessTextCall("Ready."))
	harnessPromptIdle(t, value, "Say when you are ready")
	collect()
	if len(cuts) != 1 || !cuts[0].Back || cuts[0].Line() != "Moved back: OAuth login → first pass" {
		t.Fatalf("moved back %+v", cuts)
	}
}

// DUE-15. The plan's own card, which a person approves the plan by, shows a
// cut in the one line every other surface has: the step by its title, how far
// behind it was and why.
func TestHarnessPlanFirstCardShowsTheCut(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	plan := &AgentWorkPlan{Goal: "Ship login", Steps: []AgentWorkStep{
		{Id: "form", Title: "Login form", State: AgentWorkTodo, Estimate: 60},
		{Id: "oauth", Title: "OAuth login", State: AgentWorkTodo, Pass: AgentWorkLater, Estimate: 60},
	}}
	if _, err := agent.run.work.apply(t.Context(), "plan", &agentWorkUpdate{Plan: plan}, world.clock.Now(), world.harness.workSettings()); err != nil {
		t.Fatal(err)
	}
	work := &agent.run.work
	work.stateLock.Lock()
	work.current.steps[1].cut = &HarnessPlanCut{Step: "oauth", Title: "OAuth login", Why: "Passwords are enough to sign in", BehindMinutes: 40, At: world.clock.Now()}
	work.stateLock.Unlock()
	const line = "\nCut: OAuth login → later; 40 min behind · Passwords are enough to sign in\n"
	if _, card := agent.currentPlan(); !strings.Contains(card, line) || strings.Count(card, "Cut") != 1 {
		t.Fatalf("the plan's card says %q", card)
	}
}
