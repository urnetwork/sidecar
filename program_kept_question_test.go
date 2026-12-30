//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A plan that the person is asked to keep, and their yes.
type testHarnessPlanQuestion struct {
	plan   *AgentWorkPlan
	ctx    context.Context
	accept chan struct{}
}

// A programs double that hands each question about a plan to the test, as a browser shows it to the person.
type testHarnessAskedPrograms struct {
	*testHarnessPrograms
	questions chan *testHarnessPlanQuestion
	kept      chan *AgentWorkPlan
}

func (self *testHarnessAskedPrograms) asksProgramWork() bool { return true }

func (self *testHarnessAskedPrograms) confirmProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) (func(ctx context.Context) error, error) {
	question := &testHarnessPlanQuestion{plan: plan, ctx: ctx, accept: make(chan struct{})}
	self.questions <- question
	select {
	case <-question.accept:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return func(ctx context.Context) error { return self.KeepProgramWork(ctx, programId, plan) }, nil
}

func (self *testHarnessAskedPrograms) KeepProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) error {
	self.kept <- plan
	return nil
}

// A question about a plan outlives its run, and ends once a later Go asks about another: two that stood beside each
// other would have the older plan kept where the person answers them in their order, and the newer one refused as a change of
// a version that is no longer the newest.
func TestHarnessAsksAboutTheNewestApprovedPlanAlone(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessAskedPrograms{testHarnessPrograms: &testHarnessPrograms{},
		questions: make(chan *testHarnessPlanQuestion, 4), kept: make(chan *AgentWorkPlan, 4)}
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Programs: programs})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	goes := func(callId, goal string) *testHarnessPlanQuestion {
		t.Helper()
		router.leave()
		router.script(harnessToolsCall([3]string{callId, AgentToolWorkPlan,
			`{"goal":"` + goal + `","steps":[{"id":"A","title":"Changelog","state":"todo"},{"id":"B","title":"Tag","state":"todo","after":["A"]}]}`}),
			harnessTextCall("Complete."), harnessTextCall("Complete."))
		harnessPromptIdle(t, agent, "/plan "+goal)
		events, choice := log.until(t, HarnessEventUiRequest), HarnessPlanGo
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: events[len(events)-1].UiRequest().Id, Value: &choice}); err != nil {
			t.Fatal(err)
		}
		question := <-programs.questions
		if question.plan.Goal != goal {
			t.Fatalf("asked about %q after the Go for %q", question.plan.Goal, goal)
		}
		log.until(t, HarnessEventAgentSettled)
		harnessAwaitIdle(t, agent)
		return question
	}

	first := goes("plan", "Cut a release")
	if err := first.ctx.Err(); err != nil {
		t.Fatalf("the question ended with its run: %v", err)
	}
	second := goes("again", "Cut a patch release")
	if first.ctx.Err() == nil {
		t.Fatal("the question about the earlier plan stands beside the later one's")
	}
	if err := second.ctx.Err(); err != nil {
		t.Fatalf("the later plan's question ended: %v", err)
	}
	close(second.accept)
	if plan := <-programs.kept; plan.Goal != second.plan.Goal {
		t.Fatalf("kept %q", plan.Goal)
	}
	world.clock.Advance(time.Second)
	world.harness.Close()
	if len(programs.kept) != 0 || len(programs.questions) != 0 {
		t.Fatalf("kept %d plans more and asked %d times more", len(programs.kept), len(programs.questions))
	}
}
