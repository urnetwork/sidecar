//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind

package sidecar

// The mentor's order of a run's later items (harness_deadline_rank.go).

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// DUE-5. The mentor's delivery consult reorders the later items, and the run takes them in that order. An offer it
// ranks first is still not started, a name the plan lacks adds nothing, and the agent's next report in its old order
// undoes nothing. A reopened run reads the same order.
func TestHarnessDeadlineMentorRanksLater(t *testing.T) {
	plan := func(index string, done ...string) string {
		text := `{"goal":"Prepare the index","done":"The index parses","first_pass":["index"],"estimate":5,"deadline":"40 minutes","later":[{"text":"Sort it","kind":"do","why":"lookups"},{"text":"Archive it","kind":"do","why":"backup"},{"text":"Note it","kind":"do","why":"readers"},{"text":"Share it","kind":"offer","why":"others"}],"steps":[{"id":"index","title":"Index","state":"` + index + `","makes":["index.json"],"estimate":5}`
		for _, item := range []string{"Sort", "Archive", "Note", "Share"} {
			id, state := strings.ToLower(item), "todo"
			if slices.Contains(done, id) {
				state = "done"
			}
			text += `,{"id":"` + id + `","title":"` + item + ` it","state":"` + state + `","pass":"later","estimate":1,"makes":["` + id + `.json"]}`
		}
		return text + "]}"
	}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	log := harnessCollect(t, agent)
	write := func(id string) *harnessScriptedCall {
		return harnessToolsCall([3]string{"write-" + id, "write", `{"path":"` + id + `.json","content":"{}"}`})
	}
	router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan("doing")}),
		write("index"),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, plan("done")}),
		harnessTextCall("The first delivery reads well.\nLATER: [\"share\",\"gone\",\"note\",\"archive\",\"sort\"]"),
		harnessTextCall("The index is ready."),
		write("note"),
		harnessToolsCall([3]string{"noted", AgentToolWorkPlan, plan("done", "note")}),
		harnessTextCall("The note is ready."),
		write("archive"),
		harnessTextCall("The archive is ready."),
		write("sort"),
		harnessTextCall("It is sorted."),
	)
	harnessPromptIdle(t, agent, "Prepare the index in 40 minutes")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := router.made()
	if len(calls) != 12 {
		t.Fatalf("the run made %d calls", len(calls))
	}
	if asked, err := json.Marshal(calls[3].Messages); err != nil || !strings.Contains(string(asked), harnessMentorOrderLine) || !strings.Contains(string(asked), "Archive it") {
		t.Fatalf("the consult was not asked for an order: %.2000s, %v", asked, err)
	}
	for i, title := range map[int]string{5: "Note it", 8: "Archive it", 10: "Sort it"} {
		if asked, err := json.Marshal(calls[i].Messages[len(calls[i].Messages)-1]); err != nil || !strings.Contains(string(asked), "Work on just this agreed later item") || !strings.Contains(string(asked), title) {
			t.Fatalf("call %d starts %s, want %q: %v", i, asked, title, err)
		}
	}
	for i, result := range agent.delivery.results {
		// the offer keeps the first place among the later items, which no result has
		if want := []int{0, 2, 3, 4}[i]; result.Index != want || i > 0 && result.Stage != "kept" {
			t.Fatalf("result %d is %+v, want place %d", i, result, want)
		}
	}
	nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	replayed := &HarnessRun{runId: agent.run.Id(), agentId: agent.id}
	if _, err := replayed.replayWork(t.Context(), nodes, 1, world.harness.workSettings()); err != nil {
		t.Fatal(err)
	}
	reopened := &harnessAgent{id: agent.id, harness: world.harness, run: replayed}
	if err := reopened.restoreDeadline(nodes); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []*agentWorkIntent{agent.deadline.scope, reopened.deadline.scope, replayed.work.current.intent} {
		var order []string
		for _, item := range scope.Later {
			order = append(order, item.Text+":"+item.Kind)
		}
		if !slices.Equal(order, []string{"Share it:offer", "Note it:do", "Archive it:do", "Sort it:do"}) {
			t.Fatalf("the order is %v", order)
		}
	}
}

// DUE-5. The mentor's order moves pending later items among themselves and nothing else: an item under way and the
// first pass keep their places, and the person's own order stands against it.
func TestHarnessDeadlineMentorRankBounds(t *testing.T) {
	now := newHarnessTestClock().Now()
	row := func(id string, pass AgentWorkPass, state AgentWorkState) agentWorkStepState {
		return agentWorkStepState{step: AgentWorkStep{Id: id, Title: id, State: state, Pass: pass}}
	}
	for _, test := range []struct {
		name  string
		steps []string
		moved bool
		want  []string
	}{
		{name: "reorders the pending items", steps: []string{"c", "b"}, want: []string{"core", "a", "c", "b"}},
		{name: "leaves the first pass and the item under way", steps: []string{"c", "a", "core", "b"}, want: []string{"core", "a", "c", "b"}},
		{name: "stands behind the person's order", steps: []string{"c", "b"}, moved: true},
		{name: "names nothing the plan has", steps: []string{"x", "y"}},
		{name: "changes nothing", steps: []string{"b", "c"}},
	} {
		work := &agentWorkRun{revision: 3, current: &agentWorkGoal{goal: "Report", revision: 1, moved: test.moved,
			intent: &agentWorkIntent{FirstPass: []string{"core"}, Later: []agentWorkLaterItem{{Text: "a", Kind: agentWorkIntentDo}, {Text: "b", Kind: agentWorkIntentDo}, {Text: "c", Kind: agentWorkIntentOffer}}},
			steps: []agentWorkStepState{row("core", AgentWorkFirstPass, AgentWorkDone), row("a", AgentWorkLater, AgentWorkDoing),
				row("b", AgentWorkLater, AgentWorkTodo), row("c", AgentWorkLater, AgentWorkTodo)}}}
		scope := work.current.intent.clone()
		err := work.applyPlanRank(harnessPlanRank{WorkRevision: 3, Steps: test.steps}, now, scope)
		if test.want == nil {
			if !errors.Is(err, errHarnessPlanMove) || work.revision != 3 || work.current.ranked || scope.Later[1].Text != "b" {
				t.Errorf("%s: an order was taken, %v", test.name, err)
			}
			continue
		}
		var order []string
		for _, step := range work.current.steps {
			order = append(order, step.step.Id)
		}
		if err != nil || work.revision != 4 || !slices.Equal(order, test.want) {
			t.Errorf("%s: the steps are %v at revision %d, %v", test.name, order, work.revision, err)
		}
		for _, intent := range []*agentWorkIntent{scope, work.current.intent} {
			if intent.Later[0].Text != "a" || intent.Later[1].Text != "c" || intent.Later[1].Kind != agentWorkIntentOffer || intent.Later[2].Text != "b" {
				t.Errorf("%s: the agreed items are %+v", test.name, intent.Later)
			}
		}
	}
	for advice, want := range map[string][]string{
		"Good.\n  LATER: [\"b\",\"a\"]\n": {"b", "a"}, "LATER: b, a": nil, "Sort LATER: [\"b\"]": nil, "Good.": nil,
	} {
		if got := harnessMentorOrder(advice); !slices.Equal(got, want) {
			t.Errorf("%q orders %v, want %v", advice, got, want)
		}
	}
}
