//go:build !ios_extension && !sidecar_http

// The first-write decision's strength, resolved tier, and native Work inputs.
package sidecar

import (
	"strings"
	"testing"
	"time"
)

// BOT-14. The strong prompt says what a plan and a final message tell the person; the weak prompt leaves both to the
// model.
func TestHarnessIntentGuidanceIsTheStrongPrompts(t *testing.T) {
	strong := harnessStrengthSkillText(HarnessStrengthStrong, "the skill")
	for _, taught := range []string{"beyond their words", "ask only what blocks you", "what was decided for the person", "what you offer next"} {
		if !strings.Contains(strong, taught) {
			t.Errorf("the strong prompt does not say %q", taught)
		}
	}
	if strings.Contains(harnessStrengthSkillText(HarnessStrengthWeak, "the skill"), harnessIntentGuidance) {
		t.Error("the weak prompt carries the strong prompt's paragraph on intent")
	}
}

// An admitted Weak dispatch makes intent optional. Missing and unmeasured dispatches are Strong.
func TestHarnessIntentGateDispatchMode(t *testing.T) {
	tool := &harnessTestTool{name: "write", tier: HarnessToolTierWrite}
	spec := harnessTestSpec(tool, true, HarnessProfileLocal)
	weak := &InferCatalogEntry{HarnessStrength: HarnessStrengthWeak}
	cases := []struct {
		name       string
		dispatched *inferDispatchedCall
		required   bool
	}{
		{name: "no dispatch", required: true},
		{name: "missing entry", dispatched: &inferDispatchedCall{name: "model"}, required: true},
		{name: "unmeasured", dispatched: &inferDispatchedCall{name: "model", entry: &InferCatalogEntry{}}, required: true},
		{name: "strong", dispatched: &inferDispatchedCall{name: "model", entry: &InferCatalogEntry{HarnessStrength: HarnessStrengthStrong}}, required: true},
		{name: "incomplete weak", dispatched: &inferDispatchedCall{entry: weak}, required: true},
		{name: "admitted weak", dispatched: &inferDispatchedCall{name: "model", entry: weak}},
	}
	for _, test := range cases {
		var want error
		if test.required {
			want = errHarnessIntentPlanRequired
		}
		if err := harnessCheckWriteWithoutIntent(test.dispatched, HarnessToolTierWrite, spec, tool); err != want {
			t.Errorf("%s: got %v, want %v", test.name, err, want)
		}
	}
	if errHarnessIntentPlanRequired.Error() != "write what you understood first: work_plan's goal and done" {
		t.Fatalf("refusal: %s", errHarnessIntentPlanRequired)
	}
	for _, tier := range []string{HarnessToolTierRead, HarnessToolTierOutward} {
		if err := harnessCheckWriteWithoutIntent(nil, tier, spec, tool); err != nil {
			t.Errorf("effective tier %s: %v", tier, err)
		}
	}
}

// A Strong model can submit its native Work plan before the other W tools.
func TestHarnessIntentGateNativeWorkPlan(t *testing.T) {
	plan := &harnessWorkTool{name: AgentToolWorkPlan}
	items := &harnessWorkTool{name: AgentToolWorkItems}
	planSpec := harnessTestSpec(plan, true, HarnessProfileLocal)
	cases := []struct {
		name string
		spec *HarnessToolSpec
		tool HarnessTool
		want error
	}{
		{name: "native plan", spec: planSpec, tool: plan},
		{name: "native items", spec: harnessTestSpec(items, true, HarnessProfileLocal), tool: items, want: errHarnessIntentPlanRequired},
		{name: "same name", spec: planSpec, tool: &harnessTestTool{name: AgentToolWorkPlan}, want: errHarnessIntentPlanRequired},
		{name: "wrong native tool", spec: planSpec, tool: items, want: errHarnessIntentPlanRequired},
		{name: "untrusted spec", spec: harnessTestSpec(plan, false, HarnessProfileLocal), tool: plan, want: errHarnessIntentPlanRequired},
		{name: "wrong spec", spec: harnessTestSpec(items, true, HarnessProfileLocal), tool: plan, want: errHarnessIntentPlanRequired},
		{name: "missing spec", tool: plan, want: errHarnessIntentPlanRequired},
		{name: "typed nil", spec: planSpec, tool: (*harnessWorkTool)(nil), want: errHarnessIntentPlanRequired},
	}
	for _, test := range cases {
		if err := harnessCheckWriteWithoutIntent(nil, HarnessToolTierWrite, test.spec, test.tool); err != test.want {
			t.Errorf("%s: got %v, want %v", test.name, err, test.want)
		}
	}
}

// The Harness reminds a strong agent of its due summary whether or not the prompt has a plan, so the summary it asks for
// needs none. The other writes still do, and so does a tool of another source under the summary's name.
func TestAgentSummaryNeedsNoPlan(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	log := harnessCollect(t, world.agent)
	world.router.script(harnessTextCall("The cache is on branch fix-cache."), harnessTextCall("Nothing else is open."))
	if err := world.agent.Prompt(t.Context(), "Where is the cache?", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	agent := world.agent.(*harnessAgent)
	if err := agent.deadlineTool(HarnessToolTierWrite, &HarnessToolSpec{Name: AgentToolSummary, BuiltIn: true}, nil); err != nil {
		t.Errorf("the summary the Harness asked for was refused: %v", err)
	}
	for _, spec := range []*HarnessToolSpec{{Name: "write", BuiltIn: true}, {Name: AgentToolSummary}} {
		if err := agent.deadlineTool(HarnessToolTierWrite, spec, nil); err != errHarnessFirstPass {
			t.Errorf("%s, built in %v, before a plan: %v", spec.Name, spec.BuiltIn, err)
		}
	}
}

// Only a present goal and done satisfy the content requirement.
func TestHarnessIntentGatePlanContent(t *testing.T) {
	intent := &agentWorkIntent{Done: "PDF geprüft"}
	cases := []struct {
		name   string
		goal   string
		intent *agentWorkIntent
		want   bool
	}{
		{name: "goal and done", goal: "  Bericht prüfen  ", intent: intent, want: true},
		{name: "legacy plan", goal: "Report"},
		{name: "cleared plan"},
		{name: "blank goal", goal: " \t\u2003", intent: intent},
		{name: "blank done", goal: "Report", intent: &agentWorkIntent{Done: " \r\n\u00a0"}},
		{name: "other fields", goal: "Report", intent: &agentWorkIntent{
			Ask:     "Complete the report",
			Also:    []agentWorkIntentAlso{{Text: "Update docs", Kind: agentWorkIntentDo}},
			Unclear: []agentWorkIntentUnclear{{Text: "Format", Default: "PDF"}},
		}},
	}
	for _, test := range cases {
		if got := harnessWorkPlanHasIntent(test.goal, test.intent); got != test.want {
			t.Errorf("%s: got %t, want %t", test.name, got, test.want)
		}
	}
}
