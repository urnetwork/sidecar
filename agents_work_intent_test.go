//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The Work tool declaration members inspected by the fixture.
type testAgentWorkIntentSchema struct {
	MaxLength  int                                  `json:"maxLength"`
	MaxItems   int                                  `json:"maxItems"`
	Required   []string                             `json:"required"`
	Enum       []json.RawMessage                    `json:"enum"`
	Properties map[string]testAgentWorkIntentSchema `json:"properties"`
	Items      *testAgentWorkIntentSchema           `json:"items"`
}

// The standard native declaration offers the intent fields without requiring
// them of old clients or changing the existing work_plan entry point.
func TestAgentWorkIntentToolSchema(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	tool, _, ok := test.world.harness.tools.Tool(AgentToolWorkPlan, HarnessProfileLocal)
	if !ok {
		t.Fatal("work_plan is missing from the native registry")
	}
	var schema testAgentWorkIntentSchema
	if err := json.Unmarshal(tool.Schema(), &schema); err != nil {
		t.Fatal(err)
	}
	properties := schema.Properties
	also, unclear := properties["also"], properties["unclear"]
	// no bound of a text that the decoder fits itself, which would refuse the call before it is read
	if !reflect.DeepEqual(schema.Required, []string{"goal"}) || properties["goal"].MaxLength != 0 ||
		properties["ask"].MaxLength != 0 || properties["done"].MaxLength != 0 || properties["deadline"].MaxLength != 120 ||
		also.MaxItems != 5 || unclear.MaxItems != 3 || also.Items == nil || unclear.Items == nil {
		t.Fatalf("intent declaration: %s", tool.Schema())
	}
	steps := properties["steps"]
	if steps.Items == nil || !reflect.DeepEqual(steps.Items.Properties["pass"].Enum, []json.RawMessage{json.RawMessage("1"), json.RawMessage(`"later"`)}) {
		t.Fatalf("work pass declaration: %s", tool.Schema())
	}
	if also.Items.Properties["text"].MaxLength != 0 || !reflect.DeepEqual(also.Items.Properties["kind"].Enum, []json.RawMessage{json.RawMessage(`"do"`), json.RawMessage(`"offer"`)}) ||
		unclear.Items.Properties["text"].MaxLength != 0 || unclear.Items.Properties["default"].MaxLength != 0 ||
		unclear.Items.Properties["question"].MaxLength != 119 {
		t.Fatalf("intent item declaration: %s", tool.Schema())
	}
}

// Counts Unicode characters and retains a supplied explanation
// exactly, including the person's line break in the quoted request.
func TestAgentWorkIntentCharacterAndListBounds(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	goal := strings.Repeat("界", 120)
	intent := &agentWorkIntent{
		Ask:  " \t" + strings.Repeat("界", 297) + "\n",
		Done: strings.Repeat("é", 300),
		Also: []agentWorkIntentAlso{
			{Kind: "do", Text: strings.Repeat("界", 120)},
			{Kind: "offer", Text: "Publish the results"},
			{Kind: "do", Text: "Check the changelog"},
			{Kind: "do", Text: "Update the release notes"},
			{Kind: "offer", Text: "Tell the documentation team"},
		},
		Unclear: []agentWorkIntentUnclear{
			{Text: strings.Repeat("界", 119), Default: "A"},
			{Text: "Branches", Question: "Which one?"},
			{Text: "Readiness", Default: "Ready when reviewed"},
		},
	}
	args := map[string]any{"goal": goal, "ask": intent.Ask, "done": intent.Done, "also": intent.Also, "unclear": intent.Unclear}
	got, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(testAgentWorkJson(t, args)), settings)
	if err != nil || got == nil || got.Plan == nil || got.Plan.Goal != goal || !reflect.DeepEqual(got.Intent, intent) {
		t.Fatalf("intent at its declared bounds: %+v, %v", got, err)
	}
	for _, row := range []struct {
		field string
		value any
	}{
		{field: "also", value: append(intent.Also, intent.Also[0])},
		{field: "unclear", value: []agentWorkIntentUnclear{{Text: "Branch", Question: strings.Repeat("界", 120)}}},
		{field: "unclear", value: append(intent.Unclear, intent.Unclear[0])},
	} {
		before := args[row.field]
		args[row.field] = row.value
		if _, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(testAgentWorkJson(t, args)), settings); !errors.Is(err, ErrAgentToolArguments) {
			t.Fatalf("%s exceeded its bound with error %v", row.field, err)
		}
		args[row.field] = before
	}
}

// A text past its room is cut, with … for its last character, and the plan is taken. The shipped local model sent a plan
// twice whose one step was too long, and lost two turns to it (CO-249). A question is never cut.
func TestAgentWorkPlanFitsLongTexts(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	long := strings.Repeat("界", 400)
	cut := func(count int) string { return strings.Repeat("界", count-1) + "…" }
	args := map[string]any{"goal": long, "ask": long, "done": long, "first_pass": []string{long, "Find\neach 30"}, "deadline": "in an hour",
		"asks":    []map[string]string{{"text": long, "answered": long}},
		"later":   []map[string]string{{"text": long, "why": long, "kind": "do"}, {"text": "Tidy up", "why": long, "kind": "offer"}},
		"also":    []map[string]string{{"text": long, "kind": "do"}},
		"unclear": []map[string]string{{"text": long, "default": long}, {"text": long, "question": "Which branch?"}},
		"steps":   []map[string]string{{"id": "one", "title": long, "state": "doing", "note": long}}}
	got, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(testAgentWorkJson(t, args)), settings)
	if err != nil {
		t.Fatal(err)
	}
	want := &agentWorkIntent{Ask: cut(300), Done: cut(300), FirstPass: []string{cut(120), "Find each 30"}, Deadline: "in an hour",
		Asks:    []AgentWorkAsk{{Text: cut(200), Answered: cut(200)}},
		Later:   []agentWorkLaterItem{{Text: cut(60), Why: cut(60), Kind: "do"}, {Text: "Tidy up", Why: cut(113), Kind: "offer"}},
		Also:    []agentWorkIntentAlso{{Text: cut(120), Kind: "do"}},
		Unclear: []agentWorkIntentUnclear{{Text: cut(60), Default: cut(60)}, {Text: cut(107), Question: "Which branch?"}}}
	if got.Plan.Goal != cut(120) || got.Plan.Steps[0].Title != cut(120) || got.Plan.Steps[0].Note != cut(200) || !reflect.DeepEqual(got.Intent, want) {
		t.Fatalf("a plan of long texts: %+v, %+v", got.Plan, got.Intent)
	}
	items, err := decodeAgentWorkUpdate(AgentToolWorkItems, []byte(testAgentWorkJson(t, map[string]any{"step": "one",
		"items": []map[string]string{{"id": "a", "name": long, "state": "done", "note": long}}})), settings)
	if err != nil || items.Items.Items[0].Name != cut(120) || items.Items.Items[0].Note != cut(200) {
		t.Fatalf("an item of long texts: %+v, %v", items, err)
	}
}

// Refusals use the same typed tool-argument error and leave the accepted plan
// intact. An ordinary plan and a clear still take their historical shapes.
func TestAgentWorkIntentRejectsInvalidReports(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	test.accept(t, AgentToolWorkPlan, "initial", `{"goal":"Check the checks","done":"The report passes."}`)
	for _, args := range []string{
		`{"goal":"Check","ask":null}`,
		`{"goal":"Check","ask":32}`,
		`{"goal":"Check","ask":"\ud800"}`,
		`{"goal":"Check","ask":"a","ask":"b"}`,
		`{"goal":"Check","done":false}`,
		`{"goal":"Check","also":null}`,
		`{"goal":"Check","also":{}}`,
		`{"goal":"Check","also":[{"text":"Tell support","kind":"send"}]}`,
		`{"goal":"Check","also":[{"text":"Tell support","kind":"do","kind":"offer"}]}`,
		`{"goal":"Check","also":[{"text":" ","kind":"offer"}]}`,
		`{"goal":"Check","also":[{"text":"Tell support","kind":"do","approved":true}]}`,
		`{"goal":"Check","unclear":[{"text":"Branch"}]}`,
		`{"goal":"Check","unclear":[{"text":"Branch","default":"main","question":"Which one?"}]}`,
		`{"goal":"Check","unclear":[{"text":"Branch","default":null,"question":"Which one?"}]}`,
		`{"goal":"Check","unclear":[{"text":"Branch","question":null}]}`,
		`{"goal":"Check","unclear":[{"text":"Branch","question":" "}]}`,
		`{"goal":"Check","unclear":[{"text":"Branch","question":"Which one?","user_id":"other"}]}`,
		`{"goal":null,"done":"The report passes."}`,
		`{"goal":null,"also":[]}`,
	} {
		test.refuse(t, AgentToolWorkPlan, "invalid", args)
	}
	if got := testAgentWorkIntentOf(test.run); got == nil || got.Done != "The report passes." || test.snapshot().Revision != 1 {
		t.Fatalf("a refused intent changed the report: %+v", got)
	}
}

// A test reads the private note without adding it to the shared Work view.
func testAgentWorkIntentOf(run *HarnessRun) *agentWorkIntent {
	run.work.stateLock.Lock()
	defer run.work.stateLock.Unlock()
	if run.work.current == nil {
		return nil
	}
	return run.work.current.intent.clone()
}

// Applying the plan owns its lists, includes the intent in replay conflict
// detection, and replaces it as one unit on later reports.
func TestAgentWorkIntentReplacesAndClears(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	const report = `{"goal":"Review files","steps":[{"id":"read","title":"Read","state":"doing"}],` +
		`"ask":"Private request","done":"Private success","also":[{"text":"Private follow-through","kind":"do"}],` +
		`"unclear":[{"text":"Private issue","default":"Keep the branch"}]}`
	update, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(report), test.settings)
	if err != nil || update == nil || update.Intent == nil || len(update.Intent.Also) != 1 || len(update.Intent.Unclear) != 1 {
		t.Fatalf("the input note did not parse: %+v, %v", update, err)
	}
	if revision, err := test.run.work.apply(t.Context(), "plan", update, test.world.clock.Now(), test.settings); err != nil || revision != 1 {
		t.Fatalf("applying intent: %d, %v", revision, err)
	}
	update.Intent.Also[0].Text, update.Intent.Unclear[0].Default = "Changed", "Changed"
	first := testAgentWorkIntentOf(test.run)
	if first == nil || len(first.Also) != 1 || first.Also[0].Text != "Private follow-through" ||
		len(first.Unclear) != 1 || first.Unclear[0].Default != "Keep the branch" {
		t.Fatalf("the accepted note shares mutable input: %+v", first)
	}
	receipt := test.accept(t, AgentToolWorkPlan, "plan", report)
	if receipt.Text != "Work plan updated." || string(receipt.Details) != `{"revision":1}` {
		t.Fatalf("retry did not return the same content-free receipt: %+v", receipt)
	}
	test.refuse(t, AgentToolWorkPlan, "plan", strings.Replace(report, "Private success", "Different success", 1))
	test.accept(t, AgentToolWorkItems, "items", `{"step":"read","total":2}`)
	if got := testAgentWorkIntentOf(test.run); !reflect.DeepEqual(got, first) {
		t.Fatalf("work_items replaced the note: %+v", got)
	}
	if view := testAgentWorkJson(t, test.snapshot()); strings.Contains(view, "Private ") {
		t.Fatalf("the ordinary Work view exposed the private note: %s", view)
	}
	test.accept(t, AgentToolWorkPlan, "rewrite", `{"goal":"Review files","done":"Run the tests."}`)
	if got := testAgentWorkIntentOf(test.run); !reflect.DeepEqual(got, &agentWorkIntent{Done: "Run the tests."}) {
		t.Fatalf("same-goal replacement kept old fields: %+v", got)
	}
	test.accept(t, AgentToolWorkPlan, "legacy", `{"goal":"Review history"}`)
	if got := testAgentWorkIntentOf(test.run); got != nil {
		t.Fatalf("a plan without intent inherited previous fields: %+v", got)
	}
	test.accept(t, AgentToolWorkPlan, "next", `{"goal":"Review history","done":"Verify the record."}`)
	test.accept(t, AgentToolWorkPlan, "clear", `{"goal":null}`)
	if test.snapshot() != nil || testAgentWorkIntentOf(test.run) != nil {
		t.Fatal("goal:null kept a live plan or its intent")
	}
}

// Legacy arguments keep their normalized bytes and their existing configurable
// goal limit. A new intent report still observes the pinned goal bound.
func TestAgentWorkIntentLegacyNormalization(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	legacy, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(`{"goal":"Read","steps":[]}`), settings)
	if err != nil || legacy == nil || legacy.Intent != nil || testAgentWorkJson(t, legacy) != `{"plan":{"goal":"Read","steps":[]}}` {
		t.Fatalf("legacy normalized report: %+v, %v", legacy, err)
	}
	settings.TitleCharCount = 140
	args := map[string]any{"goal": strings.Repeat("界", 130)}
	if _, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(testAgentWorkJson(t, args)), settings); err != nil {
		t.Fatalf("legacy custom goal limit changed: %v", err)
	}
	args["done"] = "Checked."
	if got, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(testAgentWorkJson(t, args)), settings); err != nil || got.Plan.Goal != strings.Repeat("界", 119)+"…" {
		t.Fatalf("custom settings expanded the intent goal limit: %+v, %v", got, err)
	}
}

// A fresh Harness replays old and new reports through existing successful
// journal receipts. Neither a rejected report nor a different run contributes.
func TestHarnessWorkIntentReopensThroughExistingReceipts(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	world, agent := newHarnessWorkEventWorld(t, &HarnessArgs{OpenRuns: openRuns})
	harnessWorkPrompt(t, world, agent,
		[3]string{"old", AgentToolWorkPlan, `{"goal":"Legacy check"}`},
		[3]string{"new", AgentToolWorkPlan, `{"goal":"Check current output","ask":"Original words","done":"Read the result."}`},
		[3]string{"refused", AgentToolWorkPlan, `{"goal":"Check current output","done":["Read it.","Run it."]}`},
	)
	before := testAgentWorkIntentOf(agent.Run())
	if before == nil || before.Ask != "Original words" || before.Done != "Read the result." {
		t.Fatalf("the live tool did not accept the intended fields: %+v", before)
	}
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{
			AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
		},
		TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d runs: %v", len(reopened), err)
	}
	run := reopened[0].Run()
	current, err := restarted.WorkState(reopened[0].Id(), run.Id())
	if err != nil || current == nil || current.Revision != 2 || !reflect.DeepEqual(testAgentWorkIntentOf(run), before) {
		t.Fatalf("replayed Work state or intent differs: %+v, %+v, %v", current, testAgentWorkIntentOf(run), err)
	}
	history := run.work.history(0, restarted.workSettings())
	if len(history) != 1 || history[0].Goal != "Legacy check" {
		t.Fatalf("the old Work receipt no longer replays: %+v", history)
	}
}
