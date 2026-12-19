//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func testHarnessToolSchema(t *testing.T, raw []byte) *harnessToolSchema {
	t.Helper()
	value, ok := readHarnessToolSchemaJSON(raw)
	if !ok {
		t.Fatalf("invalid schema JSON: %s", raw)
	}
	schema := compileHarnessToolSchema(value)
	if schema == nil {
		t.Fatalf("unsupported schema: %s", raw)
	}
	return schema
}

// Each current Harness registration publishes one of these declarations. Exercise the actual schema producers.
func TestHarnessToolSchemaCompilesPublishedTools(t *testing.T) {
	schemas := [][]byte{
		[]byte(harnessReadSchema), []byte(harnessWriteSchema), []byte(harnessEditSchema), []byte(harnessLsSchema),
		[]byte(harnessGrepSchema), []byte(harnessFindSchema), []byte(harnessGitSchema),
		harnessAgentLaunchSchema, harnessAgentPromptSchema, harnessAgentWaitSchema, harnessAgentStopSchema,
		harnessEvsReposSchema, harnessEvsListSchema, harnessEvsHistorySchema, harnessEvsReadSchema,
		harnessEvsWriteSchema, harnessEvsDeleteSchema, harnessSearchSchema, harnessRecordQuerySchema, harnessRecordAppendSchema,
		harnessMailListSchema, harnessMailReadSchema, []byte(harnessMailSendSchema),
		calendarListSchema, calendarAddSchema, calendarUpdateSchema, calendarDeleteSchema,
		harnessSupportSendSchema, harnessSupportListSchema, harnessSupportReadSchema, []byte(inferModelsListSchema),
		[]byte(listenersToolSchema), computeBalanceToolSchema, computeSpendToolSchema, computeBudgetRaiseToolSchema,
		serviceConnectionsListSchema, (&WebSearchTool{settings: DefaultWebSearchSettings()}).Schema(),
	}
	for _, spec := range AgentToolSpecs() {
		schemas = append(schemas, spec.Schema)
	}
	fetch, err := webFetchSchema(DefaultFetchSettings())
	if err != nil {
		t.Fatal(err)
	}
	service, err := serviceCallSchema(DefaultOauthSettings())
	if err != nil {
		t.Fatal(err)
	}
	schemas = append(schemas, fetch, service)
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, name := range []string{AgentToolWorkPlan, AgentToolWorkItems} {
		tool, err := newHarnessWorkTool(world.harness, name)
		if err != nil {
			t.Fatal(err)
		}
		schemas = append(schemas, tool.Schema())
	}
	for _, raw := range schemas {
		testHarnessToolSchema(t, raw)
	}
}

// Every tool this build registers, in every profile it serves, declares a schema the admission reads, so none is
// refused whole. A tool whose constructor leaves it out of a test Harness is covered by the list above.
func TestHarnessToolSchemaCompilesEveryRegisteredTool(t *testing.T) {
	world := newHarnessTestWorld(t, nil, harnessToolSpecs, nil)
	registry := world.harness.Tools()
	checked := map[string]bool{}
	for _, profile := range []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave} {
		for _, name := range registry.Names(profile) {
			if checked[name] {
				continue
			}
			checked[name] = true
			tool, _, _ := registry.Tool(name, profile)
			value, ok := readHarnessToolSchemaJSON(tool.Schema())
			if !ok || compileHarnessToolSchema(value) == nil {
				t.Errorf("%s declares a schema the admission refuses: %s", name, tool.Schema())
			}
		}
	}
	if len(checked) == 0 {
		t.Fatal("the test Harness built no registered tool")
	}
	t.Logf("%d of %d registered tools built and checked", len(checked), len(harnessToolSpecs))
}

// The check preserves raw bytes, omitted options and unconstrained numbers with large exponents.
func TestHarnessToolSchemaPreservesAllowedArguments(t *testing.T) {
	const schema = `{"type":"object","properties":{"enabled":{"type":"boolean"},"count":{"type":"integer"}}}`
	tool := &harnessTestTool{name: "read_fixture", schema: []byte(schema)}
	spec := harnessTestSpec(tool, true, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.Name(): spec}, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	message := &HarnessPiMessage{toolAdmission: newHarnessToolAdmission(
		&InferRequest{Tools: []*InferTool{{Name: tool.Name(), Schema: []byte(schema)}}}, HarnessStrengthStrong)}
	for _, args := range [][]byte{
		nil,
		[]byte(`{ "enabled" : true, "count" : 9007199254740993, "extra" : ["kept", 1e400] }`),
		[]byte(`{"extra":1e9999999999999999999999999999}`),
	} {
		executed := false
		tool.execute = func(ctx context.Context, callId string, actual []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			executed = true
			if !bytes.Equal(actual, args) || (actual == nil) != (args == nil) {
				t.Errorf("Execute received %q, want original %q", actual, args)
			}
			return &HarnessToolResult{Text: "read", Trust: HarnessToolTrusted}, nil
		}
		call := &HarnessPiToolCall{Id: "fixture", Name: tool.Name(), Arguments: args}
		results, err := agent.runTools(t.Context(), message, []*HarnessPiToolCall{call}, nil, 1, nil)
		if err != nil || len(results) != 1 || results[0].IsError() || !executed {
			t.Errorf("call with %q: executed %t, results %+v, error %v", args, executed, results, err)
		}
	}
}

// Hints distinguish syntax, missing values, types, choices and unsupported fields without echoing actor text.
func TestHarnessToolSchemaRefusesInvalidArguments(t *testing.T) {
	schema := testHarnessToolSchema(t, []byte(`{
		"type":"object",
		"properties":{"mode":{"enum":["listed","safe"]},"count":{"type":"integer"}},
		"required":["mode"],
		"additionalProperties":false
	}`))
	for _, fixture := range []struct {
		args string
		want string
	}{
		{args: "null", want: "one JSON object"},
		{args: "[]", want: "one JSON object"},
		{args: `"synthetic-private-value"`, want: "one JSON object"},
		{args: `{"mode":"listed"} {"mode":"synthetic-private-value"}`, want: "one JSON object"},
		{args: "", want: `required member "mode"`},
		{args: `{}`, want: `required member "mode"`},
		{args: `{"mode":"synthetic-private-value"}`, want: `one of "listed", "safe"`},
		{args: `{"mode":"listed","synthetic-private-key":"synthetic-private-value"}`, want: `only "count", "mode"`},
		{args: `{"mode":"listed","count":"synthetic-private-value"}`, want: `member "count" must have type integer`},
		{args: `{"mode":"listed","count":1.5}`, want: `member "count" must have type integer`},
	} {
		issue := schema.checkArguments([]byte(fixture.args), 0)
		if !strings.Contains(issue, fixture.want) || strings.Contains(issue, "synthetic-private") {
			t.Errorf("rejecting %q: got %q, want %q", fixture.args, issue, fixture.want)
		}
	}
}

func TestHarnessToolSchemaComparesExactNumbers(t *testing.T) {
	schema := testHarnessToolSchema(t, []byte(`{"properties":{
		"count":{"type":"integer","maximum":9007199254740992},
		"fraction":{"type":"number","minimum":0.1,"maximum":0.2},
		"large":{"type":"number","maximum":1e400},
		"one":{"enum":[1]},
		"exclusive":{"type":"number","exclusiveMinimum":0,"exclusiveMaximum":1}
	}}`))
	for _, fixture := range []struct {
		args string
		want string
	}{
		{args: `{"count":90071992547409920e-1}`},
		{args: `{"count":9007199254740993}`, want: "at most"},
		{args: `{"count":0.99999999999999999999}`, want: "type integer"},
		{args: `{"fraction":0.1}`},
		{args: `{"fraction":0.0999999999999999999999}`, want: "at least"},
		{args: `{"fraction":0.2000000000000000000001}`, want: "at most"},
		{args: `{"large":10e399}`},
		{args: `{"large":1.01e400}`, want: "at most"},
		{args: `{"large":-1e9223372036854775806}`},
		{args: `{"large":1e9999999999999999999999999999}`, want: "numeric range"},
		{args: `{"one":1.00}`},
		{args: `{"one":1.000000000000000001}`, want: "one of"},
		{args: `{"exclusive":1e-400}`},
		{args: `{"exclusive":-0.000}`, want: "greater than"},
		{args: `{"exclusive":1.000}`, want: "less than"},
	} {
		issue := schema.checkArguments([]byte(fixture.args), 0)
		if fixture.want == "" && issue != "" || fixture.want != "" && !strings.Contains(issue, fixture.want) {
			t.Errorf("checking %s: got %q, want %q", fixture.args, issue, fixture.want)
		}
	}
}

// Equal values at either decimal position limit can move the point and compensate with a wider raw exponent.
func TestHarnessToolSchemaDecimalPositionLimits(t *testing.T) {
	schema := testHarnessToolSchema(t, []byte(`{"properties":{
		"largest":{"type":"integer","maximum":0.01e9223372036854775808},
		"smallest":{"type":"number","enum":[1e-9223372036854775809]}
	}}`))
	for _, fixture := range []struct {
		args string
		want string
	}{
		{args: `{"largest":1e9223372036854775806,"smallest":0.1e-9223372036854775808}`},
		{args: `{"largest":0.01e+0009223372036854775808,"smallest":10e-0009223372036854775810}`},
		{args: `{"largest":0.02e9223372036854775808}`, want: "at most"},
		{args: `{"largest":0.01e9223372036854775809}`, want: "numeric range"},
		{args: `{"largest":1e9223372036854775807}`, want: "numeric range"},
		{args: `{"smallest":0.2e-9223372036854775808}`, want: "one of"},
		{args: `{"smallest":10e-9223372036854775811}`, want: "one of"},
		{args: `{"largest":0.01e18446744073709551616}`, want: "numeric range"},
	} {
		issue := schema.checkArguments([]byte(fixture.args), 0)
		if fixture.want == "" && issue != "" || fixture.want != "" && !strings.Contains(issue, fixture.want) {
			t.Errorf("checking %s: got %q, want %q", fixture.args, issue, fixture.want)
		}
	}
}

// A declaration outside the supported vocabulary refuses the tool whole, including references.
func TestHarnessToolSchemaRefusesUnsupportedDeclarations(t *testing.T) {
	for _, raw := range []string{
		"null", "{",
		`{"properties":{"count":{"$ref":"#/$defs/count"}},"$defs":{"count":{"type":"integer"}}}`,
		`{"properties":{"count":{"$ref":"urn:fixture:external"}}}`,
		`{"properties":{"count":{"type":"integer","multipleOf":2}}}`,
		`{"type":"object","Properties":{}}`,
	} {
		admission := newHarnessToolAdmission(
			&InferRequest{Tools: []*InferTool{{Name: "fixture", Schema: []byte(raw)}}}, HarnessStrengthStrong)
		if schema, seen := admission.schemas["fixture"]; !seen || schema != nil {
			t.Errorf("schema %q admitted: %t, %v", raw, seen, schema)
		}
	}
}

type harnessSchemaOutwardTool struct {
	*harnessTestOutwardTool
	tierCalls int
}

func (self *harnessSchemaOutwardTool) Tier() string {
	self.tierCalls++
	return HarnessToolTierOutward
}

// An invalid model call goes through the normal turn and never reaches the tier, the action, or Execute.
func TestHarnessToolSchemaChecksBeforeOutwardAction(t *testing.T) {
	outwardCalls, executes := 0, 0
	base := &harnessTestTool{
		name:   "fixture_outward",
		schema: []byte(`{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}`),
		outward: func(call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
			outwardCalls++
			return nil, nil
		},
		execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			executes++
			return nil, nil
		},
	}
	tool := &harnessSchemaOutwardTool{harnessTestOutwardTool: &harnessTestOutwardTool{harnessTestTool: base}}
	spec := harnessTestSpec(tool, true, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.Name(): spec}, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"fixture", tool.Name(), `{}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "check the action")
	result := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "fixture")
	if !result.IsError() || !strings.Contains(result.Text(), `required member "target"`) {
		t.Fatalf("the malformed call: %q", result.Text())
	}
	if tool.tierCalls != 0 || outwardCalls != 0 || executes != 0 {
		t.Fatalf("invalid arguments reached tier %d, outward %d, Execute %d", tool.tierCalls, outwardCalls, executes)
	}
}

func TestHarnessToolSchemaToolHintsUseOfferedNames(t *testing.T) {
	tools := map[string]*HarnessToolSpec{}
	for _, name := range []string{"read_fixture", "tools_load", "unloaded_fixture"} {
		tools[name] = harnessTestSpec(&harnessTestTool{name: name}, true, HarnessProfileLocal)
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	request := &InferRequest{Tools: []*InferTool{
		{Name: "read_fixture", Schema: []byte(`{}`)}, {Name: "tools_load", Schema: []byte(`{}`)},
	}}
	weak := newHarnessToolAdmission(request, HarnessStrengthWeak)
	strong := newHarnessToolAdmission(request, HarnessStrengthStrong)
	if text := agent.modelToolChoices(t.Context(), weak, "unloaded_fixture"); text != `Use tools_load to load "unloaded_fixture" before calling it.` {
		t.Fatalf("weak load hint: %q", text)
	}
	for _, mode := range []*harnessToolAdmission{strong, weak} {
		text := agent.modelToolChoices(t.Context(), mode, "synthetic-actor-name")
		if !strings.Contains(text, `"read_fixture"`) || strings.Contains(text, "synthetic-actor-name") ||
			strings.Contains(text, "unloaded_fixture") {
			t.Fatalf("available tools: %q", text)
		}
	}
	if text := agent.modelToolChoices(t.Context(), strong, "unloaded_fixture"); strings.Contains(text, "unloaded_fixture") {
		t.Fatalf("strong named a tool it did not offer: %q", text)
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"unknown", "synthetic-actor-name", `{}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "use a tool")
	refusal := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "unknown")
	if !refusal.IsError() || !strings.Contains(refusal.Text(), `"read_fixture"`) || strings.Contains(refusal.Text(), "synthetic-actor-name") {
		t.Fatalf("unknown tool: %q", refusal.Text())
	}
	text := strings.Repeat("é", 1024)
	for _, limit := range []int{0, 1023, 4096} {
		bounded := harnessBoundToolRefusal(text, limit)
		if len(bounded) > harnessToolRefusalLimit(limit) || !utf8.ValidString(bounded) {
			t.Fatalf("invalid bound %d with %d bytes", limit, len(bounded))
		}
	}
	if harnessToolRefusalLimit(0) != 1024 || harnessToolRefusalLimit(-1) != 1024 {
		t.Fatalf("the default bound is %d", harnessToolRefusalLimit(0))
	}
}

func TestHarnessToolSchemaBoundedHintsKeepCompleteChoices(t *testing.T) {
	longChoice := strings.Repeat("oversized-choice", 100)
	schema, err := json.Marshal(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"choice": map[string]any{"enum": []string{longChoice, "later", "say \"yes\""}},
			"closed": map[string]any{"enum": []string{longChoice, longChoice + " other"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// a bound set in the settings, and the default, 1 KiB, which the longest choice passes
	for _, limit := range []int{90, 0} {
		settings := DefaultHarnessSettings()
		settings.ToolRefusalByteCount = limit
		tool := &harnessTestTool{name: "choose_fixture", schema: schema}
		spec := harnessTestSpec(tool, true, HarnessProfileLocal)
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.Name(): spec}, &HarnessArgs{Settings: settings})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		const invalid = "synthetic-actor-choice"
		world.router.script(harnessToolsCall(
			[3]string{"some", tool.Name(), "{\"choice\":\"" + invalid + "\"}"},
			[3]string{"none", tool.Name(), "{\"closed\":\"" + invalid + "\"}"}),
			harnessTextCall("done"))
		harnessPromptIdle(t, agent, "choose a value")
		events := log.until(t, HarnessEventAgentSettled)
		requests := world.router.made()
		if len(requests) != 2 {
			t.Fatalf("bound %d: got %d model requests, want 2", limit, len(requests))
		}
		replies := map[string]string{}
		for _, message := range requests[1].Messages {
			if message.Role == InferRoleTool {
				replies[message.ToolCallId] = message.Text()
			}
		}
		for _, check := range []struct {
			id   string
			want string
		}{
			{id: "some", want: "Arguments member \"choice\" must be one of \"later\", \"say \\\"yes\\\"\" (1 more)."},
			{id: "none", want: "2 valid choices are listed."},
		} {
			result := harnessToolResultOf(t, events, check.id)
			if !result.IsError() || result.Text() != check.want || replies[check.id] != check.want ||
				len(replies[check.id]) > harnessToolRefusalLimit(limit) {
				t.Errorf("bound %d, %s: tool result %q, model received %q, want %q", limit, check.id, result.Text(), replies[check.id], check.want)
			}
		}
	}
}

func TestHarnessToolSchemaCutResponseRefusalIsBounded(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.MaxOutput = 100
	router := newHarnessScriptedRouter(t, entry)
	ran := false
	tool := harnessLoopTool("write_fixture", "", HarnessToolTierWrite,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			ran = true
			return &HarnessToolResult{Text: "wrote", Trust: HarnessToolTrusted}, nil
		})
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write_fixture": tool}, nil)
	const actorText = "synthetic-actor-tool"
	cut := harnessToolsCall(
		[3]string{"cut", strings.Repeat(actorText, 120), "{\"content\":\"half"},
		[3]string{"whole", "write_fixture", "{}"})
	for _, event := range cut.events {
		if event.Kind == InferEventUsage {
			event.Usage.OutputTokens = 100
		}
	}
	router.script(cut, harnessTextCall("done"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "write")
	events := log.until(t, HarnessEventAgentSettled)
	if ran {
		t.Fatal("a tool from the cut response ran")
	}
	sawLengthStop := false
	for _, event := range events {
		if event.Type == HarnessEventMessageEnd {
			message := event.Message()
			if message.Role() == HarnessPiRoleAssistant && len(message.ToolCalls()) == 2 && message.StopReason() == HarnessPiStopLength {
				sawLengthStop = true
			}
		}
	}
	if !sawLengthStop {
		t.Fatal("the assistant response did not keep its length stop")
	}
	for _, id := range []string{"cut", "whole"} {
		result := harnessToolResultOf(t, events, id)
		text := result.Text()
		if !result.IsError() || !strings.Contains(text, "output token limit") || !strings.Contains(text, "Shorten or split") ||
			strings.Contains(text, actorText) || len(text) > 1024 {
			t.Errorf("cut response %s: %q", id, text)
		}
	}
}

// Reopening renders the recorded schema. A later change to the live tool's advertisement cannot change admission.
func TestHarnessToolSchemaReopenUsesRecordedDeclaration(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	tool := &harnessTestTool{name: "fixture", schema: []byte(`{"required":["original"]}`)}
	tools := map[string]*HarnessToolSpec{tool.Name(): harnessTestSpec(tool, true, HarnessProfileLocal)}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
	original := world.agent(t, nil)
	tool.schema = []byte(`{"required":["new"]}`)
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	agents, err := restarted.Reopen(t.Context())
	if err != nil || len(agents) != 1 || agents[0].Run().Id() != original.Run().Id() {
		t.Fatalf("reopen: %d agents, %v", len(agents), err)
	}
	agent := agents[0]
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall(
		[3]string{"old", tool.Name(), `{"original":true}`}, [3]string{"new", tool.Name(), `{"new":true}`}),
		harnessTextCall("done"))
	harnessPromptIdle(t, agent, "use the advertised tool")
	events := log.until(t, HarnessEventAgentSettled)
	old := harnessToolResultOf(t, events, "old")
	new := harnessToolResultOf(t, events, "new")
	if old.IsError() || !new.IsError() || !strings.Contains(new.Text(), `required member "original"`) {
		t.Fatalf("old declaration result %q, changed declaration result %q", old.Text(), new.Text())
	}
}

// A batch reopened from the record (a recovered question's) carries no live request: the agent's current declarations
// admit what is left of it, so a call that fits runs and one that does not, or names no tool of the set, is refused.
func TestHarnessToolSchemaReopenedBatchUsesCurrentDeclarations(t *testing.T) {
	executes := 0
	tool := &harnessTestTool{name: "fixture", schema: []byte(`{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}`)}
	tool.execute = func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		executes++
		return &HarnessToolResult{Text: "worked", Trust: HarnessToolTrusted}, nil
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.Name(): harnessTestSpec(tool, true, HarnessProfileLocal)}, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	reopened := &HarnessPiMessage{}
	if err := reopened.UnmarshalJSON([]byte(`{"role":"assistant","content":[],"stopReason":"toolUse"}`)); err != nil || reopened.toolAdmission != nil {
		t.Fatalf("the reopened message: admission %v, error %v", reopened.toolAdmission, err)
	}
	calls := []*HarnessPiToolCall{
		{Id: "fits", Name: tool.Name(), Arguments: []byte(`{"target":"a"}`)},
		{Id: "missing", Name: tool.Name(), Arguments: []byte(`{}`)},
		{Id: "unknown", Name: "synthetic-actor-name", Arguments: []byte(`{}`)},
	}
	results, err := agent.runTools(t.Context(), reopened, calls, nil, 1, nil)
	if err != nil || len(results) != 3 {
		t.Fatalf("%d results, error %v", len(results), err)
	}
	if results[0].IsError() || results[0].Text() != "worked" || executes != 1 {
		t.Fatalf("the call that fits: %q, %d runs", results[0].Text(), executes)
	}
	if !results[1].IsError() || !strings.Contains(results[1].Text(), `required member "target"`) {
		t.Fatalf("the call missing its target: %q", results[1].Text())
	}
	if text := results[2].Text(); !results[2].IsError() || !strings.Contains(text, `"fixture"`) || strings.Contains(text, "synthetic-actor-name") {
		t.Fatalf("the call to no tool of the set: %q", text)
	}
}

// Pausing preserves the offered schema of the original response, including across changes while out of foreground.
func TestHarnessToolSchemaResumeKeepsOriginalDeclaration(t *testing.T) {
	foreground := &harnessTestForeground{foreground: true}
	tool := &harnessTestTool{name: "fixture", mode: HarnessToolSequential, schema: []byte(`{"required":["original"]}`)}
	tool.execute = func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		if callId == "pause" {
			foreground.set(false)
		}
		return &HarnessToolResult{Text: "worked", Trust: HarnessToolTrusted}, nil
	}
	tools := map[string]*HarnessToolSpec{tool.Name(): harnessTestSpec(tool, true, HarnessProfileLocal)}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Foreground: foreground})
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall(
		[3]string{"pause", tool.Name(), `{"original":1}`}, [3]string{"resume", tool.Name(), `{"original":2}`}),
		harnessTextCall("done"))
	harnessPromptIdle(t, agent, "do both steps")
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	tool.schema = []byte(`{"required":["new"]}`)
	foreground.set(true)
	if err := agent.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	message := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "resume")
	if message.IsError() || message.Text() != "worked" {
		t.Fatalf("resumed call: %q", message.Text())
	}
}

// A malformed model write no longer empties the file. Explicit empty content is still a valid write.
func TestHarnessToolSchemaWriteRequiresContent(t *testing.T) {
	const path = "synthetic-private-value.txt"
	original := []byte("before\n")
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, &HarnessAgentSpec{Tools: []string{"write"}})
	workspace := agent.(*harnessAgent).workspace
	if _, err := workspace.WriteFile(path, original); err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"missing-content", "write", `{"path":"synthetic-private-value.txt"}`}),
		harnessTextCall("done"))
	harnessPromptIdle(t, agent, "make a change")
	refusal := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "missing-content")
	if !refusal.IsError() || !strings.Contains(refusal.Text(), `required member "content"`) || strings.Contains(refusal.Text(), path) {
		t.Fatalf("missing content: error %t, text %q", refusal.IsError(), refusal.Text())
	}
	if content, _, err := workspace.ReadFile(path, 1024); err != nil || !bytes.Equal(content, original) {
		t.Fatalf("a malformed write changed the file to %q, error %v", content, err)
	}

	world.router.script(harnessToolsCall([3]string{"empty-content", "write", `{"path":"synthetic-private-value.txt","content":""}`}),
		harnessTextCall("done"))
	harnessPromptIdle(t, agent, "empty the file")
	written := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "empty-content")
	if written.IsError() {
		t.Fatalf("explicit empty content: %q", written.Text())
	}
	if content, _, err := workspace.ReadFile(path, 1024); err != nil || len(content) != 0 {
		t.Fatalf("explicit empty content left %q, error %v", content, err)
	}
}
