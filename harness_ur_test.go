//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Quoted names pass as one literal argument. Shell syntax, a second command and stand-ins never form argv.
func TestHarnessUrArguments(t *testing.T) {
	for _, row := range []struct {
		line string
		want []string
	}{
		{line: `ur find "release notes" --path ur://acme/docs`, want: []string{"find", "release notes", "--path", "ur://acme/docs"}},
		{line: `rg -n 'parse_config' ur://acme/app`, want: []string{"rg", "-n", "parse_config", "ur://acme/app"}},
		{line: `open notes/week\ 1.md`, want: []string{"open", "notes/week 1.md"}},
		{line: `agents summary "I read \"it\""`, want: []string{"agents", "summary", `I read "it"`}},
	} {
		words, err := harnessUrWords(row.line)
		if err != nil || !slices.Equal(words, row.want) {
			t.Errorf("argv for %q: %q, %v", row.line, words, err)
		}
	}
	for _, line := range []string{"", "ur", "ls | cat", "ls 2>out", "ls <in", "ls; ls", "ls && ls", "ls $(pwd)", "ls *", "ls $HOME", "ls\nls", "ls 'a", "ls \\", "ls ⟦ask:token:label⟧", "ls ⟦secret:name⟧"} {
		if words, err := harnessUrWords(line); err == nil {
			t.Errorf("%q admitted %q", line, words)
		}
	}
}

// What a person does with the team's sessions is not for an agent, a read of them neither.
func TestHarnessUrRefusesTheTeamsSessions(t *testing.T) {
	for _, word := range []string{"team", "ask", "asked", "answer", "answers", "use", "share", "end"} {
		if err := harnessUrRefusal([]string{"agents", word, "x"}); err == nil || !strings.Contains(err.Error(), "only your person runs ur agents "+word) {
			t.Errorf("ur agents %s: %v", word, err)
		}
	}
}

// A live weak run can use its allowed file commands and help. Person-only commands and boundary tools
// are refused with the right advice. The model receives a ur result even for a native handler.
func TestHarnessUrCommandThroughRun(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{harnessToolUr, "read"}
	world := newHarnessStrengthTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	if _, _, offered := agent.toolSet.tool("ls"); offered {
		t.Fatal("a hidden command was declared as a tool")
	}
	script.push([][3]string{
		{"h", harnessToolUr, `{"command":"ur help"}`},
		{"list", harnessToolUr, `{"command":"ls"}`},
		{"boundary", harnessToolUr, `{"command":"agents send"}`},
		{"person", harnessToolUr, `{"command":"models set"}`},
		{"settings", harnessToolUr, `{"command":"ur settings confirm models.tee_only"}`},
		{"values", harnessToolUr, `{"command":"redactions keep 0123456789ab"}`},
		{"shell", harnessToolUr, `{"command":"ls; bash"}`},
		{"input", harnessToolUr, `{"command":"ls","stdin":"⟦secret:key⟧"}`},
	}, "Done.")
	world.prompt(t, agent, "List the workspace.")
	for _, row := range []struct {
		id, contains string
		failed       bool
	}{
		{id: "h", contains: "ur ls", failed: false}, {id: "list", contains: "", failed: false}, {id: "boundary", contains: "agent_send", failed: true},
		{id: "person", contains: "person", failed: true}, {id: "settings", contains: "only your person runs ur", failed: true}, {id: "values", contains: "only your person runs ur", failed: true},
		{id: "shell", contains: "shell", failed: true}, {id: "input", contains: "stand-in", failed: true},
	} {
		result := harnessToolsLoadResult(t, world, agent, row.id)
		if result.ToolName() != harnessToolUr || result.IsError() != row.failed || !strings.Contains(result.Text(), row.contains) {
			t.Errorf("%s: name %q failed %t, text %q", row.id, result.ToolName(), result.IsError(), result.Text())
		}
	}
	if names := world.agent(t, harnessStrengthTestStrongModel).toolSet.names; slices.Contains(names, harnessToolUr) {
		t.Errorf("strong run declared ur: %v", names)
	}
}

// A run an earlier release moved from a weak harness to a strong one still declares ur, before its restart and after,
// and ur still answers there, within what the run may reach. A run that started strong has none (QD-1785, DEC-16).
func TestHarnessUrAnswersInARunMovedToAStrongHarness(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{harnessToolUr, "read"}
	world := newHarnessStrengthTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	script := newHarnessToolsLoadScript(world)
	moved := world.agent(t, harnessStrengthTestWeakModel)
	if err := moved.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	if err := moved.testLegacyTransition(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewHarness(&HarnessArgs{Settings: settings, Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	again := reopened[0].(*harnessAgent)
	// the script answers the weak model alone, which leaves the run's strength as it is
	if err := again.SetModel(harnessStrengthTestWeakModel); err != nil {
		t.Fatal(err)
	}
	script.push([][3]string{
		{"list", harnessToolUr, `{"command":"ur ls"}`},
		{"person", harnessToolUr, `{"command":"models set"}`},
	}, "Done.")
	world.prompt(t, again, "List the workspace.")
	if again.weakHarness() {
		t.Fatal("the moved run is weak")
	}
	if result := harnessToolsLoadResult(t, world, again, "list"); result.IsError() {
		t.Errorf("ur ls in the moved run failed: %q", result.Text())
	}
	if result := harnessToolsLoadResult(t, world, again, "person"); !result.IsError() || !strings.Contains(result.Text(), "person") {
		t.Errorf("a command of the person's own answered %q in the moved run", result.Text())
	}

	strong := world.agent(t, harnessStrengthTestStrongModel)
	if _, err := strong.urInvocation(t.Context(), harnessToolSpecs[harnessToolUr], []byte(`{"command":"ur ls"}`)); !errors.Is(err, ErrHarnessToolOutsideProfile) {
		t.Errorf("ur in a run that started strong: %v", err)
	}
}

// The same native before-hook receives the typed command's name and arguments. Taint from an earlier read
// is already durable, a refusal prevents Execute, and malformed commands reach neither hook nor handler.
func TestHarnessUrKeepsGateAndTaint(t *testing.T) {
	reads, asked, executions := 0, 0, 0
	checkFailed := ""
	read := &harnessTestTool{name: "ls", schema: []byte(harnessLsSchema), execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		reads++
		call, ok := HarnessCallFromContext(ctx)
		if !ok || call.ToolName() != "ls" || callId != "read" {
			checkFailed = "read was dispatched outside the typed handler"
		}
		return &HarnessToolResult{Text: "untrusted", Trust: HarnessToolUntrusted}, nil
	}}
	write := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "evs_write", tier: HarnessToolTierOutward,
		schema: []byte(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false}`),
		outward: func(call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
			asked++
			var values map[string]string
			if !call.Run().Tainted() || call.ToolName() != "evs_write" || call.ToolCallId() != "write" || json.Unmarshal(args, &values) != nil || values["path"] != "ur://acme/file" || values["content"] != "line 1\nline 2" {
				checkFailed = "gate did not receive the typed arguments and taint"
			}
			return nil, errors.New("write refused")
		},
		execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			executions++
			return nil, nil
		},
	}}
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{harnessToolUr, "read"}
	world := newHarnessStrengthTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr],
		"ls": harnessTestSpec(read, true, HarnessProfileLocal), "evs_write": harnessTestSpec(write, true, HarnessProfileLocal)})
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	script.push([][3]string{
		{"read", harnessToolUr, `{"command":"ls"}`},
		{"invalid", harnessToolUr, `{"command":"evs write ur://acme/file","stdin":"⟦ask:token:name⟧"}`},
		{"write", harnessToolUr, `{"command":"evs write ur://acme/file","stdin":"line 1\nline 2"}`},
	}, "Stopped.")
	world.prompt(t, agent, "Read and write.")
	if reads != 1 || asked != 1 || executions != 0 || checkFailed != "" || !agent.run.Tainted() {
		t.Fatalf("reads %d gates %d executions %d, check %q", reads, asked, executions, checkFailed)
	}
	if result := harnessToolsLoadResult(t, world, agent, "write"); !result.IsError() || !strings.Contains(result.Text(), "write refused") {
		t.Fatalf("write outcome %q", result.Text())
	}
}

// A parent that waits for its child through ur holds nothing the child writes in the workspace they share. A command
// that writes still waits for the reads before it, whose taint its gate checks.
func TestHarnessUrCommandKeys(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{harnessToolUr, "read"}
	evsWrite := &harnessTestTool{name: HarnessToolEvsWrite, tier: HarnessToolTierWrite,
		schema: []byte(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false}`)}
	world := newHarnessStrengthTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr],
		HarnessToolEvsWrite: harnessTestSpec(evsWrite, true, HarnessProfileLocal)})
	agent := world.agent(t, harnessStrengthTestWeakModel)
	calls := []*HarnessPiToolCall{
		{Id: "wait", Name: harnessToolUr, Arguments: json.RawMessage(`{"command":"ur agents wait orbit-docs"}`)},
		{Id: "list", Name: harnessToolUr, Arguments: json.RawMessage(`{"command":"ur ls"}`)},
		{Id: "write", Name: harnessToolUr, Arguments: json.RawMessage(`{"command":"ur evs write ur://acme/notes.md","stdin":"A note."}`)},
	}
	keys := agent.batchKeys(t.Context(), calls, make([]*harnessCallResult, len(calls)))
	queue := &agent.workspaceRef.keyQueue
	wait := queue.reserve(keys[0], calls[0].Id)
	edit := queue.reserve([]HarnessToolKey{harnessFileKey("docs/orbit.md", true)}, "child")
	if len(edit.earlier) != 0 {
		t.Errorf("the child's edit waits for its parent's wait, which touches %v", keys[0])
	}
	queue.release(edit)
	queue.release(wait)
	list := queue.reserve(keys[1], calls[1].Id)
	write := queue.reserve(keys[2], calls[2].Id)
	if len(write.earlier) != 1 || write.earlier[0] != list {
		t.Errorf("a write touching %v does not wait for the list before it, which touches %v", keys[2], keys[1])
	}
	queue.release(write)
	queue.release(list)
}

// The build owns the weak prompt before the skill core. Count exactly what the model receives.
func TestHarnessUrPromptBudget(t *testing.T) {
	text := harnessStrengthSkillText(HarnessStrengthWeak, "core")
	prompt, ok := strings.CutSuffix(text, "\n\ncore")
	if !ok || len(strings.Fields(prompt)) > 300 || !strings.Contains(prompt, "ur help") || !strings.Contains(prompt, "report_problem") {
		t.Fatalf("weak prompt has %d words and missing instructions", len(strings.Fields(prompt)))
	}
	for _, phrase := range []string{"think harder", "be thorough", "take care", "check your work again", "show your reasoning", "IMPORTANT", "MUST"} {
		if strings.Contains(prompt, phrase) || strings.Contains(harnessUrDescription, phrase) {
			t.Errorf("depth instruction %q", phrase)
		}
	}
}

// The UI receives the concrete handler name. Neither a restricted command nor a command absent from the
// explicit ceiling acquires a card, and a command cannot be reintroduced as a typed tool.
func TestHarnessUrCardsAndCeiling(t *testing.T) {
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr], harnessToolToolsLoad: harnessToolSpecs[harnessToolToolsLoad]})
	agent := world.agent(t, harnessStrengthTestWeakModel)
	call := &HarnessPiToolCall{Id: "c", Name: harnessToolUr, Arguments: json.RawMessage(`{"command":"ur ls"}`)}
	event := agent.toolStartEvent(t.Context(), call)
	var name, command string
	if !event.Decode("commandTool", &name) || name != "ls" || !event.Decode("command", &command) || command != "ur ls" || harnessTerminalToolName(event) != "ls" {
		t.Fatalf("card %s", name)
	}
	if _, _, err := agent.acceptToolsLoad(t.Context(), "load", []string{"ls"}); err == nil || !strings.Contains(err.Error(), "ur ls") {
		t.Fatalf("typed load: %v", err)
	}
	limited, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestWeakModel, Tools: []string{harnessToolUr, "grep"}, Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	other := limited.(*harnessAgent)
	if offer := other.toolStartEvent(t.Context(), call); offer.Field("commandTool") != nil {
		t.Fatal("unavailable command received a card")
	}
	if result := other.runCall(t.Context(), other.run, call); !result.isError {
		t.Fatal("ur escaped the explicit tool ceiling")
	}
}
