//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"strings"
	"testing"
)

// Exercises both local opt-ins in successive model turns within one native run.
func TestHarnessRgGnuIntegration(t *testing.T) {
	const grep = "grep"
	const record = "needle\n"
	settings := DefaultHarnessSettings()
	settings.GrepFileByteCount = 1024
	settings.OutputByteCount = max(harnessRgResultFooterBytes, harnessGnuGrepFooterBytes) + 132
	legacyGrep := harnessToolSpecs[grep]
	specs := map[string]*HarnessToolSpec{
		HarnessToolRg: HarnessRgToolSpec(),
		grep:          HarnessGnuGrepToolSpec(),
	}
	world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{Settings: settings})
	names := []string{HarnessToolRg, grep}
	agent := world.agent(t, &HarnessAgentSpec{Name: "search-fixture", Profile: HarnessProfileLocal, Tools: names})
	workspace := agent.(*harnessAgent).workspace
	for name, body := range map[string]string{
		"docs/notes.txt": "before\nneedle\nneedle extra\n",
		"patterns.txt":   record,
		"capped.txt":     strings.Repeat(record, 64),
	} {
		if _, err := workspace.WriteFile(name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	rgRecords := (settings.OutputByteCount - harnessRgResultFooterBytes) / len(record)
	grepRecords := (settings.OutputByteCount - harnessGnuGrepFooterBytes) / len(record)
	const stopDetail = `{"exit_code":0,"stop":"output byte limit"}`
	calls := []struct {
		id      string
		tool    string
		input   string
		text    string
		details string
	}{
		{
			id: "rg-list", tool: HarnessToolRg, input: `{"args":["--files","docs"]}`,
			text: "docs/notes.txt\n", details: `{"exit_code":0}`,
		},
		{
			id: "gnu-count", tool: grep, input: `{"args":["-Fc","-f","patterns.txt","docs/notes.txt"]}`,
			text: "2\n", details: `{"exit_code":0}`,
		},
		{
			id: "pi-search", tool: grep, input: `{"pattern":"NEEDLE","path":"docs/notes.txt","literal":true,"ignoreCase":true}`,
			text: "docs/notes.txt:2: needle\ndocs/notes.txt:3: needle extra",
		},
		{
			id: "rg-scope", tool: HarnessToolRg, input: `{"args":["--files","docs","ur://fixture/opaque"]}`,
			text: "rg: EVS paths require EVS search. This tool serves the local workspace.\nexit 2\n", details: `{"exit_code":2}`,
		},
		{
			id: "gnu-scope", tool: grep, input: `{"args":["-f","missing-pattern","docs/notes.txt","../beyond"]}`,
			text: "grep: the path is outside the workspace or names .git: a .. component\nexit 2\n", details: `{"exit_code":2}`,
		},
		{
			id: "rg-cap", tool: HarnessToolRg, input: `{"args":["-F","needle","capped.txt"]}`,
			text:    strings.Repeat(record, rgRecords) + "[sidecar] rg stopped at the output byte limit. Narrow the workspace paths.\n",
			details: stopDetail,
		},
		{
			id: "gnu-cap", tool: grep, input: `{"args":["-F","needle","capped.txt"]}`,
			text:    strings.Repeat(record, grepRecords) + "[sidecar] grep stopped at the output byte limit. Narrow the workspace paths.\n",
			details: stopDetail,
		},
		{
			id: "rg-match", tool: HarnessToolRg, input: `{"args":["-nF","needle","docs/notes.txt"]}`,
			text: "2:needle\n3:needle extra\n", details: `{"exit_code":0}`,
		},
	}
	for _, call := range calls {
		world.router.script(harnessToolsCall([3]string{call.id, call.tool, call.input}))
	}
	world.router.script(harnessTextCall("Search fixture complete."))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Search the shared workspace fixture.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		t.Fatalf("stop reason = %q", reason)
	}
	var results []*HarnessPiMessage
	for _, event := range events {
		if event.Type == HarnessEventMessageEnd {
			if message := event.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
				results = append(results, message)
			}
		}
	}
	requests := world.router.made()
	if len(results) != len(calls) || len(requests) != len(calls)+1 {
		t.Fatalf("%d tool results and %d requests across %d scripted calls", len(results), len(requests), len(calls))
	}
	if len(requests[0].Tools) != len(names) {
		t.Fatalf("the request declared %d tools, want %v", len(requests[0].Tools), names)
	}
	for index, name := range names {
		registered, spec, ok := world.harness.Tools().Tool(name, HarnessProfileLocal)
		declared := requests[0].Tools[index]
		if !ok || spec != specs[name] || declared.Name != name || string(declared.Schema) != string(testHarnessJobDeclaration(t, registered.Schema())) {
			t.Errorf("tool %s was declared as %+v with spec %+v", name, declared, spec)
		}
	}
	for index, want := range calls {
		got := results[index]
		if got.ToolCallId() != want.id || got.ToolName() != want.tool || got.IsError() ||
			got.Text() != want.text || string(got.Details()) != want.details || len(got.Text()) > settings.OutputByteCount {
			t.Errorf("%s result from %s/%s was %q, details %s, error %v. Want %q and %s",
				want.id, got.ToolName(), got.ToolCallId(), got.Text(), got.Details(), got.IsError(), want.text, want.details)
		}
		messages := requests[index+1].Messages
		if len(messages) == 0 {
			t.Fatalf("%s result did not reach the next model request", want.id)
		}
		last := messages[len(messages)-1]
		if last.Role != InferRoleTool || last.ToolCallId != want.id || last.Text() != want.text {
			t.Errorf("%s result reached the model as %+v", want.id, last)
		}
	}
	if agent.Run().Tainted() {
		t.Fatal("local workspace searches tainted the run")
	}
	if _, registered := harnessToolSpecs[HarnessToolRg]; registered || legacyGrep == nil || harnessToolSpecs[grep] != legacyGrep {
		t.Fatal("explicit search specs changed the default registry")
	}
}
