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
		{`ur find "release notes" --path ur://acme/docs`, []string{"find", "release notes", "--path", "ur://acme/docs"}},
		{`rg -n 'parse_config' ur://acme/app`, []string{"rg", "-n", "parse_config", "ur://acme/app"}},
		{`open notes/week\ 1.md`, []string{"open", "notes/week 1.md"}},
		{`agents summary "I read \"it\""`, []string{"agents", "summary", `I read "it"`}},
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

// A live weak run can use its allowed file commands and help. Person-only commands and boundary tools
// are refused with the right advice. The model receives a ur result even for a native handler.
func TestHarnessUrCommandThroughRun(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{harnessToolUr, "read"}
	world := newHarnessModeTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessModeTestLeanModel)
	if _, _, offered := agent.toolSet.tool("ls"); offered {
		t.Fatal("a hidden command was declared as a tool")
	}
	script.push([][3]string{
		{"h", harnessToolUr, `{"command":"ur help"}`},
		{"list", harnessToolUr, `{"command":"ls"}`},
		{"boundary", harnessToolUr, `{"command":"agents send"}`},
		{"person", harnessToolUr, `{"command":"models set"}`},
		{"shell", harnessToolUr, `{"command":"ls; bash"}`},
		{"input", harnessToolUr, `{"command":"ls","stdin":"⟦secret:key⟧"}`},
	}, "Done.")
	world.prompt(t, agent, "List the workspace.")
	for _, row := range []struct {
		id, contains string
		failed       bool
	}{
		{"h", "ur ls", false}, {"list", "", false}, {"boundary", "agent_send", true},
		{"person", "person", true}, {"shell", "shell", true}, {"input", "stand-in", true},
	} {
		result := harnessToolsLoadResult(t, world, agent, row.id)
		if result.ToolName() != harnessToolUr || result.IsError() != row.failed || !strings.Contains(result.Text(), row.contains) {
			t.Errorf("%s: name %q failed %t, text %q", row.id, result.ToolName(), result.IsError(), result.Text())
		}
	}
	if names := world.agent(t, harnessModeTestGuidedModel).toolSet.names; slices.Contains(names, harnessToolUr) {
		t.Errorf("strong run declared ur: %v", names)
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
	write := &harnessTestOutwardTool{&harnessTestTool{name: "evs_write", tier: HarnessToolTierOutward,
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
	world := newHarnessModeTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr],
		"ls": harnessTestSpec(read, true, HarnessProfileLocal), "evs_write": harnessTestSpec(write, true, HarnessProfileLocal)})
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessModeTestLeanModel)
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
