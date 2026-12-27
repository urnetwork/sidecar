//go:build !ios_extension && !sidecar_http && !js

// The Harness's ssh_exec with a stand-in (DESIGN-COMPUTE §37.16). The whole path, with an enclave behind it, is
// HUMAN-1 to HUMAN-3 in server/sidecare2e; here is what holds before any enclave is reached.

package sidecar

import (
	"strings"
	"testing"
)

// The dialog's Submit approves the whole call, so one with a stand-in asks for no kind 24 of its own, in any run. Every
// other command of such a run still does.
func TestHarnessSshPrivateTier(t *testing.T) {
	tool := &harnessSshExec{harness: newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil).harness}
	call := &HarnessCall{toolName: "ssh_exec", agent: &harnessAgent{lifeCtx: t.Context()}, run: &HarnessRun{scheduleRestricted: true}}
	for _, test := range []struct {
		args string
		tier string
	}{
		{args: `{"host":"build1","command":"login < ⟦ask:password:Registry⟧"}`, tier: HarnessToolTierWrite},
		{args: `{"host":"build1","command":"login < \u27e6secret:registry\u27e7"}`, tier: HarnessToolTierWrite},
		{args: `{"host":"build1","command":"login"}`, tier: HarnessToolTierOutward},
		{args: `{"host":"build1","command":"login","stdin":"⟦ask:password:Registry⟧"}`, tier: HarnessToolTierOutward},
	} {
		if tier := tool.RunTier(call, []byte(test.args)); tier != test.tier {
			t.Errorf("%s is %s, want %s", test.args, tier, test.tier)
		}
	}
}

// On a laptop that reaches no enclave a command with a stand-in runs nowhere, and a stand-in where the tool takes none
// is refused as malformed. The agent reads why and goes on.
func TestHarnessSshPrivateRefusals(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"ssh_exec": {Name: "ssh_exec", BuiltIn: true, Profiles: []HarnessProfile{HarnessProfileLocal},
		New: func(harness *Harness) (HarnessTool, error) { return &harnessSshExec{harness: harness}, nil }}}
	expected := map[string]string{
		"call_away":  `enclave "build1"`,
		"call_stdin": ErrHumanInputField.Error(),
		"call_cwd":   errSshExecPrivate.Error(),
		"call_limit": errSshExecPrivate.Error(),
		"call_other": errSshExecPrivate.Error(),
		"call_host":  ErrSshCommandRefused.Error(),
	}
	world := newHarnessTestWorld(t, router, tools, nil)
	router.script(harnessToolsCall(
		[3]string{"call_away", "ssh_exec", `{"host":"build1","command":"login < ⟦ask:password:Registry⟧"}`},
		[3]string{"call_stdin", "ssh_exec", `{"host":"build1","command":"login","stdin":"⟦ask:password:Registry⟧"}`},
		[3]string{"call_cwd", "ssh_exec", `{"host":"build1","command":"login < ⟦ask:password:Registry⟧","cwd":"/srv"}`},
		[3]string{"call_limit", "ssh_exec", `{"host":"build1","command":"login < ⟦ask:password:Registry⟧","timeout":5}`},
		[3]string{"call_other", "ssh_exec", `{"host":"build1","command":"login < ⟦ask:password:Registry⟧","or_hosts":["build2"],"setup":"fetch"}`},
		[3]string{"call_host", "ssh_exec", `{"host":"two words","command":"login < ⟦ask:password:Registry⟧"}`},
	), harnessTextCall("None of them ran."))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Log in to the registry.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	requests := router.made()
	if len(requests) != 2 {
		t.Fatalf("the model was asked %d times", len(requests))
	}
	for _, message := range requests[1].Messages {
		if message.Role != InferRoleTool {
			continue
		}
		if want, ok := expected[message.ToolCallId]; !ok || !strings.Contains(message.Text(), want) {
			t.Errorf("%s answers %q, want %q", message.ToolCallId, message.Text(), want)
		}
		delete(expected, message.ToolCallId)
	}
	if len(expected) != 0 {
		t.Errorf("no answer to %v", expected)
	}
}

// The runner takes a Harness call's authority for that call's own device, run and agent alone, and only for a command its
// person is asked about.
func TestHumanEnclaveHarnessAuthority(t *testing.T) {
	core := &Sidecar{}
	tools := &EnclaveTools{core: core, run: NewId(), agent: NewId()}
	own := HumanInputRequest{RunId: tools.run, AgentId: tools.agent}
	for _, test := range []struct {
		name    string
		device  *humanEnclaveDevice
		request HumanInputRequest
		asks    int
		holds   bool
	}{
		{name: "its own", device: &humanEnclaveDevice{core: core, harness: tools}, request: own, asks: 1, holds: true},
		{name: "another run", device: &humanEnclaveDevice{core: core, harness: tools}, request: HumanInputRequest{RunId: NewId(), AgentId: tools.agent}, asks: 1},
		{name: "another agent", device: &humanEnclaveDevice{core: core, harness: tools}, request: HumanInputRequest{RunId: tools.run, AgentId: NewId()}, asks: 1},
		{name: "another device", device: &humanEnclaveDevice{core: &Sidecar{}, harness: tools}, request: own, asks: 1},
		{name: "the person's own", device: &humanEnclaveDevice{core: core, person: true, harness: tools}, request: own, asks: 1},
		{name: "nothing asked", device: &humanEnclaveDevice{core: core, harness: tools}, request: own},
	} {
		if holds := test.device.harnessCall(&test.request, test.asks); holds != test.holds {
			t.Errorf("%s: %t, want %t", test.name, holds, test.holds)
		}
	}
}
