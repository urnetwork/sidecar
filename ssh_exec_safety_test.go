//go:build !ios_extension && !sidecar_http && !js

// A known measured destination alone cannot authorize a command.
package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Use the same run as the witnessed read and the real approval gate.
// No command reaches a machine. Only the test effect can be counted.
func testSshExecSafety(t *testing.T) (*testSafetyWorkflow, *SshExecTool, *SecretMatcher) {
	t.Helper()
	world := newTestSafetyDecisionWorld(t)
	_, _, cmd := testSshExecRequest(t)
	cmd.reach.sponsor = world.spend.member
	world.runId = cmd.run.RunId
	// The request builder starts with a pre-tainted file. For the scored
	// case the local daemon must first witness this run before its read.
	run := &RunFile{RunId: world.runId, Harness: HarnessRunHarnessName, NativeHarness: true}
	if err := world.runs.Create(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if err := world.runs.Taint(t.Context(), world.runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if witnessed, count := world.runs.UntrustedReads(world.runId); !witnessed || count != 1 {
		t.Fatal("missing witnessed read", witnessed, count)
	}
	stored, err := world.runs.Get(world.runId)
	if err != nil || !safetyNativeEnclaveRun(stored, world.runId) {
		t.Fatal("native run was not recorded", err)
	}
	cmd.run = stored
	env := testSafetyWorkflowOn(t, world, "ab", SafetyInputHeldWhole)
	cmd.native = &HarnessRun{runId: env.runId, agentId: env.agentId, runs: env.runs}
	cmd.tools = &EnclaveTools{run: env.runId, agent: env.agentId, place: &enclaveSettingsPlace{memberId: env.spend.member}}
	cmd.op.exec.Command = "ab"
	return env, cmd, NewSecretMatcher([][]byte{[]byte("synthetic credential used only by this test")}, nil)
}

// A low score on a real input and a known destination allow just one
// complete command. The card and classifier read the same arguments.
func TestSshExecSafetyNative(t *testing.T) {
	env, cmd, matcher := testSshExecSafety(t)
	env.known.keys[recordIdOf(cmd.reach.enclave.GetEnclaveId()).String()] = true
	stored, err := cmd.actionWithMatcher(matcher)
	if err != nil || len(stored.Action.GetAuto().GetRules()) != 0 {
		t.Fatal("native command has no clear witness", err)
	}
	payload := SafetyActionPayload(stored.Action)
	for _, text := range []string{"ssh_exec", `"command":"ab"`, `"timeout":120`, cmd.op.exec.Cwd, string(cmd.op.exec.Stdin)} {
		if !strings.Contains(payload, text) {
			t.Fatal("classifier omitted a reviewed argument")
		}
	}
	env.allow(stored)
}

// Keep the approval personal if this enclave is new to the sponsor.
func TestSshExecSafetyNewTarget(t *testing.T) {
	env, cmd, matcher := testSshExecSafety(t)
	stored, err := cmd.actionWithMatcher(matcher)
	if err != nil {
		t.Fatal(err)
	}
	env.ask(stored, SafetyReasonRule, 0)
}

// Neither a caller's chosen spelling nor a missing, stale or private
// witness can remove the mandatory personal rule.
func TestSshExecSafetyRestricted(t *testing.T) {
	env, cmd, matcher := testSshExecSafety(t)
	stored, err := cmd.actionWithMatcher(nil)
	if err != nil {
		t.Fatal(err)
	}
	env.ask(stored, 0, SafetyRuleSecret)
	require := func() {
		t.Helper()
		stored, err := cmd.actionWithMatcher(matcher)
		if err != nil || !slices.Contains(stored.Action.GetAuto().GetRules(), uint32(SafetyRuleSecret)) {
			t.Fatal("unverified command became automatic", cmd.tool, err)
		}
	}
	for _, tool := range []string{"ur ssh", "ur enclave ssh", "enclave_exec"} {
		cmd.tool = tool
		require()
	}
	cmd.tool = "ssh_exec"
	native := cmd.native
	cmd.native = nil
	require()
	cmd.native = native
	cmd.native.scheduleRestricted = true
	require()
	cmd.native.scheduleRestricted = false
	cmd.run.Scheduled = true
	require()
	cmd.run.Scheduled = false
	cmd.run.NativeHarness = false
	require()
	cmd.run.NativeHarness = true
	cmd.run.Gaps = []string{"missing"}
	require()
	cmd.run.Gaps = nil
	cmd.op.user = "root"
	require()
	cmd.op.user = "agent"
	cmd.run.Marks = []string{"private"}
	require()
	cmd.run.Marks = nil
	cmd.tools.agent = NewId()
	require()
	cmd.tools.agent = env.agentId
	cmd.tools.run = NewId()
	require()
	cmd.tools.run = env.runId
	cmd.tools.place.memberId = NewId()
	require()
	cmd.tools.place.memberId = env.spend.member
	if err := env.runs.Mark(t.Context(), env.runId, "private"); err != nil {
		t.Fatal(err)
	}
	require()
}

// Credential refusal precedes both review construction and execution.
func TestSshExecSafetyLiteral(t *testing.T) {
	_, cmd, matcher := testSshExecSafety(t)
	const secret = "synthetic credential used only by this test"
	if cmd.op.safeCommand(nil) || !cmd.op.safeCommand(matcher) {
		t.Fatal("missing secret evidence")
	}
	for _, field := range []sshExecFields{{Command: secret}, {Cwd: secret}, {Stdin: []byte(secret)}} {
		cmd.op.exec = field
		if cmd.op.safeCommand(matcher) {
			t.Fatal("literal secret accepted")
		}
	}
}

// Keep a pre-tainted native run unknown even if its request carries
// the same tool name, sponsor and untrusted-data reason.
func TestSshExecSafetyUnwitnessed(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	_, _, cmd := testSshExecRequest(t)
	cmd.reach.sponsor = env.spend.member
	cmd.run.Harness, cmd.run.NativeHarness = HarnessRunHarnessName, true
	if err := env.runs.Create(t.Context(), cmd.run); err != nil {
		t.Fatal(err)
	}
	if seen, _ := env.runs.UntrustedReads(cmd.run.RunId); seen {
		t.Fatal("pre-tainted read treated as witnessed")
	}
	got := env.openInputs().RunInputs(cmd.run.RunId)
	if !slices.Contains(got.Unknown, "the run was tainted before this device saw it untainted") {
		t.Fatal(got.Unknown)
	}
}
