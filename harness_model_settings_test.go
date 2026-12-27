//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// A signed row's deadline measurements reach the run. Their whole numbers are
// plain ints, which the policy format once refused, so no bench correction loaded.
func TestHarnessSettingsReadDeadlineMeasurements(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t,
		`"measured_on":"2026-12-14","deadline_estimate_percent":125,"deadline_wrap_percent":15,"deadline_drift_turns":4`), nil)
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	model, err := catalog.Resolve("directtest-test-model-35b", "")
	if err != nil {
		t.Fatal(err)
	}
	settings := model.Entry.HarnessSettings
	if settings == nil || settings.DeadlineEstimatePercent != 125 || settings.DeadlineWrapPercent != 15 || settings.DeadlineDriftTurns != 4 {
		t.Fatalf("read %+v", settings)
	}
	const pin = `"provider_model_id": "test/model-35b"`
	for _, field := range []string{`"deadline_estimate_percent":1.5`, `"deadline_estimate_percent":"125"`, `"deadline_drift_turns":9223372036854775808`} {
		document := testAttestPolicyEdit(t, pin, pin+`, "harness":"weak", "measured":true,"harness_settings":{"measured_on":"2026-12-14",`+field+`}`)
		if _, err := testAttestVerifyDocument(t, document); err == nil {
			t.Fatalf("read %s", field)
		}
	}
}

// A real test signature over one direct model with a measured strength and its own release settings.
func testHarnessSettingsPolicy(t *testing.T, fields string) *ComputePolicy {
	t.Helper()
	const pin = `"provider_model_id": "test/model-35b"`
	document := testAttestPolicyEdit(t, pin, pin+`, "harness":"weak", "measured":true,"harness_settings":{`+fields+`}`)
	policy, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// A swept effort is the new alias default. A full model name still wins and a changed pin drops the
// measurement. Neither a catalog copy nor a refresh can change an active or reopened run's decisions.
func TestHarnessSettingsStayWithRun(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	policy := testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","effort":"high","parse_gates":true,"summary_reminders":false,"require_asks":true`)
	world.check.policy.setPolicy(policy, nil)
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const name = "directtest-test-model-35b"
	alias, err := catalog.Resolve(name, "")
	if err != nil || alias.Name != name+"-high" || alias.Entry.HarnessSettings == nil || !alias.Entry.matchesPolicyModel() {
		t.Fatalf("swept alias %+v, %v", alias, err)
	}
	off, err := catalog.Resolve(name+"-off", "")
	if err != nil || off.Effort != InferEffortOff {
		t.Fatalf("full effort %+v, %v", off, err)
	}
	data, err := json.Marshal(alias.Entry.HarnessSettings)
	if err != nil || !bytes.Contains(data, []byte(`"summary_reminders":false`)) {
		t.Fatalf("lost explicit false: %s %v", data, err)
	}
	alias.Entry.HarnessSettings.ParseGates = HarnessSwitchOff
	if alias.Entry.matchesPolicyModel() {
		t.Fatal("a settings edit kept its signature binding")
	}
	agent := world.agent(t, harnessStrengthTestWeakModel)
	if !agent.controls.ParseGates.enabled(false) || agent.controls.SummaryReminders.enabled(true) || !agent.controls.RequireAsks.enabled(false) {
		t.Fatalf("initial settings %+v", agent.controls)
	}
	row := harnessAgentReplyOf(agent, false).HarnessSettings
	if row == nil || *row != agent.controls {
		t.Fatal("the daemon omitted the active measurements")
	}
	row.RequireAsks = HarnessSwitchOff
	if !agent.controls.RequireAsks.enabled(false) {
		t.Fatal("a reply shared mutable controls with the agent")
	}
	world.prompt(t, agent, "Name a color.")
	world.check.policy.setPolicy(testInferHarnessStrengthReplacement(t), nil)
	world.prompt(t, agent, "Name a shape.")
	if !agent.controls.ParseGates.enabled(false) || !agent.weakHarness() {
		t.Fatal("the replacement edited the running context")
	}
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs, Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 || reopened[0].(*harnessAgent).controls != agent.controls {
		t.Fatalf("reopen: %d runs, %v", len(reopened), err)
	}
	fresh := world.agent(t, harnessStrengthTestWeakModel)
	if fresh.controls.MeasuredOn != "" || fresh.weakHarness() {
		t.Fatal("a fresh pin inherited the old row")
	}
}

// Old policy rows cannot smuggle a new setting, and a signed setting cannot turn off a boundary.
func TestHarnessSettingsRefuseUndeclaredOrInvalidMeasurements(t *testing.T) {
	const pin = `"provider_model_id": "test/model-35b"`
	for _, fields := range []string{
		`"parse_gates":true`,
		`"measured_on":"2026-02-30","parse_gates":true`,
		`"measured_on":"2026-12-14","parse_gates":0`,
		`"measured_on":"2026-12-14","parse_gates":false,"parse_gates":true`,
		`"measured_on":"2026-12-14","question_cap":-1`,
		`"measured_on":"2026-12-14","no_progress_turns":0`,
		`"measured_on":"2026-12-14","effort":"auto"`,
		`"measured_on":"2026-12-14","end_check":false`,
		`"measured_on":"2026-12-14","approvals":false`,
	} {
		document := testAttestPolicyEdit(t, pin, pin+`, "harness_settings":{`+fields+`}`)
		testAttestWantFormatRefusal(t, fields, document)
	}
	document := testAttestPolicyEdit(t, pin, pin+`, "harness_mode":"guided","harness_settings":{"measured_on":"2026-12-14","parse_gates":false}`)
	testAttestWantFormatRefusal(t, "mixed settings", document)
	world := newHarnessStrengthTestWorld(t)
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","effort":"medium"`), nil)
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Resolve(harnessStrengthTestWeakModel, ""); err == nil {
		t.Fatal("an unavailable provider effort was admitted")
	}
}

// The native mutation path checks the candidate before touching the original. An unmeasured weak run can
// temporarily break syntax. A signed switch turns on the same check as the strong default.
func TestHarnessSettingsParseGateAtMutation(t *testing.T) {
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"], "edit": harnessToolSpecs["edit"]})
	for _, row := range []struct {
		name              string
		model             string
		override, refused bool
	}{
		{name: "strong", model: harnessStrengthTestStrongModel, refused: true},
		{name: "weak", model: harnessStrengthTestWeakModel},
		{name: "measured", model: harnessStrengthTestWeakModel, override: true, refused: true},
	} {
		if row.override {
			world.check.policy.setPolicy(testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","parse_gates":true`), nil)
		}
		agent := world.agent(t, row.model)
		initial := agent.runCall(t.Context(), agent.run, &HarnessPiToolCall{Id: "write", Name: "write", Arguments: json.RawMessage(`{"path":"x.go","content":"package sample\n"}`)})
		if initial.isError {
			t.Fatal(initial.text)
		}
		edit := agent.runCall(t.Context(), agent.run, &HarnessPiToolCall{Id: "edit", Name: "edit", Arguments: json.RawMessage(`{"path":"x.go","edits":[{"oldText":"sample","newText":"{"}]}`)})
		data, _, err := agent.workspace.ReadFile("x.go", 1024)
		if err != nil || edit.isError != row.refused || strings.Contains(string(data), "sample") != row.refused {
			t.Fatalf("%s edit %q, file %q, %v", row.name, edit.text, data, err)
		}
	}
}
