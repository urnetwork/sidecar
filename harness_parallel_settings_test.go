//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Signed per-model choices reach the alias, live agent and router.
package sidecar

import (
	"encoding/json"
	"testing"
	"time"
)

// A refresh applies to the next run. Copying a catalog may never mutate
// the old run or make an edited first-token timing look signed.
func TestHarnessParallelSignedPolicy(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	const fields = `"measured_on":"2026-12-14","effort":"high","park_calls":false,"ask_and_continue":false,"jobs":false,"push_child_answers":false,"batch_reminders":false,"step_reviews":false,"job_foreground_ms":60000,"first_token_p95_ms":{"high":{"under_8k":1700},"off":{"under_8k":3500}}`
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, fields), nil)
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	selected, err := catalog.Resolve("directtest-test-model-35b", "")
	if err != nil || selected.Entry.HarnessSettings == nil || !selected.Entry.matchesPolicyModel() {
		t.Fatalf("signed selection %+v %v", selected, err)
	}
	entry := selected.Entry
	agent := world.agent(t, harnessStrengthTestWeakModel)
	row := agent.controls
	if agent.jobsEnabled() || row.ParkCalls.enabled(true) || row.PushChildAnswers.enabled(true) ||
		row.AskAndContinue.enabled(true) || row.StepReviews.enabled(true) || row.BatchReminders.enabled(true) {
		t.Fatalf("lost measured off %+v", row)
	}
	settings := DefaultHarnessSettings()
	settings.HedgeSampleCount = 1
	var times harnessTokenTimes
	high := harnessTiming(entry, 100)
	off := high
	off.effort = InferEffortOff
	if got := times.delay(high, entry, settings); got != 1700*time.Millisecond {
		t.Fatalf("catalog effort delay %v", got)
	}
	times.record(high, time.Second, 2)
	if times.delay(high, entry, settings) != time.Second || times.delay(off, entry, settings) != 3500*time.Millisecond {
		t.Fatal("cross-effort first-token history")
	}
	entry.HarnessSettings.FirstTokenP95.High.Under8K = 1
	if entry.matchesPolicyModel() || agent.controls.FirstTokenP95.High.Under8K != 1700 {
		t.Fatal("edited timing remained signed or reached a live run")
	}
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, `"measured_on":"2026-12-15","jobs":true,"job_foreground_ms":60000`), nil)
	next := world.agent(t, harnessStrengthTestWeakModel)
	if !next.jobsEnabled() || settings.parallelFor(next.controls).JobForegroundLimit != time.Minute ||
		settings.JobForegroundLimit != 30*time.Second || agent.jobsEnabled() {
		t.Fatal("a policy refresh changed the wrong scope")
	}
}

// Defaults remain on. Negative and overflowing limits, unknown efforts and
// malformed measurements cannot control a new run.
func TestHarnessParallelSettingsRefusal(t *testing.T) {
	for _, field := range []string{
		`"jobs":"false"`, `"ask_and_continue":null`, `"job_foreground_ms":0`, `"job_foreground_ms":-1`,
		`"job_foreground_ms":9223372036854775807`, `"first_token_p95_ms":{"other":{"under_8k":1}}`,
		`"first_token_p95_ms":{"high":{"under_8k":-1}}`, `"first_token_p95_ms":{}`,
	} {
		var controls HarnessModelSettings
		if json.Unmarshal([]byte(`{"measured_on":"2026-12-14",`+field+`}`), &controls) == nil {
			t.Errorf("accepted %s", field)
		}
	}
	defaults := DefaultHarnessSettings()
	if defaults.parallelFor(HarnessModelSettings{}) != defaults || !defaults.jobsEnabled() || !defaults.AskAndContinue || !defaults.ParkCalls || !defaults.PushChildAnswers {
		t.Fatal("lost default parallel settings")
	}
}
