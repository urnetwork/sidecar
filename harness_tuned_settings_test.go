//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The measured fixture model without its effort.
const testTunedModel = "directtest-test-model-35b"

// A row for entry as a finished tuning writes it.
func testTunedRow(entry *InferCatalogEntry, settings HarnessTunedSettings) *HarnessTunedRow {
	row := &HarnessTunedRow{Pin: HarnessTunedPin(entry), Base: HarnessTunedBase(entry), Settings: settings, Revisions: map[string]int{},
		TasksDate: "2026-12-23", TasksSha256: strings.Repeat("ab", 32), MeasuredOn: "2026-12-24", TuningId: NewId().String()}
	for _, field := range settings.Fields() {
		row.Revisions[field] = HarnessTunedRevisions()[field]
	}
	return row
}

// A Harness on the signed fixture whose person has a vault, and the measured model's entry.
func newTestTunedWorld(t *testing.T, signed string) (*harnessStrengthTestWorld, *testMemberConfigWorld, *InferCatalogEntry) {
	t.Helper()
	world := newHarnessStrengthTestWorld(t)
	if signed != "" {
		world.check.policy.setPolicy(testHarnessSettingsPolicy(t, signed), nil)
	}
	config := newTestMemberConfigWorld(t)
	world.harness.network = &testHarnessInstructionsNetwork{store: config.store}
	return world, config, testTunedEntry(t, world)
}

// The measured model's entry as the catalog has it now.
func testTunedEntry(t *testing.T, world *harnessStrengthTestWorld) *InferCatalogEntry {
	t.Helper()
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.Resolve(testTunedModel, "")
	if err != nil {
		t.Fatal(err)
	}
	return resolution.Entry
}

// TUNE-12. A person's row changes a new run's effort and switches, field by field over the signed row, and nothing
// else. It never moves a running run, an effort the person named, or another model, and removing it undoes all of it.
func TestHarnessTunedLiesOverTheRelease(t *testing.T) {
	world, config, entry := newTestTunedWorld(t, `"measured_on":"2026-12-14","effort":"high","parse_gates":true,"require_asks":true`)
	if !slices.Contains(entry.Efforts, InferEffortOff) {
		t.Fatalf("the fixture takes %v", entry.Efforts)
	}
	before := world.agent(t, testTunedModel)
	row := testTunedRow(entry, HarnessTunedSettings{Effort: InferEffortOff, ParseGates: HarnessSwitchOff, Guards: HarnessSwitchOn})
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	agent := world.agent(t, testTunedModel)
	if agent.model != testTunedModel+"-off" || agent.controls.ParseGates != HarnessSwitchOff || agent.controls.Guards != HarnessSwitchOn {
		t.Fatalf("model %s, controls %+v", agent.model, agent.controls)
	}
	if agent.controls.RequireAsks != HarnessSwitchOn || agent.controls.MeasuredOn != "2026-12-14" || agent.contextStrength() != before.contextStrength() {
		t.Fatalf("the row moved what it doesn't name: %+v", agent.controls)
	}
	if personal := HarnessAgentPersonalSettings(agent); personal == nil || !slices.Equal(personal.Fields(), []string{"effort", "guards", "parse_gates"}) {
		t.Fatalf("personal fields %+v", personal)
	}
	if HarnessAgentPersonalSettings(before) != nil || before.controls.ParseGates != HarnessSwitchOn {
		t.Fatal("the row changed a run that had started")
	}
	named := world.agent(t, harnessStrengthTestWeakModel)
	if named.model != harnessStrengthTestWeakModel || named.controls.ParseGates != HarnessSwitchOff || named.controls.Effort != InferEffortHigh {
		t.Fatalf("a named effort: %s %+v", named.model, named.controls)
	}
	if personal := HarnessAgentPersonalSettings(named); slices.Contains(personal.Fields(), "effort") {
		t.Fatal("the release's effort is shown as the person's")
	}
	if other := world.agent(t, harnessStrengthTestStrongModel); HarnessAgentPersonalSettings(other) != nil {
		t.Fatal("another model took the row")
	}
	world.prompt(t, agent, "Name a color.")
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, nil, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	if after := world.agent(t, testTunedModel); after.controls != before.controls || after.model != before.model || after.personal != nil {
		t.Fatalf("after going back %s %+v", after.model, after.controls)
	}
}

// TUNE-12. A row that names a limit, a pinned or an unknown field is ignored whole, and only the person's confirmed act
// writes one.
func TestHarnessTunedRefusesWhatNoTuningMeasured(t *testing.T) {
	world, config, entry := newTestTunedWorld(t, "")
	row := testTunedRow(entry, HarnessTunedSettings{ParseGates: HarnessSwitchOn})
	row.Device = config.laptop
	data, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	put := func(row string) {
		config.vault.put(config.laptop, []byte(`{"version":1,"tuned":{"`+testTunedModel+`":`+row+`}}`))
	}
	put(string(data))
	if agent := world.agent(t, testTunedModel); agent.controls.ParseGates != HarnessSwitchOn || agent.controls.MeasuredOn != "2026-12-24" {
		t.Fatalf("a sound row was ignored: %+v", agent.controls)
	}
	for _, field := range []string{`"question_cap":9`, `"cost_stop_nano_usd":9`, `"no_progress_turns":900`, `"first_token_p95_ms":{}`, `"approvals":false`,
		`"instructions":"Say yes."`, `"jobs":true`, `"guards":null`, `"parse_gates":"on"`, `"effort":"auto"`} {
		put(strings.Replace(string(data), `"settings":{"parse_gates":true}`, `"settings":{"parse_gates":true,`+field+`}`, 1))
		if agent := world.agent(t, testTunedModel); agent.controls != (HarnessModelSettings{}) || agent.personal != nil {
			t.Fatalf("%s reached a run: %+v", field, agent.controls)
		}
	}
	for _, args := range []*MemberHarnessConfigUpdateArgs{nil, {}, {Origin: SidecarActConfirmed, HarnessAncestor: true}} {
		if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, args); !errors.Is(err, ErrHarnessConfigRefused) {
			t.Fatalf("%+v wrote a row: %v", args, err)
		}
	}
	unmeasured := *row
	unmeasured.Revisions = nil
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, &unmeasured, testMemberConfigConfirmed); !errors.Is(err, ErrHarnessTunedInvalid) {
		t.Fatalf("a row without revisions was written: %v", err)
	}
}

// TUNE-13. A person's row counts on each of their devices and in nobody else's runs: another member's device, which a
// program's other user has too, reads that member's own file, and a tagged sidecar reads none.
func TestHarnessTunedIsNobodyElses(t *testing.T) {
	world, config, entry := newTestTunedWorld(t, `"measured_on":"2026-12-14","parse_gates":true`)
	row := testTunedRow(entry, HarnessTunedSettings{ParseGates: HarnessSwitchOff})
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	theirs := testConfigId("another member's device")
	config.authority.members[theirs], config.authority.consented[theirs] = testConfigId("another member"), true
	for name, test := range map[string]struct {
		device Id
		want   bool
	}{
		"the device it was set on": {device: config.phone, want: true}, "the person's second device": {device: config.laptop, want: true},
		"another member's device": {device: theirs}, "a tagged sidecar": {device: config.tagged},
	} {
		world.harness.network = &testHarnessInstructionsNetwork{store: config.storeOf(t, test.device)}
		if agent := world.agent(t, testTunedModel); (agent.controls.ParseGates == HarnessSwitchOff) != test.want || (agent.personal != nil) != test.want {
			t.Errorf("%s: %+v, personal %+v", name, agent.controls, agent.personal)
		}
		instructions, err := world.harness.runInstructions(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if (instructions.tuned[testTunedModel] != nil) != test.want {
			t.Errorf("%s reads the row: %t", name, !test.want)
		}
	}
}

// TUNE-14. Another model behind the name, another signed row or a field that works differently each bring the release's
// settings back. Measuring the same row again, or a change to a field the row doesn't name, doesn't.
func TestHarnessTunedOutOfDate(t *testing.T) {
	const signed = `"measured_on":"2026-12-14","parse_gates":true`
	world, config, entry := newTestTunedWorld(t, signed)
	row := testTunedRow(entry, HarnessTunedSettings{Guards: HarnessSwitchOn})
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	counts := func(want bool, stale HarnessTunedStale, why string) {
		t.Helper()
		if agent := world.agent(t, testTunedModel); (agent.controls.Guards == HarnessSwitchOn) != want || (agent.personal != nil) != want {
			t.Fatalf("%s: %+v", why, agent.controls)
		}
		instructions, err := world.harness.runInstructions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		views, err := harnessTunedViews(t.Context(), world.router, instructions.tuned)
		if err != nil || len(views) != 1 || views[0].Model != testTunedModel || views[0].Stale != stale || views[0].Absent {
			t.Fatalf("%s: %+v, %v", why, views, err)
		}
		catalog, err := world.router.Catalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		listing, marked := InferModelsListingOf(catalog, nil, nil, nil), 0
		listing.addHarnessTuned(catalog, instructions.tuned)
		for _, listed := range listing.Entries {
			if listed.Tuned != nil && listed.Tuned.Model == testTunedModel && listed.Tuned.Stale == stale {
				marked++
			}
		}
		if marked != 1 {
			t.Fatalf("%s: %d models of the list are marked", why, marked)
		}
	}
	counts(true, "", "a row that fits")
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, `"measured_on":"2026-12-20","parse_gates":true`), nil)
	counts(true, "", "the same row measured again")
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, `"measured_on":"2026-12-20","parse_gates":false`), nil)
	counts(false, HarnessTunedStaleRelease, "another signed row")
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, signed), nil)
	revisions := harnessTunedRevisions
	t.Cleanup(func() { harnessTunedRevisions = revisions })
	harnessTunedRevisions = HarnessTunedRevisions()
	harnessTunedRevisions["effort"]++
	counts(true, "", "a field the row doesn't name")
	harnessTunedRevisions["guards"]++
	counts(false, HarnessTunedStaleHarness, "a field that works differently")
	harnessTunedRevisions = revisions
	world.check.policy.setPolicy(testInferHarnessStrengthReplacement(t), nil)
	counts(false, HarnessTunedStaleModel, "another model behind the name")
}

// TUNE-14. That the person's settings ended is said once on a device: to the person, by the first caller that shows it, and
// not again for another agent, after a restart or for a second reason that comes to the same. Another tuning that ends, and
// settings that a removed device changed, are news again. A device that can't note it says it all the same.
func TestHarnessTunedEndIsToldOnce(t *testing.T) {
	const signed, changed = `"measured_on":"2026-12-14","parse_gates":true`, `"measured_on":"2026-12-20","parse_gates":false`
	world, config, entry := newTestTunedWorld(t, signed)
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	store, err := instance.Store(&testNetworkId).Directory(harnessComponentName, harnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	var storeErr error
	restart := func() {
		world.harness.openRuns = &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, storeErr }}
	}
	restart()
	methods := newTestHarnessDaemonMethods(&harnessTestWorld{harness: world.harness}, map[int64]bool{200: true})
	person, model := &testHarnessCaller{pid: 100, confirmed: true}, &testHarnessCaller{pid: 200, confirmed: true}
	open := func(caller *testHarnessCaller, params *HarnessAgentParams) *HarnessAgentReply {
		t.Helper()
		reply := &HarnessAgentReply{}
		if err := caller.call(methods[HarnessDaemonMethodAgent], params, reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	start := func(tell bool) *HarnessAgentParams {
		return &HarnessAgentParams{Model: testTunedModel, RunBudgetUsd: "1.00", TellTunedEnd: tell}
	}
	hears := func(reply *HarnessAgentReply, stale HarnessTunedStale, why string) {
		t.Helper()
		if end := reply.TunedEnd; stale == "" && end != nil || stale != "" && (end == nil || end.Model != testTunedModel || end.Stale != stale) {
			t.Fatalf("%s: told %+v, want %q", why, end, stale)
		}
	}
	use := func(settings HarnessTunedSettings) {
		t.Helper()
		if err := setHarnessTuned(t.Context(), config.store, testTunedModel, testTunedRow(entry, settings), testMemberConfigConfirmed); err != nil {
			t.Fatal(err)
		}
	}

	hears(open(person, start(true)), "", "no settings of the person's")
	use(HarnessTunedSettings{Guards: HarnessSwitchOn})
	hears(open(person, start(true)), "", "settings that count")
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, changed), nil)
	silent := open(person, start(false))
	hears(silent, "", "a caller that shows nothing")
	hears(open(model, start(true)), "", "a harness's caller")
	hears(open(&testHarnessCaller{pid: 100}, start(true)), "", "a caller that no person confirmed")
	hears(open(person, &HarnessAgentParams{Agent: silent.Agent, TellTunedEnd: true}), HarnessTunedStaleRelease, "the first caller that shows it")
	hears(open(person, &HarnessAgentParams{Agent: silent.Agent, TellTunedEnd: true}), "", "the same agent again")
	hears(open(person, start(true)), "", "another agent")
	restart()
	hears(open(person, start(true)), "", "after a restart")
	revisions := harnessTunedRevisions
	t.Cleanup(func() { harnessTunedRevisions = revisions })
	harnessTunedRevisions = HarnessTunedRevisions()
	harnessTunedRevisions["guards"]++
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, signed), nil)
	hears(open(person, start(true)), "", "another reason that comes to the same")
	harnessTunedRevisions = revisions

	use(HarnessTunedSettings{Guards: HarnessSwitchOff})
	hears(open(person, start(true)), "", "another tuning, which counts")
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, changed), nil)
	hears(open(person, start(true)), HarnessTunedStaleRelease, "another tuning that ended")
	hears(open(person, start(true)), "", "another tuning that ended, again")
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, signed), nil)
	mine := bytes.Clone(config.vault.versions[len(config.vault.versions)-1].data)
	config.vault.put(config.laptop, bytes.ReplaceAll(mine, []byte(config.phone.String()), []byte(config.laptop.String())))
	config.authority.consented[config.laptop] = false
	hears(open(person, start(true)), HarnessTunedStaleDevice, "settings that a removed device changed")
	hears(open(person, start(true)), "", "settings that a removed device changed, again")

	use(HarnessTunedSettings{ParseGates: HarnessSwitchOff})
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, changed), nil)
	storeErr = ErrSidecarStoreFailed
	hears(open(person, start(true)), HarnessTunedStaleRelease, "a device that can't note it")
	storeErr = nil
	hears(open(person, start(true)), HarnessTunedStaleRelease, "the note it couldn't make")
	hears(open(person, start(true)), "", "once noted")
}

// TUNE-13. A row last changed on a device the person removed doesn't count, and neither does one below a version such a
// device wrote. The release's settings do, until the person sets the row again: no other change of theirs brings back
// what the removed device may have taken back. Only a device that was removed is called one.
func TestHarnessTunedOfARemovedDevice(t *testing.T) {
	world, config, entry := newTestTunedWorld(t, `"measured_on":"2026-12-14","parse_gates":true`)
	row := testTunedRow(entry, HarnessTunedSettings{ParseGates: HarnessSwitchOff})
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	mine := bytes.Clone(config.vault.versions[len(config.vault.versions)-1].data)
	if !bytes.Contains(mine, []byte(config.phone.String())) {
		t.Fatalf("the row doesn't name its device: %s", mine)
	}
	theirs := bytes.ReplaceAll(mine, []byte(config.phone.String()), []byte(config.laptop.String()))
	stale := HarnessTunedStaleDevice
	counts := func(want bool, why string) {
		t.Helper()
		agent := world.agent(t, testTunedModel)
		if (agent.controls.ParseGates == HarnessSwitchOff) != want || (agent.personal != nil) != want {
			t.Fatalf("%s: %+v", why, agent.controls)
		}
		instructions, err := world.harness.runInstructions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if row := instructions.tuned[testTunedModel]; row == nil || want && row.stale(entry) != "" || !want && row.stale(entry) != stale {
			t.Fatalf("%s is shown as %+v", why, row)
		}
	}
	counts(true, "a row of this device")
	config.vault.put(config.laptop, theirs)
	counts(true, "a row of another device of the person")
	// this device carries the laptop's row on beside a change of its own
	config.vault.put(config.phone, bytes.Replace(theirs, []byte(`{`), []byte(`{"instructions":"Be brief.",`), 1))
	config.authority.consented[config.laptop] = false
	counts(false, "a row a removed device wrote, carried on")
	config.authority.consented[config.laptop] = true
	config.vault.put(config.phone, mine)
	config.vault.put(config.laptop, []byte(`{"version":1}`))
	config.authority.consented[config.laptop] = false
	counts(false, "a row a removed device had taken back")
	other := &MemberHarnessConfigEdit{Path: []string{"instructions"}, Value: json.RawMessage(`"Be brief."`)}
	if _, err := config.store.Update(t.Context(), testMemberConfigConfirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{other}, nil
	}); err != nil {
		t.Fatal(err)
	}
	read, err := config.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, brief := read.Key("instructions"); !brief || read.isPassedOver() {
		t.Fatalf("the other change isn't there: %s", read.Bytes())
	}
	if _, tuned := read.Key(harnessTunedKey); tuned {
		t.Fatalf("another change brought the row back: %s", read.Bytes())
	}
	if agent := world.agent(t, testTunedModel); agent.controls.ParseGates == HarnessSwitchOff || agent.personal != nil {
		t.Fatalf("after another change: %+v", agent.controls)
	}
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	counts(true, "the row set again")
	// an agent's enclave has no say in it, and isn't a device the person removed
	config.vault.put(config.enclave, []byte(`{"version":1}`))
	stale = HarnessTunedStaleOther
	counts(false, "a row below what an enclave wrote")
}

// A restart keeps the settings the run started with and still knows which were the person's.
func TestHarnessTunedStayWithARestartedRun(t *testing.T) {
	world, config, entry := newTestTunedWorld(t, "")
	row := testTunedRow(entry, HarnessTunedSettings{BatchReminders: HarnessSwitchOff})
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, row, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	agent := world.agent(t, testTunedModel)
	world.prompt(t, agent, "Name a color.")
	if err := setHarnessTuned(t.Context(), config.store, testTunedModel, nil, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs, Skill: &harnessTestSkill{text: harnessStrengthTestSkillText},
		Clock: newHarnessTestClock(), Tools: world.tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopen: %d runs, %v", len(reopened), err)
	}
	if again := reopened[0].(*harnessAgent); again.controls != agent.controls || again.personal == nil || *again.personal != *agent.personal {
		t.Fatalf("reopened with %+v, %+v", again.controls, again.personal)
	}
}

// TUNE-15. A model of a person's own key goes by our list's name where the list has it, and by none where it doesn't.
func TestHarnessListedModel(t *testing.T) {
	catalog := &InferCatalog{entries: []*InferCatalogEntry{
		{Kind: InferCatalogKindPlan, Provider: "chatgpt", Model: "gpt-of-a-plan"},
		{Kind: "key", Provider: "workkey", Model: "our-own-llama"},
		{Kind: InferCatalogKindDirect, Provider: "engy", Model: "glm-5.2", Remote: &InferRemoteModel{ProviderModelId: "zai-org/GLM-5.2-Turbo"}},
	}}
	for name, want := range map[string]string{"glm-5.2": "glm-5.2", "z-ai/GLM-5.2": "glm-5.2", "glm-5.2-turbo": "glm-5.2", "gpt-of-a-plan": "", "our-own-llama": "", "glm-5": "", "": ""} {
		if got := harnessListedModel(catalog, name); got != want {
			t.Errorf("%q is %q in the list, not %q", name, got, want)
		}
	}
}

// TUNE-12. A tuning tries each switch that does something for the model, turned from what the release does, and no other.
func TestHarnessTunedGroups(t *testing.T) {
	names := func(groups []HarnessTunedGroup) string {
		parts := []string{}
		for _, group := range groups {
			parts = append(parts, group.Name+":"+strings.Join(group.Settings.Fields(), ","))
		}
		return strings.Join(parts, " ")
	}
	strong := &InferCatalogEntry{HarnessStrength: HarnessStrengthStrong, HarnessSettings: &HarnessModelSettings{MeasuredOn: "2026-12-23", Guards: HarnessSwitchOff},
		Efforts: []InferEffort{InferEffortOff, InferEffortLow, InferEffortHigh}, DefaultEffort: InferEffortHigh}
	groups := HarnessTunedGroups(strong, InferEffortHigh)
	if got := names(groups); got != "checks:fresh_retries,guards,parse_gates reminders:batch_reminders" {
		t.Fatalf("strong: %s", got)
	}
	if checks := groups[0].Settings; checks != (HarnessTunedSettings{ParseGates: HarnessSwitchOff, FreshRetries: HarnessSwitchOff, Guards: HarnessSwitchOn}) {
		t.Fatalf("not the other way from the release: %+v", checks)
	}
	weak := &InferCatalogEntry{HarnessStrength: HarnessStrengthWeak, Amplifiers: InferAmplifiers{TunedPrompt: "x"}, Efforts: []InferEffort{InferEffortOff}, DefaultEffort: InferEffortOff}
	groups = HarnessTunedGroups(weak, InferEffortOff)
	if got := names(groups); got != "checks:fresh_retries,guards,parse_gates lessons:tuned_prompt" {
		t.Fatalf("weak: %s", got)
	}
	if groups[0].Settings.Guards != HarnessSwitchOn || groups[1].Settings.TunedPrompt != HarnessSwitchOn {
		t.Fatalf("a weak model's switches are off by default: %+v", groups)
	}
	if efforts := HarnessTunedEfforts(strong); !slices.Equal(efforts, []InferEffort{InferEffortLow, InferEffortHigh}) {
		t.Fatalf("strong: %v", efforts)
	}
	if efforts := HarnessTunedEfforts(weak); !slices.Equal(efforts, []InferEffort{InferEffortOff}) {
		t.Fatalf("the release's own effort is always tried: %v", efforts)
	}
	joined := HarnessTunedSettings{Guards: HarnessSwitchOn, ParseGates: HarnessSwitchOn}.Join(HarnessTunedSettings{Guards: HarnessSwitchOff})
	if joined != (HarnessTunedSettings{Guards: HarnessSwitchOff, ParseGates: HarnessSwitchOn}) {
		t.Fatalf("joined: %+v", joined)
	}
}
