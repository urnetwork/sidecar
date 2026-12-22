//go:build !ios_extension && !sidecar_http

// The strengths a signed policy gives a plan's models, on synthetic definitions and lists (HSTR-1, HSTR-4).
package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// provider's definition with a literal models member.
func testPlanStrengthLine(provider, models string) []byte {
	return []byte("[" + strings.TrimSuffix(provider, "}") + `,"models":` + models + "}]")
}

const testPlanStrengthModels = `[
	{"model_id": "Top", "frontier": true},
	{"model_id": "small", "harness": "weak", "measured": true, "measured_on": "2026-12-14",
		"harness_settings": {"measured_on": "2026-12-14", "effort": "high", "no_progress_turns": 34}}
]`

// A plan's model takes its frontier mark, measurement and swept effort from the signed definition, and one the
// definition leaves out runs strong at the company's first effort. No copy keeps a claim the definition didn't make.
func TestPlanModelStrength(t *testing.T) {
	definitions, err := ParsePlanDefinitions(testPlanStrengthLine(testPlanGrokDefinition, testPlanStrengthModels), testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	definition := definitions.Get(PlanIdGrok)
	path := &planPath{settings: DefaultPlanSettings(), infer: DefaultInferSettings()}
	efforts := []InferEffort{InferEffortLow, InferEffortMedium, InferEffortHigh}
	login := &PlanLogin{Id: PlanIdGrok, ModelsAtMs: 1, Models: []planListedModel{
		{Id: "Top", Visible: true, ContextWindow: 8192, Efforts: efforts},
		{Id: "small", Visible: true, ContextWindow: 8192, Efforts: efforts},
		{Id: "other", Visible: true, ContextWindow: 8192, Efforts: efforts},
	}}
	catalogOf := func(rows []*InferCatalogEntry) *InferCatalog {
		t.Helper()
		catalog, err := newInferCatalog(rows, nil, "", path.infer)
		if err != nil {
			t.Fatal(err)
		}
		return catalog
	}
	resolve := func(catalog *InferCatalog, name string, effort string) *InferCatalogResolution {
		t.Helper()
		resolution, err := catalog.Resolve(name, effort)
		if err != nil {
			t.Fatal(err)
		}
		return resolution
	}
	selection := &planSelection{path: path, version: testPlanPolicyVersion}
	rows := path.entries(selection, definition, login)
	catalog := catalogOf(rows)

	top := resolve(catalog, "grok-top", "")
	if entry := top.Entry; entry.HarnessStrength != HarnessStrengthWeak || !entry.Frontier || entry.Measured || entry.HarnessSettings != nil || top.Effort != InferEffortLow {
		t.Errorf("the frontier model at %s: %+v", top.Effort, entry)
	}
	small := resolve(catalog, "grok-small", "")
	if entry := small.Entry; entry.HarnessStrength != HarnessStrengthWeak || entry.Frontier || !entry.Measured || entry.MeasuredOn != "2026-12-14" ||
		entry.HarnessSettings == nil || entry.HarnessSettings.NoProgressTurns != 34 || small.Effort != InferEffortHigh || small.Name != "grok-small-high" {
		t.Errorf("the measured model as %s: %+v", small.Name, entry)
	}
	if named := resolve(catalog, "grok-small-medium", ""); named.Effort != InferEffortMedium {
		t.Errorf("the name's own effort gave way to %s", named.Effort)
	}
	other := resolve(catalog, "grok-other", "")
	if entry := other.Entry; entry.HarnessStrength != HarnessStrengthStrong || entry.Frontier || entry.Measured || entry.HarnessSettings != nil || other.Effort != InferEffortLow {
		t.Errorf("the model the policy leaves out at %s: %+v", other.Effort, entry)
	}

	// a call stands on the claims its context was built from
	again := catalogOf(path.entries(selection, definition, login))
	if !inferModelSelectionMatches(small, resolve(again, small.Name, "")) {
		t.Error("the same definition and list gave another selection")
	}
	unmarked := definition.clone()
	unmarked.Models = nil
	if inferModelSelectionMatches(small, resolve(catalogOf(path.entries(selection, unmarked, login)), small.Name, "")) {
		t.Error("a selection outlived its measurement")
	}

	claimed := rows[2].clone()
	claimed.HarnessStrength, claimed.Measured, claimed.MeasuredOn = HarnessStrengthWeak, true, "2026-12-14"
	if entry := resolve(catalogOf([]*InferCatalogEntry{claimed}), "grok-other", "").Entry; entry.HarnessStrength != HarnessStrengthStrong || entry.Measured {
		t.Errorf("a copy kept a strength no policy gave it: %+v", entry)
	}

	// the company dropped the swept effort: the strength stands and the settings of the other model go
	login.Models[1].Efforts = efforts[:2]
	dropped := resolve(catalogOf(path.entries(selection, definition, login)), "grok-small", "")
	if entry := dropped.Entry; entry.HarnessStrength != HarnessStrengthWeak || !entry.Measured || entry.HarnessSettings != nil || dropped.Effort != InferEffortLow {
		t.Errorf("without its swept effort, at %s: %+v", dropped.Effort, entry)
	}
}

// The member is optional and strict, on a plan that is off too, and never on a plan that takes whole tasks.
func TestPlanModelDefinition(t *testing.T) {
	const managed = `{"id":"google","on":true,"runtime":"agy","least_version":"1.5.22","text":"plan:google"}`
	set, err := ParsePlanDefinitions(testPlanStrengthLine(testPlanChatGptDefinition, testPlanStrengthModels), testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	copied := set.Get(PlanIdChatGpt)
	if len(copied.Models) != 2 || copied.Models[0].ModelId != "Top" || !copied.Models[0].Frontier {
		t.Fatalf("the signed models %+v", copied.Models)
	}
	copied.Models[0].Frontier = false
	copied.Models[1].HarnessSettings.NoProgressTurns = 1
	if kept := set.Get(PlanIdChatGpt).Models; !kept[0].Frontier || kept[1].HarnessSettings.NoProgressTurns != 34 {
		t.Error("a copy changed the signed models")
	}
	refuse := func(line []byte) {
		t.Helper()
		if set, err := ParsePlanDefinitions(line, testPlanPolicyVersion, nil); set != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("accepted %s", line)
		}
	}
	for _, models := range []string{"null", "{}", "[null]", "[{}]", `[{"model_id":"bad id"}]`,
		`[{"model_id":"X","price":1}]`,
		`[{"model_id":"X","harness":"lean"}]`,
		`[{"model_id":"X","harness":"weak"}]`,
		`[{"model_id":"X","frontier":true,"harness":"strong"}]`,
		`[{"model_id":"X","measured":true}]`,
		`[{"model_id":"X","measured_on":"2026-12-14"}]`,
		`[{"model_id":"X","harness":"weak","measured":true,"measured_on":"December"}]`,
		`[{"model_id":"X","harness_settings":{"measured_on":"2026-12-14"}}]`,
		`[{"model_id":"X"},{"model_id":"X"}]`,
		`[{"model_id":"X"},{"model_id":"x"}]`,
	} {
		refuse(testPlanStrengthLine(testPlanGrokDefinition, models))
	}
	refuse(testPlanStrengthLine(strings.Replace(testPlanGrokDefinition, `"on": true`, `"on": false`, 1), "[{}]"))
	refuse(testPlanStrengthLine(managed, `[{"model_id":"X"}]`))
}

// The pipeline signs no plan that describes its models until every release in use reads them, a plan that is off
// included, since an older release would refuse the whole line.
func TestPolicyBuilderHoldsPlanModels(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	off := strings.Replace(testPlanGrokDefinition, `"on": true`, `"on": false`, 1)
	for _, definition := range []string{testPlanGrokDefinition, off} {
		changes := &ComputePolicyChangeSet{Plans: json.RawMessage(testPlanStrengthLine(definition, testPlanStrengthModels))}
		builder.settings.PlanModelsSignable = false
		_, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: changes})
		testAttestWantBuildRefused(t, "plan models no older release reads", err, errComputePolicyBuildPlanModels)
		builder.settings.PlanModelsSignable = true
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: changes})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := builder.CheckSignable(built.Document); err != nil {
			t.Fatal(err)
		}
		builder.settings.PlanModelsSignable = false
		_, err = builder.CheckSignable(built.Document)
		testAttestWantBuildRefused(t, "sign plan models no older release reads", err, errComputePolicyBuildPlanModels)
	}
	if DefaultComputePolicyBuildSettings().PlanModelsSignable {
		t.Error("the pipeline signs plan models by default")
	}
}
