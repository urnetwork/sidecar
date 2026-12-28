//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The strength a plan's signed definition gives its models (plan_strength.go).

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A provider fixture with a literal signed member added to it.
func testPlanStrengthLine(provider, rows string) []byte {
	return []byte("[" + strings.TrimSuffix(provider, "}") + `,"model_strengths":` + rows + "}]")
}

// The line is optional and strict, a copy's rows are its own, and a whole-task plan has none.
func TestPlanModelStrengthDefinition(t *testing.T) {
	const row = `{"model_id":"Plain","frontier":true}`
	for _, provider := range []string{testPlanGrokDefinition, testPlanChatGptDefinition} {
		set, err := ParsePlanDefinitions(testPlanStrengthLine(provider, "["+row+`,{"model_id":"other","frontier":true,"harness":"strong","measured":true,"measured_on":"2026-12-14"}]`), testPlanPolicyVersion, nil)
		if err != nil {
			t.Fatal(err)
		}
		definition := set.List()[0]
		if definition.modelStrength("Plain") != (PlanModelStrength{ModelId: "Plain", Frontier: true}) || definition.modelStrength("plain") != (PlanModelStrength{}) {
			t.Errorf("%s reads %+v", definition.Id, definition.ModelStrengths)
		}
		// a release names the model as the company's list would, in small letters
		if definition.namedModelStrength("plain") != definition.ModelStrengths[0] || definition.namedModelStrength("unlisted") != (PlanModelStrength{}) {
			t.Errorf("%s names the row plain as %+v", definition.Id, definition.namedModelStrength("plain"))
		}
		definition.ModelStrengths[0].Frontier = false
		if !set.Get(definition.Id).ModelStrengths[0].Frontier {
			t.Error("a copy changed the signed row")
		}
	}
	for _, rows := range []string{"null", "{}", "[null]", "[{}]", `[{"model_id":"X"}]`, `[{"frontier":true}]`,
		`[{"model_id":"X","harness":"weak"}]`, `[{"model_id":"X","harness":"strong"}]`, `[{"model_id":"X","frontier":true,"harness":"strong"}]`,
		`[{"model_id":"X","harness":"lean","measured":true}]`, `[{"model_id":"X","measured":true}]`,
		`[{"model_id":"X","harness":"weak","measured":true,"measured_on":"2026-02-30"}]`, `[{"model_id":"X","frontier":true,"measured_on":"2026-12-14"}]`,
		`[{"model_id":"X","frontier":true,"price":1}]`, `[{"model_id":"X","model_id":"Y","frontier":true}]`, `[{"model_id":"bad id","frontier":true}]`,
		"[" + row + "," + row + "]", "[" + row + `,{"model_id":"plain","frontier":true}]`,
		`[{"model_id":"` + strings.Repeat("a", DefaultAttestSettings().PolicyMaxIdByteCount+1) + `","frontier":true}]`,
	} {
		if set, err := ParsePlanDefinitions(testPlanStrengthLine(testPlanGrokDefinition, rows), testPlanPolicyVersion, nil); set != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("a definition took the rows %s: %v", rows, err)
		}
	}
	const managed = `{"id":"google","on":true,"runtime":"agy","least_version":"1.5.22","text":"plan:google"}`
	for _, rows := range []string{"[]", "[" + row + "]"} {
		if set, err := ParsePlanDefinitions(testPlanStrengthLine(managed, rows), testPlanPolicyVersion, nil); set != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("a whole-task plan took the rows %s: %v", rows, err)
		}
	}
}

// A plan's model runs in the harness the signed definition gives its exact id: weak for a frontier mark, the bench's
// measurement over it, and strong for any other. A changed copy of a row claims nothing.
func TestPlanModelStrengthDecidesTheHarness(t *testing.T) {
	settings := DefaultInferSettings()
	list := func(rows string) []*InferCatalogEntry {
		t.Helper()
		definitions, err := ParsePlanDefinitions(testPlanStrengthLine(testPlanGrokDefinition, rows), testPlanPolicyVersion, nil)
		if err != nil {
			t.Fatal(err)
		}
		path := &planPath{infer: settings}
		return path.entries(&planSelection{path: path, version: testPlanPolicyVersion}, definitions.Get(PlanIdGrok), &PlanLogin{ModelsAtMs: 1, Models: []planListedModel{
			{Id: "Plain", Visible: true, ContextWindow: 8192}, {Id: "other", Visible: true, ContextWindow: 8192},
		}})
	}
	claims := func(entries []*InferCatalogEntry) []string {
		t.Helper()
		catalog, err := newInferCatalog(entries, nil, "", settings)
		if err != nil {
			t.Fatal(err)
		}
		said := []string{}
		for _, entry := range catalog.Entries() {
			said = append(said, fmt.Sprintf("%s %s frontier=%t measured=%t %s", entry.Model, entry.HarnessStrength, entry.Frontier, entry.Measured, entry.MeasuredOn))
		}
		return said
	}
	const other = "other strong frontier=false measured=false "
	for _, test := range []struct{ rows, want string }{
		{rows: "[]", want: "plain strong frontier=false measured=false "},
		{rows: `[{"model_id":"plain","frontier":true}]`, want: "plain strong frontier=false measured=false "},
		{rows: `[{"model_id":"Plain","frontier":true}]`, want: "plain weak frontier=true measured=false "},
		{rows: `[{"model_id":"Plain","frontier":true,"harness":"strong","measured":true,"measured_on":"2026-12-14"}]`, want: "plain strong frontier=true measured=true 2026-12-14"},
		{rows: `[{"model_id":"Plain","harness":"weak","measured":true,"measured_on":"2026-12-14"}]`, want: "plain weak frontier=false measured=true 2026-12-14"},
	} {
		if said := strings.Join(claims(list(test.rows)), "\n"); said != test.want+"\n"+other {
			t.Errorf("with %s the catalog says\n%s", test.rows, said)
		}
	}
	for _, change := range []func(*InferCatalogEntry){
		func(entry *InferCatalogEntry) { entry.HarnessStrength = HarnessStrengthStrong },
		func(entry *InferCatalogEntry) { entry.Measured = true },
		func(entry *InferCatalogEntry) { entry.Family = "maker-1" },
	} {
		entries := list(`[{"model_id":"Plain","frontier":true}]`)
		change(entries[0])
		if said := claims(entries[:1]); said[0] != "plain strong frontier=false measured=false " {
			t.Errorf("a changed copy still claims %s", said[0])
		}
	}
	// a copy with no selection at all is no plan's model
	unbound := list("[]")[:1]
	unbound[0].plan = nil
	if catalog, err := newInferCatalog(unbound, nil, "", settings); err == nil || catalog != nil {
		t.Errorf("a catalog took a plan's model without its selection: %v", err)
	}
}

const testPlanStrengthModels = `[
	{"model_id": "Top", "frontier": true},
	{"model_id": "small", "harness": "weak", "measured": true, "measured_on": "2026-12-14",
		"harness_settings": {"measured_on": "2026-12-14", "effort": "high", "no_progress_turns": 34}}
]`

// A plan's model takes its frontier mark, measurement and swept effort from the signed definition, and one the
// definition leaves out runs strong at the company's first effort. No copy keeps a claim the definition didn't make.
func TestPlanModelStrengthSettings(t *testing.T) {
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
	unmarked.ModelStrengths = nil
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

// Settings are as strict as a provider's model line, and a copy of the definition shares none.
func TestPlanModelStrengthSettingsDefinition(t *testing.T) {
	set, err := ParsePlanDefinitions(testPlanStrengthLine(testPlanChatGptDefinition, testPlanStrengthModels), testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	set.Get(PlanIdChatGpt).ModelStrengths[1].HarnessSettings.NoProgressTurns = 1
	if kept := set.Get(PlanIdChatGpt).ModelStrengths[1].HarnessSettings; kept.NoProgressTurns != 34 {
		t.Error("a copy changed the signed settings")
	}
	for _, rows := range []string{
		`[{"model_id":"X","harness_settings":{"measured_on":"2026-12-14","effort":"high"}}]`,
		`[{"model_id":"X","harness":"weak","measured":true,"measured_on":"2026-12-14","harness_settings":{"effort":"high"}}]`,
		`[{"model_id":"X","harness":"weak","measured":true,"measured_on":"2026-12-14","harness_settings":{"measured_on":"2026-12-14","effort":"hardest"}}]`,
	} {
		if set, err := ParsePlanDefinitions(testPlanStrengthLine(testPlanGrokDefinition, rows), testPlanPolicyVersion, nil); set != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("a definition took the rows %s: %v", rows, err)
		}
	}
}

// While its switch is off, the pipeline signs no plan that describes its models, a plan that is off included, since a
// release that doesn't read them would refuse the whole line. By default it signs them: the first release reads them.
func TestPolicyBuilderHoldsPlanModelStrengths(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	off := strings.Replace(testPlanGrokDefinition, `"on": true`, `"on": false`, 1)
	for _, definition := range []string{testPlanGrokDefinition, off} {
		changes := &ComputePolicyChangeSet{Plans: json.RawMessage(testPlanStrengthLine(definition, testPlanStrengthModels))}
		builder.settings.PlanModelStrengthsSignable = false
		_, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: changes})
		testAttestWantBuildRefused(t, "plan models no older release reads", err, errComputePolicyBuildPlanStrengths)
		builder.settings.PlanModelStrengthsSignable = true
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: changes})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := builder.CheckSignable(built.Document); err != nil {
			t.Fatal(err)
		}
		builder.settings.PlanModelStrengthsSignable = false
		_, err = builder.CheckSignable(built.Document)
		testAttestWantBuildRefused(t, "sign plan models no older release reads", err, errComputePolicyBuildPlanStrengths)
	}
	if !DefaultComputePolicyBuildSettings().PlanModelStrengthsSignable {
		t.Error("the pipeline signs no plan models by default, though the first release reads them")
	}
}
