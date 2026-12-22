//go:build !ios_extension && !sidecar_http

package sidecar

import (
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
		func(entry *InferCatalogEntry) { entry.plan = nil },
	} {
		entries := list(`[{"model_id":"Plain","frontier":true}]`)
		change(entries[0])
		if said := claims(entries[:1]); said[0] != "plain strong frontier=false measured=false " {
			t.Errorf("a changed copy still claims %s", said[0])
		}
	}
}
