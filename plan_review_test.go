//go:build !ios_extension && !sidecar_http

// Synthetic policy, login and reviewer witnesses (QD-2213).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Add a literal signed member to a single provider fixture.
func testPlanReviewLine(provider, families string) []byte {
	return []byte("[" + strings.TrimSuffix(provider, "}") + `,"model_families":` + families + "}]")
}

// The new line remains optional and strict even for disabled plans.
func TestPlanReviewFamilyDefinition(t *testing.T) {
	const pair = `{"model_id":"Plain","family":"maker-1"}`
	const valid = "[" + pair + "]"
	const managed = `{"id":"google","on":true,"runtime":"agy","least_version":"1.5.22","text":"plan:google"}`
	for _, provider := range []string{testPlanGrokDefinition, testPlanChatGptDefinition} {
		set, err := ParsePlanDefinitions(testPlanReviewLine(provider, valid), testPlanPolicyVersion, nil)
		if err != nil {
			t.Fatal(err)
		}
		row := set.List()[0]
		if len(row.ModelFamilies) != 1 || row.ModelFamilies[0] != (PlanModelFamily{ModelId: "Plain", Family: "maker-1"}) {
			t.Fatal("wrong signed mapping")
		}
		row.ModelFamilies[0].Family = "changed"
		if set.Get(row.Id).ModelFamilies[0].Family != "maker-1" {
			t.Fatal("changed a signed mapping through its copy")
		}
	}
	if _, err := ParsePlanDefinitions([]byte("["+managed+"]"), testPlanPolicyVersion, nil); err != nil {
		t.Fatal(err)
	}
	refuse := func(line []byte) {
		t.Helper()
		if set, err := ParsePlanDefinitions(line, testPlanPolicyVersion, nil); set != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("accepted invalid mapping %s", line)
		}
	}
	for _, entries := range []string{"null", "{}", `[null]`, `[{}]`, `[{"model_id":"X"}]`, `[{"family":"maker"}]`,
		`[{"model_id":"X","model_id":"Y","family":"maker"}]`, `[{"model_id":"X","family":"maker","price":1}]`,
		`[{"model_id":"bad id","family":"maker"}]`, `[{"model_id":"X","family":"Upper"}]`,
		`[{"model_id":"X","family":"-"}]`, `[{"model_id":"X","family":""}]`,
		"[" + pair + "," + pair + "]", "[" + pair + `,{"model_id":"plain","family":"different"}]`,
		`[{"model_id":"X","family":"` + strings.Repeat("a", DefaultAttestSettings().PolicyMaxIdByteCount+1) + `"}]`,
	} {
		refuse(testPlanReviewLine(testPlanGrokDefinition, entries))
	}
	refuse(testPlanReviewLine(strings.Replace(testPlanGrokDefinition, `"on": true`, `"on": false`, 1), "[{}]"))
	refuse(testPlanReviewLine(managed, "[]"))
	refuse(testPlanReviewLine(managed, valid))
	refuse(testPlanReviewLine(testPlanGrokDefinition, valid+`,"model_families":[]`))
}

// An exact Responses id binds a private login and model. An ordinary
// row, catalog JSON or changed policy cannot substitute another choice.
func TestPlanReviewFamilyIdentity(t *testing.T) {
	raw := testPlanReviewLine(testPlanGrokDefinition, `[{"model_id":"Plain","family":"maker-1"}]`)
	definitions, err := ParsePlanDefinitions(raw, testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	definition := definitions.Get(PlanIdGrok)
	policy := &ComputePolicy{Version: testPlanPolicyVersion, Plans: raw}
	path := &planPath{settings: DefaultPlanSettings(), infer: DefaultInferSettings()}
	path.settings.SignInOn = true
	var repoId Id
	for i := range repoId {
		repoId[i] = byte(i)
	}
	selection := &planSelection{path: path, repoId: repoId, version: policy.Version}
	plan := &PlanLogin{Id: PlanIdGrok, ModelsAtMs: 1, Models: []planListedModel{
		{Id: "Plain", Visible: true, ContextWindow: 8192},
		{Id: "other", Visible: true, ContextWindow: 8192},
	}}
	connection := &Connection{Kind: ConnectionKindPlan, State: ConnectionStateActive, Plan: plan,
		Service: &ConnectionService{Id: PlanIdGrok, PolicyVersion: policy.Version}, Issuer: &ConnectionIssuer{Iss: definition.Hosts.Issuer}}
	login := &ConnectionEntry{RepoId: repoId, Connection: connection}
	list := func() []*InferCatalogEntry { return path.planLoginEntries(selection, definition, login) }
	rows := list()
	if len(rows) != 2 || rows[0].Family != "" || rows[0].Measured || rows[0].Remote != nil || rows[0].matchesPolicyModel() {
		t.Fatal("private family altered the public model claims")
	}
	const expected = "b44de10e8a0e84d022a54dbfd44f58be9d706589cd3c158509d65db013a4f81b"
	row := rows[0]
	if family, binding := row.planReviewFamily(policy); family != "maker-1" || binding != expected {
		t.Fatalf("unexpected family or binding %q %q", family, binding)
	}
	refuse := func(entry *InferCatalogEntry, current *ComputePolicy) {
		t.Helper()
		if family, binding := entry.planReviewFamily(current); family != "" || binding != "" {
			t.Fatal("accepted an unbound reviewer")
		}
	}
	refuse(rows[1], policy)
	refuse(row, nil)
	refuse(row, &ComputePolicy{Version: policy.Version + 1, Plans: raw})
	for _, change := range [][2]string{{"Plain", "plain"}, {"maker-1", "maker-2"}, {"issuer.device", "changed.device"}, {`"on": true`, `"on": false`}} {
		refuse(row, &ComputePolicy{Version: policy.Version, Plans: []byte(strings.Replace(string(raw), change[0], change[1], 1))})
	}
	for _, line := range []string{"", testPlansLine, "[]", "[{}]"} {
		refuse(row, &ComputePolicy{Version: policy.Version, Plans: []byte(line)})
	}
	for _, change := range []func(*InferCatalogEntry){
		func(entry *InferCatalogEntry) { entry.Provider = PlanIdGoogle },
		func(entry *InferCatalogEntry) { entry.Model = "another" },
		func(entry *InferCatalogEntry) { entry.Label = ComputeLabelLocal },
		func(entry *InferCatalogEntry) { entry.Family = "maker-1" },
		func(entry *InferCatalogEntry) { entry.plan.modelId = "plain" },
		func(entry *InferCatalogEntry) { entry.plan.repoId[0] ^= 1 },
	} {
		other := *row
		private := *row.plan
		other.plan = &private
		change(&other)
		refuse(&other, policy)
	}
	wire, err := json.Marshal(row)
	if err != nil || strings.Contains(string(wire), expected) || strings.Contains(string(wire), "maker-1") {
		t.Fatal("public catalog exposed reviewer evidence")
	}
	var decoded InferCatalogEntry
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	refuse(&decoded, policy)
	plan.AccessGeneration++
	plan.ModelsAtMs++
	if _, got := list()[0].planReviewFamily(policy); got != expected {
		t.Fatal("ordinary renewal changed the binding")
	}
	login.RepoId = NewId()
	selection.repoId = login.RepoId
	if _, got := list()[0].planReviewFamily(policy); got == "" || got == expected {
		t.Fatal("new login reused the prior binding")
	}
	connection.Issuer.Iss = "https://other.example"
	refuse(list()[0], policy)
	connection.Issuer.Iss = definition.Hosts.Issuer
	connection.State = ConnectionStateLimited
	refuse(list()[0], policy)
	connection.State = ConnectionStateActive
	plan.Models[0].Visible = false
	if current := list(); len(current) != 1 || current[0].Model != "other" {
		t.Fatal("an invisible row stayed in the catalog")
	}
	plan.Models[0].Visible = true
	plan.Models[1].Id = "plain"
	if len(list()) != 0 {
		t.Fatal("ambiguous provider list remained eligible")
	}
}

// The normal admission path reads both the latest policy and the private
// list again. Neither a removed family nor a withdrawn row can dispatch.
func TestPlanReviewFamilyDispatch(t *testing.T) {
	ctx := t.Context()
	_, _, source, desktop := newTestPlanWorld(t)
	raw := testPlanReviewLine(testPlanGrokDefinition, `[{"model_id":"Plain","family":"maker-1"}]`)
	definitions, err := ParsePlanDefinitions(raw, testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	source.definitions = definitions
	saved, err := desktop.plans.Save(ctx, testPlanGrokSave("renewal-fixture", "access-fixture", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	update := func(models []planListedModel) *ConnectionEntry {
		t.Helper()
		entry, err := desktop.plans.Update(ctx, saved.RepoId, func(connection *Connection) (*Connection, error) {
			connection.Plan.Models = models
			connection.Plan.ModelsAtMs++
			return connection, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	current := update([]planListedModel{{Id: "Plain", Visible: true, ContextWindow: 8192}})
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy.Version = testPlanPolicyVersion
		world.policy.policy.Plans = raw
		name := PlanDisclosureId(PlanIdGrok)
		world.policy.policy.Disclosures = append(world.policy.policy.Disclosures, &ComputePolicyDisclosure{Id: name, Version: 1})
		world.acks.acknowledge(name, 1)
	})
	path := &planPath{settings: DefaultPlanSettings(), infer: world.settings, checker: world.checker.(*inferSourceChecker),
		store: func() (*PlanStore, error) { return desktop.plans, nil }}
	path.settings.SignInOn = true
	rows := path.planLoginEntries(&planSelection{path: path, repoId: saved.RepoId, version: testPlanPolicyVersion}, definitions.Get(PlanIdGrok), current)
	if len(rows) != 1 || rows[0].plan.review == "" {
		t.Fatal("missing live reviewer")
	}
	check := func(ctx context.Context) error {
		entry := rows[0]
		name := entry.Name(entry.DefaultEffort)
		return path.checker.checkPlan(ctx, &InferCall{Entry: entry, Name: name, Effort: entry.DefaultEffort, Request: &InferRequest{Model: name}})
	}
	if err := check(ctx); err != nil {
		t.Fatal(err)
	}
	world.policy.policy.Plans = nil
	if err := check(ctx); err == nil {
		t.Fatal("accepted a withdrawn family")
	}
	world.policy.policy.Plans = raw
	update(nil)
	if err := check(ctx); err == nil {
		t.Fatal("accepted a withdrawn model")
	}
}
