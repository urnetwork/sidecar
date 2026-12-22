//go:build !ios_extension && !sidecar_http

// Private reviewer choices cannot turn personal plans into public models.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A new sign-in at the same provider cannot reuse the old confirmation.
// Settings, ordinary previews and generic program choices carry no login.
func TestHarnessReviewPlanChoice(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	read := func(choice harnessReviewChoice) (*harnessReviewSettings, error) {
		t.Helper()
		data, err := json.Marshal(choice)
		if err != nil {
			t.Fatal(err)
		}
		world.vault.put(world.phone, []byte(`{"version":1,"agent_reviewers":{"lead":`+string(data)+`}}`))
		config, err := world.store.Read(t.Context())
		if err != nil {
			return nil, err
		}
		return harnessReviewersFromConfig(config)
	}
	const binding = "b44de10e8a0e84d022a54dbfd44f58be9d706589cd3c158509d65db013a4f81b"
	choice := harnessReviewChoice{
		PlanBinding: binding, Reviewer: HarnessReviewer{On: true, Model: "grok-plain-off"},
		Disclosure: &HarnessReviewDisclosure{Id: "plan:grok", Label: "none", Version: 1, Model: "grok-plain-off"},
	}
	settings, err := read(choice)
	if err != nil || settings.agents["lead"].PlanBinding != binding || settings.agents["lead"].Reviewer != choice.Reviewer {
		t.Fatalf("private read: %v", err)
	}
	host := &Harness{reviewSettings: func(context.Context) (*harnessReviewSettings, error) { return settings, nil }}
	agent := &harnessAgent{harness: host, spec: &HarnessAgentSpec{Name: "lead"}}
	if restored, err := agent.reviewChoice(t.Context()); err != nil || restored == nil || restored.PlanBinding != binding || *restored.Disclosure != *choice.Disclosure {
		t.Fatal("lost the verified personal choice")
	}
	agent.spec.Reviewer = choice.Reviewer.clone()
	agent.spec.ReviewerDisclosure = choice.Disclosure.clone()
	if got, err := agent.reviewChoice(t.Context()); got != nil || !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Fatal("caller supplied a preference without private authorization")
	}
	agent.spec.Reviewer = nil
	agent.spec.ReviewerDisclosure = nil
	agent.reviewStart.program = true
	if got, err := agent.reviewChoice(t.Context()); err != nil || got == nil || got.PlanBinding != "" || got.Reviewer.Model != "auto" {
		t.Fatal("program inherited the personal choice")
	}
	agent.reviewStart.schedule = "synthetic"
	if got, err := agent.reviewChoice(t.Context()); got != nil || !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Fatal("schedule inherited a personal choice")
	}
	if harnessReviewChoiceValid(&choice.Reviewer, choice.Disclosure) || harnessReviewChoiceValid(&choice.Reviewer, nil) {
		t.Fatal("plan accepted in a shared definition")
	}
	edit := harnessReviewerEdit{View: HarnessReviewerPreview{Choice: choice.Reviewer, Disclosure: choice.Disclosure}, Vault: NewId(), Serving: binding}
	quote, err := edit.quote()
	if err != nil || quote == "" {
		t.Fatal("missing private confirmation")
	}
	edit.View.Quote = quote
	for _, public := range []any{settings.view(), edit.View, choice.Reviewer, choice.Disclosure} {
		raw, err := json.Marshal(public)
		if err != nil || !strings.Contains(string(raw), "grok-plain-off") || strings.Contains(string(raw), binding) || strings.Contains(string(raw), "plan_binding") {
			t.Fatal("bad public choice")
		}
	}
	for _, mutate := range []func(*harnessReviewerEdit){
		func(e *harnessReviewerEdit) { e.Serving = strings.Repeat("a", 64) },
		func(e *harnessReviewerEdit) { e.Serving = "" },
		func(e *harnessReviewerEdit) { e.Vault = NewId() },
		func(e *harnessReviewerEdit) { e.View.Choice.Model = "grok-plain-high" },
		func(e *harnessReviewerEdit) { e.View.Disclosure.Version++ },
	} {
		copy := edit
		copy.View.Disclosure = choice.Disclosure.clone()
		mutate(&copy)
		if fresh, err := copy.quote(); err != nil || fresh == quote {
			t.Fatal("reused a stale private quote")
		}
	}
	for _, mutate := range []func(*harnessReviewChoice){
		func(c *harnessReviewChoice) { c.PlanBinding = "" },
		func(c *harnessReviewChoice) { c.PlanBinding = strings.ToUpper(binding) },
		func(c *harnessReviewChoice) { c.PlanBinding = strings.Repeat("z", 64) },
		func(c *harnessReviewChoice) { c.PlanBinding = binding[:62] },
		func(c *harnessReviewChoice) { c.Disclosure = nil },
		func(c *harnessReviewChoice) { c.Disclosure.Version = 0 },
		func(c *harnessReviewChoice) { c.Disclosure.Id = "inference:grok" },
		func(c *harnessReviewChoice) { c.Disclosure.Label = "tee" },
		func(c *harnessReviewChoice) { c.Disclosure.Model = "grok-other-off" },
		func(c *harnessReviewChoice) { c.Reviewer.On = false },
		func(c *harnessReviewChoice) { c.Reviewer.Model = "auto"; c.Disclosure = nil },
		func(c *harnessReviewChoice) {
			c.Reviewer.Model = "google-model-off"
			c.Disclosure.Model = c.Reviewer.Model
			c.Disclosure.Id = "plan:google"
		},
	} {
		invalid := choice
		invalid.Disclosure = choice.Disclosure.clone()
		mutate(&invalid)
		if _, err := read(invalid); !errors.Is(err, ErrHarnessConfigUnreadable) {
			t.Fatalf("unbound preference accepted: %v", err)
		}
	}
	legacy, err := json.Marshal(harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}})
	if err != nil || string(legacy) != `{"reviewer":{"model":"auto","on":true}}` {
		t.Fatal("ordinary setting changed")
	}
}

// A live provider association is private to this task. Ranking Auto can
// use a second family on the same login, never a new recipient or mentor.
func TestHarnessReviewPlanWorker(t *testing.T) {
	raw := testPlanReviewLine(testPlanGrokDefinition, `[{"model_id":"Plain","family":"maker-1"},{"model_id":"Other","family":"maker-2"}]`)
	definitions, err := ParsePlanDefinitions(raw, testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	definition := definitions.Get(PlanIdGrok)
	policy := &ComputePolicy{Version: testPlanPolicyVersion, Plans: raw}
	path := &planPath{settings: DefaultPlanSettings(), infer: DefaultInferSettings()}
	path.settings.SignInOn = true
	selection := &planSelection{path: path, repoId: NewId(), version: policy.Version}
	plan := &PlanLogin{Id: PlanIdGrok, ModelsAtMs: 1, Models: []planListedModel{
		{Id: "Plain", Visible: true, ContextWindow: 8192},
		{Id: "Other", Visible: true, ContextWindow: 8192},
	}}
	connection := &Connection{Kind: ConnectionKindPlan, State: ConnectionStateActive, Plan: plan,
		Service: &ConnectionService{Id: PlanIdGrok, PolicyVersion: policy.Version}, Issuer: &ConnectionIssuer{Iss: definition.Hosts.Issuer}}
	login := &ConnectionEntry{RepoId: selection.repoId, Connection: connection}
	rows := path.planLoginEntries(selection, definition, login)
	if len(rows) != 2 {
		t.Fatal("missing plan list")
	}
	resolve := func(entry *InferCatalogEntry) *InferCatalogResolution {
		return &InferCatalogResolution{Entry: entry, Name: entry.Name(entry.DefaultEffort), Effort: entry.DefaultEffort}
	}
	original, other := resolve(rows[0]), resolve(rows[1])
	worker := harnessReviewWorker(original, policy)
	workers := []*InferCatalogResolution{worker}
	if worker.Entry.Family != "maker-1" || original.Entry.Family != "" || !harnessReviewSameLogin(workers, other) {
		t.Fatal("private witness changed catalog authority")
	}
	family, _ := other.Entry.planReviewFamily(policy)
	offers := []harnessReviewOffer{
		{selection: original, planFamily: worker.Entry.Family, success: 1, disclosed: true},
		{selection: other, planFamily: family, success: .5, disclosed: true},
	}
	pick, err := harnessPickReviewer("auto", workers, nil, offers)
	if err != nil || pick.selection != other || pick.sameFamily {
		t.Fatal("did not prefer a distinct family")
	}
	pick, err = harnessPickReviewer("auto", workers, harnessReviewWorker(other, policy), offers)
	if err != nil || pick.selection != original || !pick.sameFamily {
		t.Fatal("mentor family ignored")
	}
	for _, change := range []func(*InferCatalogEntry){
		func(e *InferCatalogEntry) { e.plan.repoId = NewId() },
		func(e *InferCatalogEntry) { e.plan.path = &planPath{} },
		func(e *InferCatalogEntry) { e.plan.version++ },
		func(e *InferCatalogEntry) { e.Provider = PlanIdChatGpt },
	} {
		changed := other.Entry.clone()
		distinct := *changed.plan
		changed.plan = &distinct
		change(changed)
		if harnessReviewSameLogin(workers, resolve(changed)) {
			t.Fatal("new recipient inherited permission")
		}
	}
	if harnessReviewSameLogin([]*InferCatalogResolution{harnessReviewWorker(original, nil)}, other) {
		t.Fatal("missing proof inherited permission")
	}
	model := &InferModelsEntry{Name: other.Name, Kind: InferCatalogKindPlan, Provider: PlanIdGrok, Label: ComputeLabelNone}
	view, err := BuildInferPicker(&InferModelsListing{Entries: []*InferModelsEntry{model}}, nil, PickerChat, true, "")
	if err != nil || len(view.Rows) != 1 {
		t.Fatalf("picker %v", err)
	}
	row := view.Rows[0]
	if !harnessReviewPlanRow(row, PickerChat) || harnessReviewCandidate(row, PickerChat) || model.pickerBenchMember() || harnessReviewPlanRow(row, PickerHardBug) {
		t.Fatal("private family escaped the reviewer")
	}
	for _, change := range []func(*InferPickerRow){
		func(r *InferPickerRow) { r.Tag.Disabled = true },
		func(r *InferPickerRow) { r.Mentor = model },
		func(r *InferPickerRow) { r.Disabled = "floor" },
		func(r *InferPickerRow) { r.Worker.Unavailable = "policy" },
		func(r *InferPickerRow) { r.Worker.Provider = PlanIdGoogle },
		func(r *InferPickerRow) { r.WholeTask = true },
	} {
		copy, entry := *row, *row.Worker
		copy.Worker = &entry
		change(&copy)
		if harnessReviewPlanRow(&copy, PickerChat) {
			t.Fatal("admitted a disabled row")
		}
	}
	pending := &harnessReviewPlan{choice: harnessReviewChoice{Reviewer: HarnessReviewer{On: true, Model: "auto"}}, model: other}
	if pending.current(t.Context(), nil) || (&HarnessCall{review: &harnessReviewBinding{plan: pending}}).currentReview(t.Context(), nil) {
		t.Fatal("missing actor restored a private action")
	}
}
