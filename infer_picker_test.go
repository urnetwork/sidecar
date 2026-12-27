//go:build !ios_extension && !sidecar_http && !js

// Exercise model selection and disclosure against synthetic local and remote catalogs.
package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The versions of member config this device reads and writes preserve the choice
// independently of default, agent and harness preferences.
func TestInferPickerModelPicks(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	raw := json.RawMessage(`{"default":"local-gemma-4-e4b-off","picks":{"files":"local-gemma-4-e4b-off+mentor:chutes-qwen3.8-27b-tee-high","chat":"local-gemma-4-e4b-off"}}`)
	key, warnings, err := ParseHarnessModelsKey(raw, true, settings, infer)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("parse %v %v", warnings, err)
	}
	clone := key.Clone()
	if err := (&InferModelsChange{Picks: map[string]string{"chat": ""}}).Apply(clone); err != nil {
		t.Fatal(err)
	}
	if len(clone.Picks) != 1 || len(key.Picks) != 2 || clone.Default != key.Default || len(harnessModelsKeyEdits(key, clone)) != 1 {
		t.Fatal("changed an unrelated setting")
	}
	read, _, err := ParseHarnessModelsKey(harnessModelsKeyJson(clone), true, settings, infer)
	if err != nil || read.Picks["files"] != key.Picks["files"] {
		t.Fatalf("round-trip %+v, %v", read, err)
	}
	for _, input := range []string{`{"picks":{"chat":"a+b"}}`, `{"picks":{"chat":"local-gemma-4-e4b-off+mentor:chutes-qwen3.8-27b-tee-high"}}`, `{"picks":{"other":"local-gemma-4-e4b-off"}}`, `{"picks":null}`} {
		if _, _, err := ParseHarnessModelsKey([]byte(input), true, settings, infer); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}

// A malformed task or pair fails before reading the catalog or editing a
// valid sibling preference. Emptying a known task preserves alternates.
func TestInferPickerBatchPreflight(t *testing.T) {
	const id = "local-gemma-4-e4b-off"
	for task, choice := range map[string]string{"": id, "unknown": "", "chat": id + "+mentor:engy-worker-high", "files": "worker+"} {
		change := &InferModelsChange{Picks: map[string]string{"ops": id, task: choice}}
		if _, err := (&Sidecar{}).InferSetModels(t.Context(), change); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Fatalf("task %q preflight: %v", task, err)
		}
		key := &HarnessModelsKey{}
		if err := change.Apply(key); !errors.Is(err, ErrModelsKeyInvalid) || len(key.Picks) != 0 {
			t.Fatalf("task %q mutated another preference: %+v, %v", task, key.Picks, err)
		}
	}
	key := &HarnessModelsKey{Picks: map[string]string{"files": id}, Alternates: map[string][]string{"engy-worker-high": {"chutes-worker-high"}}}
	change := &InferModelsChange{Picks: map[string]string{"files": ""}}
	if err := change.Apply(key); err != nil || len(key.Picks) != 0 || len(key.Alternates["engy-worker-high"]) != 1 {
		t.Fatalf("clearing a task changed the provider policy: %+v, %v", key, err)
	}
}

// The host's own local model stays visible and a lost choice cannot silently become another model.
func TestInferPickerHostAvailability(t *testing.T) {
	local := &InferModelsEntry{Name: "local-gemma-4-e4b-off", Kind: InferCatalogKindLocal, Label: ComputeLabelLocal, Signed: true, Unavailable: "team policy"}
	remote := &InferModelsEntry{Name: "chutes-qwen3.8-27b-tee-high", Kind: InferCatalogKindTee, Label: ComputeLabelAp, Signed: true}
	blocked := &InferModelsEntry{Name: "engy-glm-5.2-high", Kind: InferCatalogKindDirect, Label: ComputeLabelNone, Signed: true, Unavailable: "not connected"}
	listing := &InferModelsListing{Recommended: local.Name, Entries: []*InferModelsEntry{remote, local, blocked}}
	view, err := BuildInferPicker(listing, nil, PickerFiles, false, "")
	if err != nil || len(view.Rows) != 2 || !view.Rows[0].Own || view.Rows[0].Disabled == "" || !view.Rows[0].Free || view.Rows[0].Tag.Status != "No tag yet" || len(view.Recommendations) > 0 {
		t.Fatalf("availability %+v %v", view, err)
	}
	listing.Picker, err = BuildInferPicker(listing, nil, PickerFiles, true, blocked.Name)
	if err != nil || len(listing.Picker.Rows) != 3 {
		t.Fatalf("all %+v %v", listing.Picker, err)
	}
	settings := &InferModelsSettings{Default: remote.Name, Picks: map[string]string{"files": blocked.Name}}
	spec := &HarnessAgentSpec{Task: "files"}
	if _, err := inferTaskSpec(spec, settings, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("lost choice switched silently: %v", err)
	}
	local.Unavailable = ""
	listing.Picker.Entry(local.Name).Disabled = ""
	delete(settings.Picks, "files")
	chosen, err := inferTaskSpec(spec, settings, listing)
	if err != nil || chosen.Model != remote.Name {
		t.Fatalf("default %+v %v", chosen, err)
	}
	settings.Default = ""
	chosen, err = inferTaskSpec(spec, settings, listing)
	if err != nil || chosen.Model != local.Name || chosen.Mentor != "" {
		t.Fatalf("local %+v %v", chosen, err)
	}
	listing.Picker.Entry(local.Name).Disabled = "Can't do files and data"
	if _, err := inferTaskSpec(spec, settings, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("a gated local model started %v", err)
	}
	listing.Recommended = ""
	if _, err := inferTaskSpec(spec, settings, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("paid implicit default %v", err)
	}
}

// Equal displayed tags use the private route before cost, independently of unrounded rank.
func TestInferPickerTies(t *testing.T) {
	direct := &InferPickerRow{Group: "Providers that see your work", Tag: PickerTag{Display: "4.0× · projected", Ratio: 4.08}}
	local := &InferPickerRow{Group: "On this device", Tag: PickerTag{Display: "4.0×", Ratio: 4.01}}
	if inferPickerCompare(local, direct) >= 0 {
		t.Fatal("unrounded comparison displaced the private row")
	}
}

// An unavailable local default remains visible. A saved model which has disappeared
// entirely remains a disabled row and cannot become a paid implicit default.
func TestInferPickerLostDefault(t *testing.T) {
	settings := DefaultInferSettings()
	device := &InferDeviceCapabilities{Class: InferDeviceClassDesktop, MemoryByteCount: 48 * 1024 * 1024 * 1024, UnifiedMemory: true}
	own := settings.LocalDefaults[0].Name
	local := &InferCatalogEntry{Kind: InferCatalogKindLocal, Unavailable: "policy"}
	catalog := &InferCatalog{device: device, settings: settings, nameEntries: map[string]*InferCatalogEntry{own: local}}
	deviceModel, _ := catalog.localDefault(true)
	if deviceModel != own {
		t.Fatal("lost device model")
	}
	const missing = "engy-unavailable-high"
	listing := &InferModelsListing{deviceModel: deviceModel, Entries: []*InferModelsEntry{
		{Name: own, Kind: InferCatalogKindLocal, Unavailable: local.Unavailable},
		{Name: "engy-other-high", Kind: InferCatalogKindDirect, Signed: true},
	}}
	view, err := BuildInferPicker(listing, nil, PickerChat, false, missing)
	if err != nil || len(view.Rows) != 3 || !view.Rows[0].Own || view.Rows[0].Disabled != "policy" || view.Entry(missing) == nil || view.Entry(missing).Disabled == "" {
		t.Fatalf("lost picks %+v %v", view, err)
	}
	listing.Recommended = listing.Entries[1].Name
	if _, err := inferTaskSpec(&HarnessAgentSpec{}, &InferModelsSettings{}, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("paid model chosen without a pick %v", err)
	}
}

// A pair offers its worker's sign-in only where that makes the pair one the person can pick.
func TestInferPickerPairSignIn(t *testing.T) {
	const offer, refused = "Sign in to ChatGPT to use it", "Your team doesn't allow ChatGPT"
	pair := PickerCombination{Worker: "chatgpt-luna-high", Mentor: "chatgpt-astra-high", Role: "mentor"}
	member := func(name string, unavailable string, refusedBy ComputeModelRule, connect string) *InferModelsEntry {
		return &InferModelsEntry{Name: name, Kind: InferCatalogKindPlan, Provider: PlanIdChatGpt, Label: ComputeLabelNone, Signed: true,
			Unavailable: unavailable, RefusedBy: refusedBy, connect: connect}
	}
	open := member(pair.Worker, "", "", "")
	signIn := member(pair.Worker, offer, "", PlanIdChatGpt)
	mentorOpen := member(pair.Mentor, "", "", "")
	mentorSignIn := member(pair.Mentor, offer, "", PlanIdChatGpt)
	mentorRefused := member(pair.Mentor, "no glob of allow matches it", ComputeModelRuleProvider, "")
	for _, test := range []struct {
		name     string
		worker   *InferModelsEntry
		mentor   *InferModelsEntry
		disabled string
		connect  string
	}{
		{name: "both open", worker: open, mentor: mentorOpen},
		{name: "one sign-in opens both", worker: signIn, mentor: mentorSignIn, disabled: offer, connect: PlanIdChatGpt},
		{name: "the worker's alone", worker: signIn, mentor: mentorOpen, disabled: offer, connect: PlanIdChatGpt},
		{name: "the mentor's alone", worker: open, mentor: mentorSignIn, disabled: offer, connect: PlanIdChatGpt},
		{name: "the mentor stays refused", worker: signIn, mentor: mentorRefused, disabled: refused},
	} {
		row := inferPickerRow(pair, test.worker, test.mentor, "", nil, PickerTag{})
		if row.Disabled != test.disabled || row.Connect != test.connect {
			t.Errorf("%s: the pair reads %q and connects %q", test.name, row.Disabled, row.Connect)
		}
	}
}

// A public test release with a stronger plan mentor and two eligible pairs.
func testPickerTable(t *testing.T, worker string, mentor string) *PickerTable {
	t.Helper()
	const baseline = "baseline"
	price := PickerPrice{NanoUsd: PickerClasses{Fresh: 10, Output: 100}}
	release := PickerRelease{
		Version: "fixture", Analysis: "v3.1", Baseline: baseline, BaselineName: "Opus 5.5",
		BaselineSetup: PickerSetup{Provider: "test", Serving: "one", Quantization: "test", Effort: "high", Strength: "weak"},
		PriceDate:     "2026-12-01", PriceSource: "fixture", Rates: PickerReferenceRates(price.NanoUsd, 100_000_000),
		Models: []PickerModel{
			{Id: baseline, Route: "direct", Provider: "test", Serving: "one", Price: price},
			{Id: worker, Route: "tee", Provider: "chutes", Open: true, Serving: "one", Price: price},
			{Id: mentor, Route: "plan", Provider: "chatgpt", Family: "openai", Serving: "one", Price: price},
		},
	}
	project := func(id string, success int64, paired bool) {
		calls := PickerCounts{
			Worker: PickerUsage{Tokens: PickerClasses{Fresh: 1000}, ActiveMs: 700}, ElapsedMs: 1000, Passed: true,
			Useful: PickerUseful{Tokens: PickerClasses{Fresh: 1000}, Calls: 1, ActiveMs: 700},
		}
		if paired {
			calls.Mentor = PickerUsage{Tokens: PickerClasses{Output: 100}}
		}
		estimate := PickerEstimate{SuccessPpm: success, Counts: calls}
		release.Projections = append(release.Projections, PickerProjection{Task: PickerFiles, Combination: id, Source: "fixture", Low: estimate, Central: estimate, High: estimate})
	}
	project(baseline, 900000, false)
	project(worker, 700000, false)
	project(mentor, 900000, false)
	for _, role := range []string{"mentor", "fallback"} {
		project(worker+"+"+role+":"+mentor, 920000, true)
	}
	table, err := NewPickerTable(release, nil)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// The agent gets useful comparisons and local pricing without the member's
// saved picks, disclosure prose or the option to name a mentor in a launch.
func TestInferPickerAgentModelList(t *testing.T) {
	const worker = "chutes-qwen3.8-27b-tee-high"
	table := testPickerTable(t, worker, "chatgpt-gpt-6.2-sol-high")
	world := newTestInferCheckWorld(t, nil)
	tool, ctx := testInferModelsListTool(world, NewId())
	tool.table = func() (*PickerTable, error) { return table, nil }
	answer, result := testInferModelsList(t, tool, ctx, "")
	if len(answer.Models) == 0 || !answer.Models[0].Free || !answer.Models[0].Local || strings.Contains(result.Text, "picks") || strings.Contains(result.Text, "+mentor:") {
		t.Fatalf("wrong view %s", result.Text)
	}
	for _, model := range answer.Models {
		if len(model.Tags) != len(PickerTasks()) || model.Tags[PickerChat].Status != "No tag yet" || model.Free != (model.Label == ComputeLabelLocal) {
			t.Fatalf("missing tasks or pricing %+v", model)
		}
	}
	for _, model := range answer.Models {
		if model.Name == worker {
			tag := model.Tags[PickerFiles]
			if !tag.Projected || !strings.Contains(tag.Display, "projected") || tag.Measured != "" {
				t.Fatalf("missing projection %+v", tag)
			}
			return
		}
	}
	t.Fatal("the router's worker was not listed")
}

// Hosts offering the same model get separate rows, even if their display names match.
func TestInferPickerWholeTaskMachines(t *testing.T) {
	const model = "google-gemini-high"
	entry := &InferModelsEntry{Name: model, Provider: "google", Kind: "plan", Signed: true}
	first, second := NewId().String(), NewId().String()
	view := &InferPicker{Task: PickerFiles}
	view.addWholeTask(entry, first, "Desktop", false)
	if len(view.Rows) != 0 {
		t.Fatal("a managed session appeared as an ordinary model")
	}
	for _, machine := range []string{first, second, first} {
		view.addWholeTask(entry, machine, "Desktop", true)
	}
	if len(view.Rows) != 2 || view.Entry(model) != nil {
		t.Fatalf("unexpected managed choices %+v", view.Rows)
	}
	for _, machine := range []string{first, second} {
		id := model + "@" + machine
		row := view.Entry(id)
		if row == nil || row.Worker.Name != model || row.Name != model+" on Desktop" || !row.WholeTask ||
			row.Disabled == "" || row.Mentor != nil || row.Tag.Display != "" || row.Tag.Combination != id {
			t.Fatalf("invalid whole-task row %+v", row)
		}
	}
}

// A matching name alone cannot make a host offer a benchmarked model or a mentor.
func TestInferPickerWholeTaskAndAttachedNames(t *testing.T) {
	const worker = "chutes-qwen3.8-27b-tee-high"
	const offer = "google-gemini-high"
	table := testPickerTable(t, worker, offer)
	for _, candidate := range []*InferModelsEntry{
		{Name: offer, Provider: "google", Kind: "plan", Signed: true},
		{Name: offer, Provider: "attached", Kind: "harness", Signed: true},
		{Name: offer, Provider: "unverified", Kind: InferCatalogKindDirect},
	} {
		listing := &InferModelsListing{Entries: []*InferModelsEntry{
			{Name: worker, Provider: "chutes", Kind: InferCatalogKindTee, Signed: true},
			candidate,
		}}
		view, err := BuildInferPicker(listing, table, PickerFiles, true, "")
		if err != nil {
			t.Fatal(err)
		}
		row := view.Entry(offer)
		if len(view.Rows) != 2 || row == nil || row.Tag.Display != "" || row.Tag.Recommended || row.SuggestedMentor != nil {
			t.Fatalf("unexpected offers for %s: %+v", candidate.Provider, row)
		}
		if candidate.Provider == "google" {
			if !row.WholeTask || row.Disabled == "" || row.Group != "Your plans" || row.Price != "On your Google AI plan" {
				t.Fatalf("missing managed-plan explanation %+v", row)
			}
			listing.Picker = view
			if _, err := inferTaskSpec(&HarnessAgentSpec{Task: "files"}, &InferModelsSettings{Picks: map[string]string{"files": offer}}, listing); !errors.Is(err, ErrInferPickRequired) {
				t.Fatalf("accepted a managed session for ordinary inference: %v", err)
			}
		}
	}
}

// A paired choice belongs to the least private route. The same gesture
// configures exactly its mentor or fallback. Losing the plan disables it.
func TestInferPickerPlanPair(t *testing.T) {
	const worker = "chutes-qwen3.8-27b-tee-high"
	const mentor = "chatgpt-gpt-6.2-sol-high"
	table := testPickerTable(t, worker, mentor)
	var err error
	plan := &InferModelsEntry{Name: mentor, Provider: "chatgpt", Kind: InferCatalogKind("plan"), Label: ComputeLabelNone, DisclosureId: "plan:chatgpt", Signed: true}
	listing := &InferModelsListing{Entries: []*InferModelsEntry{
		{Name: worker, Provider: "chutes", Kind: InferCatalogKindTee, Label: ComputeLabelAp, Signed: true},
		plan,
	}}
	listing.Picker, err = BuildInferPicker(listing, table, PickerFiles, false, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"mentor", "fallback"} {
		id := worker + "+" + role + ":" + mentor
		row := listing.Picker.Entry(id)
		if row == nil || !row.Acknowledge || row.Group != "Your plans" || row.Price != "per token + your ChatGPT plan" || row.Tag.Worker.NanoUsd != 20000 ||
			!strings.HasPrefix(row.Privacy, "In a TEE at chutes · AP · anonymous holder") ||
			role == "mentor" && !strings.Contains(row.Privacy, "OpenAI sees what it reviews") {
			t.Fatalf("missing disclosure, holder or list price %+v", row)
		}
		spec, err := inferTaskSpec(&HarnessAgentSpec{Task: "files"}, &InferModelsSettings{Picks: map[string]string{"files": id}}, listing)
		if err != nil || spec.Model != worker || (spec.Mentor == mentor) != (role == "mentor") || (spec.Fallback == mentor) != (role == "fallback") {
			t.Fatalf("incomplete pair %+v %v", spec, err)
		}
	}
	plan.Unavailable = "Sign in to ChatGPT to use it"
	hidden, err := BuildInferPicker(listing, table, PickerFiles, false, "")
	if err != nil || len(hidden.Rows) != 1 || hidden.Rows[0].Id != worker {
		t.Fatalf("disconnected plan visible %+v %v", hidden, err)
	}
}

// A below-threshold pick can run after the person chooses it. The advisory
// attaches to its first start, without entering any prompt seen by the model.
func TestInferPickerWarningOnce(t *testing.T) {
	const warning = "Not recommended for hard bugs"
	row := &InferPickerRow{Id: harnessTestModel, Tag: PickerTag{Task: PickerHardBug, Status: warning, Worker: PickerMetrics{Success: 0.2}, Reference: PickerMetrics{Success: 0.9}}}
	listing := &InferModelsListing{Picker: &InferPicker{Rows: []*InferPickerRow{row}}}
	spec, err := inferTaskSpec(&HarnessAgentSpec{Task: "hard_bug", Name: "fixture"}, &InferModelsSettings{Picks: map[string]string{"hard_bug": row.Id}}, listing)
	if err != nil || spec.pickWarning != warning {
		t.Fatalf("lost advisory %+v %v", spec, err)
	}
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, spec)
	router.script(harnessTextCall("first"), harnessTextCall("second"))
	for i := range 2 {
		warned := 0
		for _, event := range harnessAmplifierPrompt(t, agent) {
			var line string
			if event.Type == HarnessEventAgentStart && event.Decode("pick_warning", &line) && line == warning {
				warned++
			}
		}
		if warned != 1-i {
			t.Fatalf("turn %d got %d advisories", i, warned)
		}
	}
	for _, request := range router.made() {
		data, err := json.Marshal(request.Messages)
		if err != nil || strings.Contains(string(data), warning) {
			t.Fatalf("picker leaked into the prompt: %v", err)
		}
	}
}

// A picker with no remote model to pick keeps the device's own and says why, for the type and under Show all alike. One
// usable remote model leaves nothing to say (§6.3).
func TestInferPickerSaysWhyNoRemoteModel(t *testing.T) {
	const why = "no remote model meets the assurance floor AP from an allowed provider"
	remote := &InferModelsEntry{Name: "chutes-worker-high", Provider: "chutes", Kind: InferCatalogKindTee, Label: ComputeLabelAp, Signed: true, Unavailable: "refused"}
	listing := &InferModelsListing{Recommended: "local-worker-off", RemoteUnavailable: why, Entries: []*InferModelsEntry{
		{Name: "local-worker-off", Provider: "local", Kind: InferCatalogKindLocal, Label: ComputeLabelLocal, Signed: true}, remote,
	}}
	for _, row := range []struct {
		all    bool
		reason string
		want   string
	}{{all: false, reason: "refused", want: why}, {all: true, reason: "refused", want: why}, {all: false, reason: "", want: ""}} {
		remote.Unavailable = row.reason
		view, err := BuildInferPicker(listing, nil, PickerFiles, row.all, "")
		if err != nil || view.RemoteUnavailable != row.want || view.Entry("local-worker-off") == nil {
			t.Fatalf("all %t with the remote model %q: %+v, %v", row.all, row.reason, view, err)
		}
	}
}

// Display prices only from an authenticated remote model. The tag's frozen
// weight remains independent of this currently offered price.
func TestInferPickerPricesAndRanks(t *testing.T) {
	for rank, want := range map[int]string{1: "1st", 2: "2nd", 3: "3rd", 4: "4th", 11: "11th", 12: "12th", 13: "13th", 22: "22nd"} {
		if got := inferPickerRank(rank); got != want {
			t.Errorf("rank %d reads %s", rank, got)
		}
	}
	entry := &InferModelsEntry{Kind: InferCatalogKindTee, Signed: true, Remote: &InferRemoteModel{InputNanoUsdPerMillion: 30_000_000, OutputNanoUsdPerMillion: 1_250_000_000}}
	_, _, price := inferPickerMember(entry)
	if price != "per token · $0.03 in / $1.25 out per M" {
		t.Fatalf("price %q", price)
	}
	entry.Signed = false
	_, _, price = inferPickerMember(entry)
	if strings.Contains(price, "$") {
		t.Fatalf("untrusted price %q", price)
	}
	first := &InferPickerRow{Id: "a", Tag: PickerTag{Worker: PickerMetrics{NanoUsdPerPass: 100}}}
	last := &InferPickerRow{Id: "b"}
	if inferPickerCompare(first, last) >= 0 {
		t.Fatal("untagged names reordered by cost")
	}
}

// Rows without a tag come last in their group and by the name the person reads. A session's id is a digest, which says
// nothing to them.
func TestInferPickerUntaggedByName(t *testing.T) {
	const group = "In your harnesses"
	desk, laptop := &InferPickerRow{Id: "attached+f0", Name: "Opus 5.5 · Claude Code · sidecar on desk", Group: group}, &InferPickerRow{Id: "attached+0f", Name: "Opus 5.5 · Claude Code · sidecar on laptop", Group: group}
	tagged := &InferPickerRow{Id: "z", Name: "z", Group: group, Tag: PickerTag{Display: "0.46× · projected"}}
	twin := &InferPickerRow{Id: "attached+ff", Name: laptop.Name, Group: group}
	rows := []*InferPickerRow{twin, laptop, desk, tagged}
	slices.SortFunc(rows, inferPickerCompare)
	if !slices.Equal(rows, []*InferPickerRow{tagged, desk, laptop, twin}) {
		t.Fatalf("ordered %q, %q, %q, %q", rows[0].Id, rows[1].Id, rows[2].Id, rows[3].Id)
	}
}

// The line of why under On your plans names the plan, whether its model does the work or mentors it.
func TestInferPickerPlanName(t *testing.T) {
	private := &InferModelsEntry{Kind: InferCatalogKindTee, Provider: "chutes"}
	chatGpt, grok := &InferModelsEntry{Kind: InferCatalogKindPlan, Provider: PlanIdChatGpt}, &InferModelsEntry{Kind: InferCatalogKindPlan, Provider: PlanIdGrok}
	for _, row := range []struct {
		worker, mentor *InferModelsEntry
		want           string
	}{{worker: chatGpt, want: "ChatGPT"}, {worker: private, mentor: grok, want: "Grok"}, {worker: private}, {}} {
		if got := (&InferPickerRow{Worker: row.worker, Mentor: row.mentor}).planName(); got != row.want {
			t.Errorf("%+v beside %+v uses the plan %q, want %q", row.worker, row.mentor, got, row.want)
		}
	}
}

// A measured recommendation may describe both arms. A projection,
// fallback or stale observation cannot be called a test result.
func TestInferPickerMentorSuggestion(t *testing.T) {
	worker := &InferPickerRow{Id: "worker", Worker: &InferModelsEntry{Signed: true, Kind: InferCatalogKindLocal}, Tag: PickerTag{Source: "bench", Measured: "2026-12-17", Worker: PickerMetrics{Success: 0.83, NanoUsdPerPass: 100}}}
	mentor := &InferPickerRow{Id: "worker+mentor:expert", Mentor: &InferModelsEntry{}, Tag: PickerTag{Source: "bench", Projected: true, Display: "19× · projected", Worker: PickerMetrics{Success: 0.85, NanoUsdPerPass: 110}}}
	fallback := &InferPickerRow{Id: "worker+fallback:expert", Mentor: mentor.Mentor}
	view := &InferPicker{Task: PickerFiles, Rows: []*InferPickerRow{worker, mentor, fallback}}
	ranked := []*InferPickerRow{fallback, mentor}
	view.suggestMentors(ranked)
	const reason = "Pairing a more powerful model with a lesser one is a great way to get more from the lesser model at a small cost."
	if worker.SuggestedMentor == nil || worker.SuggestedMentor.Combination != mentor.Id || worker.SuggestedMentor.Reason != reason || worker.SuggestedMentor.Tests != "" || view.Pick != "" {
		t.Fatalf("projection became a pick or a test claim %+v", worker.SuggestedMentor)
	}
	mentor.Tag.Measured = "2026-12-17"
	mentor.Tag.Projected = false
	for _, row := range []struct {
		with, alone, cost float64
		tests             string
	}{
		{with: 0.62, alone: 0.48, cost: 118, tests: "In our tests: 60% of tasks done instead of 50%, for about 20% more cost."},
		{with: 0.85, alone: 0.83, cost: 110, tests: "In our tests: 85% of tasks done, as without a mentor, for about 10% more cost."},
		{with: 0.75, alone: 0.5, cost: 71, tests: "In our tests: 75% of tasks done instead of 50%, for about 30% less cost."},
		{with: 0.7, alone: 0.75, cost: 103, tests: "In our tests: 70% of tasks done instead of 75%, for about the same cost."},
	} {
		mentor.Tag.Worker = PickerMetrics{Success: row.with, NanoUsdPerPass: row.cost}
		worker.Tag.Worker.Success = row.alone
		view.suggestMentors(ranked)
		if worker.SuggestedMentor.Tests != row.tests || worker.SuggestedMentor.Reason != reason {
			t.Fatalf("suggested as %q, %q, want %q", worker.SuggestedMentor.Reason, worker.SuggestedMentor.Tests, row.tests)
		}
	}
	mentor.Tag.Stale = true
	view.suggestMentors(ranked)
	if worker.SuggestedMentor.Tests != "" {
		t.Fatal("stale comparison")
	}
	view.suggestMentors(nil)
	if worker.SuggestedMentor.Combination != "" || worker.SuggestedMentor.Reason == "" {
		t.Fatal("missing reason for an absent pair")
	}
}

// A table for Files and data where every model finishes nine tasks in ten, each for the tokens given. All but the local
// ones have one price. A baseline that spends twice what it keeps joins them.
func testPickerFilesTable(t *testing.T, models []PickerModel, tokens map[string]int64) *PickerTable {
	t.Helper()
	estimate := func(tokens int64) PickerEstimate {
		return PickerEstimate{SuccessPpm: 900_000, Counts: PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: tokens}, ActiveMs: 700},
			ElapsedMs: 1000, Passed: true, Useful: PickerUseful{Tokens: PickerClasses{Fresh: 1000}, Calls: 1, ActiveMs: 700}}}
	}
	price := PickerPrice{NanoUsd: PickerClasses{Fresh: 10, Output: 100}}
	release := PickerRelease{Version: "fixture", Analysis: "fixture", Baseline: "baseline", BaselineName: "Opus 5.5",
		BaselineSetup: PickerSetup{Provider: "test", Serving: "one", Quantization: "test", Effort: "high", Strength: "weak"},
		PriceDate:     "2026-12-01", PriceSource: "fixture", Rates: PickerReferenceRates(price.NanoUsd, 100_000_000),
		Models: []PickerModel{{Id: "baseline", Route: "direct", Provider: "test"}}}
	release.Models = append(release.Models, models...)
	for i := range release.Models {
		model := &release.Models[i]
		model.Serving = "one"
		if model.Route != "local" {
			model.Price = price
		}
		spent := tokens[model.Id]
		if model.Id == release.Baseline {
			spent = 2000
		}
		release.Projections = append(release.Projections, PickerProjection{Task: PickerFiles, Combination: model.Id, Source: "fixture",
			Low: estimate(spent), Central: estimate(spent), High: estimate(spent)})
	}
	table, err := NewPickerTable(release, nil)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// A row under the baseline keeps its number and its rank, and nothing recommends it. The device's own model is free, so
// it stays recommended wherever it passes the gate.
func TestInferPickerBelowBaselineNotRecommended(t *testing.T) {
	const own, plan, tee = "local-gemma-4-e4b-off", "chatgpt-gpt-6.2-astra-high", "chutes-qwen3.8-27b-tee-high"
	// the baseline spends twice what it keeps, the TEE model as much as it keeps, and the plan's four times that
	table := testPickerFilesTable(t, []PickerModel{
		{Id: own, Route: "local", Provider: "local", Open: true, Price: PickerPrice{Watts: 200_000}},
		{Id: tee, Route: "tee", Provider: "chutes", Open: true},
		{Id: plan, Route: "plan", Provider: PlanIdChatGpt, Family: "openai"},
	}, map[string]int64{own: 9000, tee: 1000, plan: 4000})
	entries := []*InferModelsEntry{
		{Name: own, Kind: InferCatalogKindLocal, Provider: "local", Label: ComputeLabelLocal, Signed: true},
		{Name: plan, Kind: InferCatalogKindPlan, Provider: PlanIdChatGpt, Label: ComputeLabelNone, Signed: true},
	}
	view, err := BuildInferPicker(&InferModelsListing{deviceModel: own, Entries: entries}, table, PickerFiles, false, "")
	if err != nil {
		t.Fatal(err)
	}
	below, local := view.Entry(plan), view.Entry(own)
	if below == nil || below.Tag.Display != "0.50× · projected" || below.Rank == 0 || local == nil || local.Tag.Display == "" || 1 <= local.Tag.Ratio {
		t.Fatalf("the fixture's tags are %+v and %+v", below, local)
	}
	if !slices.Equal(view.Recommendations, []string{own}) {
		t.Fatalf("recommends %v", view.Recommendations)
	}
	view, err = BuildInferPicker(&InferModelsListing{Entries: append(entries[1:], &InferModelsEntry{Name: tee, Kind: InferCatalogKindTee, Provider: "chutes", Label: ComputeLabelAp, Signed: true})},
		table, PickerFiles, false, "")
	if err != nil || !slices.Equal(view.Recommendations, []string{tee}) || view.Entry(plan) == nil {
		t.Fatalf("recommends %+v %v", view, err)
	}
}

// Hardware elsewhere is never called the most private while a model that stays on the device is recommended too: where
// the device's own model can't be, another of its models takes that place, and as Best it needs no second row.
func TestInferPickerMostPrivateStaysOnTheDevice(t *testing.T) {
	const other, plan, tee = "local-qwen3.8-27b-high", "chatgpt-gpt-6.2-astra-high", "chutes-qwen3.8-27b-tee-high"
	entries := []*InferModelsEntry{
		{Name: "local-gemma-4-e4b-off", Kind: InferCatalogKindLocal, Provider: "local", Label: ComputeLabelLocal, Signed: true},
		{Name: other, Kind: InferCatalogKindLocal, Provider: "local", Label: ComputeLabelLocal, Signed: true},
		{Name: tee, Kind: InferCatalogKindTee, Provider: "chutes", Label: ComputeLabelAp, Signed: true},
		{Name: plan, Kind: InferCatalogKindPlan, Provider: PlanIdChatGpt, Label: ComputeLabelNone, Signed: true},
	}
	models := []PickerModel{
		// its electricity costs what 1,166 tokens of the others do, whatever it spends
		{Id: other, Route: "local", Provider: "local", Open: true, Price: PickerPrice{Watts: 600}},
		{Id: tee, Route: "tee", Provider: "chutes", Open: true},
		{Id: plan, Route: "plan", Provider: PlanIdChatGpt, Family: "openai"},
	}
	recommend := func(entries []*InferModelsEntry, tokens map[string]int64) *InferPicker {
		t.Helper()
		view, err := BuildInferPicker(&InferModelsListing{deviceModel: "local-gemma-4-e4b-off", Entries: entries}, testPickerFilesTable(t, models, tokens), PickerFiles, false, "")
		if err != nil {
			t.Fatal(err)
		}
		return view
	}

	// Best on the device, then the plan's, then the TEE's: the device's row is both Best and the most private.
	view := recommend(entries, map[string]int64{other: 1000, plan: 1300, tee: 1400})
	if best := view.Entry(other); best == nil || view.Rows[0].Tag.Status != "No tag yet" || !slices.Equal(view.Recommendations, []string{other, plan}) {
		t.Fatalf("recommends %v", view.Recommendations)
	}
	// Best on a plan: the device's other model comes before the hardware elsewhere, whichever has the higher tag.
	view = recommend(entries, map[string]int64{other: 1000, plan: 1000, tee: 1100})
	if !slices.Equal(view.Recommendations, []string{plan, other}) {
		t.Fatalf("recommends %v", view.Recommendations)
	}
	if row := view.Entry(other); !strings.HasPrefix(row.Why, "Most private · Local · free · stays on this device") || view.Entry(tee).Why != "" {
		t.Fatalf("says %q, and of the hardware elsewhere %q", row.Why, view.Entry(tee).Why)
	}
	// With no model on the device that passes, the hardware elsewhere is the most private there is.
	view = recommend(append(entries[:1:1], entries[2:]...), map[string]int64{other: 1000, plan: 1000, tee: 1100})
	if !slices.Equal(view.Recommendations, []string{plan, tee}) || view.Entry(tee).Why != "Most private · In verified hardware" {
		t.Fatalf("recommends %v", view.Recommendations)
	}
}

// Show all says in the person's words what their team or this device refuses, and offers no way round either.
func TestInferPickerRefusals(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	listing := &InferModelsListing{
		device: &InferDeviceCapabilities{Class: InferDeviceClassPhone, MemoryByteCount: 8 * gib},
		Entries: []*InferModelsEntry{
			{Name: "local-gemma-4-26b-a4b-off", Kind: InferCatalogKindLocal, Provider: "local", Label: ComputeLabelLocal, Signed: true,
				Unavailable: "it needs 48.0 GiB of memory, and this device has 8.0 GiB", Local: &InferModelsLocal{MinMemoryByteCount: 48 * gib}},
			{Name: "engy-glm-5.2-high", Kind: InferCatalogKindDirect, Provider: "engy", Label: ComputeLabelNone, Signed: true,
				Unavailable: "its provider is not among the network's allowed providers", RefusedBy: ComputeModelRuleProvider},
			{Name: "grok-grok-4.7-high", Kind: InferCatalogKindPlan, Provider: PlanIdGrok, Label: ComputeLabelNone,
				Unavailable: "its provider is not among the network's allowed providers", RefusedBy: ComputeModelRuleProvider},
			{Name: "chutes-qwen3.8-27b-tee-high", Kind: InferCatalogKindTee, Provider: "chutes", Label: ComputeLabelAp, Signed: true,
				Unavailable: "no glob of allow matches it", RefusedBy: ComputeModelRuleAllow},
			{Name: "chatgpt-gpt-6-luna-high", Kind: InferCatalogKindPlan, Provider: PlanIdChatGpt, Label: ComputeLabelNone,
				Unavailable: "its label is below the network's assurance floor AP", RefusedBy: ComputeModelRuleFloor},
			{Name: "chatgpt-gpt-6.2-sol-high", Kind: InferCatalogKindPlan, Provider: PlanIdChatGpt, Label: ComputeLabelNone,
				Unavailable: "tee_only keeps to TEE models", RefusedBy: ComputeModelRuleTeeOnly},
			{Name: "saygm-deepseek-v4.1-flash-off", Kind: InferCatalogKindDirect, Provider: "saygm", Label: ComputeLabelNone, Signed: true,
				Unavailable: "your network stopped using SayGM", RefusedBy: ComputeModelRuleProviderStopped},
			{Name: "engy-deepseek-r2-off", Kind: InferCatalogKindDirect, Provider: "engy", Label: ComputeLabelNone, Signed: true,
				Unavailable: "engy is paused for your network", RefusedBy: ComputeModelRuleProviderPaused},
		},
	}
	hidden, err := BuildInferPicker(listing, nil, PickerFiles, false, "")
	if err != nil || len(hidden.Rows) != 0 {
		t.Fatalf("lists %+v %v", hidden, err)
	}
	view, err := BuildInferPicker(listing, nil, PickerFiles, true, "")
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		"saygm-deepseek-v4.1-flash-off": "Your network stopped using SayGM",
		"engy-deepseek-r2-off":          "Engy is paused for your network",
		"local-gemma-4-26b-a4b-off":     "Needs 48 GiB of memory; this phone has 8",
		"engy-glm-5.2-high":             "Your team doesn't allow engy",
		"chatgpt-gpt-6-luna-high":       "Your team allows models in a TEE or on your device",
		"chatgpt-gpt-6.2-sol-high":      "Not private is off",
		"grok-grok-4.7-high":            "Your team doesn't allow Grok",
		"chutes-qwen3.8-27b-tee-high":   "no glob of allow matches it",
	} {
		if row := view.Entry(id); row == nil || row.Disabled != want || row.Connect != "" {
			t.Errorf("%s reads %+v, want %q", id, row, want)
		}
	}
	listing.device = &InferDeviceCapabilities{MemoryByteCount: 7*gib + gib/2}
	if got := listing.Entries[0].pickerRefusal(listing.device); got != "Needs 48 GiB of memory; this device has 7.5" {
		t.Errorf("a device of no known class reads %q", got)
	}
}
