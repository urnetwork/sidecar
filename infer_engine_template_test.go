//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// testdata/infer/chat_templates.json: conversations as the engine takes them, and the prompt of each.
type testInferTemplates struct {
	Note  string          `json:"note"`
	Tools json.RawMessage `json:"tools"`
	Cases []*struct {
		Template string            `json:"template"`
		Name     string            `json:"name"`
		Messages []json.RawMessage `json:"messages"`
		// by the maker's own template
		Maker string `json:"maker"`
		// by ours where it differs, and why it does
		Prompt string `json:"prompt"`
		Why    string `json:"why"`
	} `json:"cases"`
}

func testInferReadTemplates(t *testing.T) *testInferTemplates {
	t.Helper()
	data, err := os.ReadFile("testdata/infer/chat_templates.json")
	if err != nil {
		t.Fatal(err)
	}
	templates := &testInferTemplates{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(templates); err != nil {
		t.Fatal(err)
	}
	return templates
}

// Every template that the release names is carried by this build, on its pin, and both Gemmas have the one of theirs.
func TestInferReleaseManifestCarriesItsTemplates(t *testing.T) {
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range manifest.Models {
		text, err := inferReleaseTemplate(model.Template)
		if err != nil {
			t.Errorf("%s: %v", model.Model, err)
		}
		if strings.HasPrefix(model.Model, "gemma-4-e") != strings.Contains(text, "<|turn>") {
			t.Errorf("%s has a template of %d bytes that isn't its own", model.Model, len(text))
		}
	}
	entries, err := inferEngineTemplates.ReadDir("infer_engine_template")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !(&InferManifestTemplate{Name: entry.Name(), Sha256: testInferSha256("")}).valid() {
			t.Errorf("no manifest can name %s", entry.Name())
		}
	}
}

func TestInferTemplateIsHeldToItsPin(t *testing.T) {
	if text, err := inferReleaseTemplate(nil); text != "" || err != nil {
		t.Errorf("a model without a template has %q, %v", text, err)
	}
	for why, template := range map[string]*InferManifestTemplate{
		"another's pin":      {Name: "gemma-4.jinja", Sha256: testInferSha256("other")},
		"no template of its": {Name: "lantern.jinja", Sha256: testInferSha256("lantern")},
	} {
		if text, err := inferReleaseTemplate(template); text != "" || err == nil {
			t.Errorf("%s: %q, %v", why, text, err)
		}
	}
	for why, template := range map[string]*InferManifestTemplate{
		"no name":  {Sha256: testInferSha256("")},
		"a folder": {Name: "../gemma-4.jinja", Sha256: testInferSha256("")},
		"no pin":   {Name: "gemma-4.jinja"},
	} {
		manifest, err := InferReleaseManifest(DefaultInferSettings())
		if err != nil {
			t.Fatal(err)
		}
		manifest.Models[0].Template = template
		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseInferManifest(data, DefaultInferSettings()); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("a manifest whose template has %s parses: %v", why, err)
		}
	}
}

// Every conversation of a model is opened by its template, the kept opening's and one for a schema too, and what is known of
// one template is never taken for another's.
func TestInferTemplateOpensEveryConversation(t *testing.T) {
	const template = "{{ messages }}"
	seen := []string{}
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		seen = append(seen, conversation.config.Template)
		return testInferEngineRecall(conversation, message, chunk)
	}
	backend.reading = func(opening *testInferEngineOpening) error {
		seen = append(seen, opening.config.Template)
		return nil
	}
	world, handle := newTestInferOpeningWorld(t, backend, 1, func(settings *inferEngineLoadSettings) { settings.Template = template })
	world.answer(t, testInferOpeningParams(handle, "agent-a", "club", "one"))
	schema := testInferOpeningParams(handle, "agent-b", "club", "two")
	schema.Schema = json.RawMessage(`{"type":"object"}`)
	world.answer(t, schema)
	plain := testInferOpeningParams(handle, "agent-c", "", "three")
	plain.Messages, plain.Tools = plain.Messages[1:], nil
	world.answer(t, plain)
	if len(seen) < 5 {
		t.Errorf("%d conversations were opened", len(seen))
	}
	for i, one := range seen {
		if one != template {
			t.Errorf("conversation %d was opened by %q", i, one)
		}
	}
	config := func(template string) *inferEngineConversationConfig {
		return &inferEngineConversationConfig{Template: template, System: "You help.", Mode: inferEngineModeTools}
	}
	one, err := inferEngineOpeningHash(config(template))
	if err != nil {
		t.Fatal(err)
	}
	if other, err := inferEngineOpeningHash(config("")); err != nil || other == one {
		t.Errorf("an opening by the file's template is known as one by another: %v", err)
	}
}

// The device's engine and an app's are both given the template of the entry that a call names.
func TestInferLoadsTakeTheModelsTemplate(t *testing.T) {
	template := &InferManifestTemplate{Name: "gemma-4.jinja"}
	data, err := inferEngineTemplates.ReadFile("infer_engine_template/" + template.Name)
	if err != nil {
		t.Fatal(err)
	}
	template.Sha256 = testInferSha256(string(data))
	world := newTestInferEngineProcessWorld(t, true)
	for _, want := range []string{"", string(data)} {
		plan, err := world.process.plan(t.Context(), world.call)
		if err != nil {
			t.Fatal(err)
		}
		if plan.params.Settings.Template != want {
			t.Errorf("the engine is given a template of %d bytes, not %d", len(plan.params.Settings.Template), len(want))
		}
		world.call.Entry.Local.template = template
	}
	world.call.Entry.Local.template = &InferManifestTemplate{Name: template.Name, Sha256: testInferSha256("other")}
	if _, err := world.process.plan(t.Context(), world.call); InferErrorCodeOf(err) != InferErrorEngineFailed {
		t.Errorf("a template off its pin: %v", err)
	}

	device := testInferDevice("ios/arm64", InferDeviceClassPhone, 8, true, InferAcceleratorGpu)
	host := newTestInferHost(device, "Apple A18 Pro GPU")
	manifest, settings := testInferManifest(), DefaultInferSettings()
	template.Sha256 = testInferSha256(string(data))
	manifest.Model("gemma-4-e2b").Template, manifest.Model("gemma-4-e2b").ControlTokens = template, []string{"<|turn>"}
	router, err := newInferRouter(&inferRouterArgs{Settings: settings, Manifest: manifest, Checker: &testInferPassChecker{}})
	if err != nil {
		t.Fatal(err)
	}
	engine := newInferHostEngine(&inferHostEngineArgs{Host: host, Models: testInferHostFiles("gemma-4-e2b", "ios/arm64"), Settings: settings})
	t.Cleanup(engine.close)
	router.setLocalEngine(engine)
	events, err := router.Infer(t.Context(), testInferRequest("local-gemma-4-e2b-off", ""))
	if err != nil {
		t.Fatal(err)
	}
	testInferDrain(t, events)
	if loads, _, _, _ := host.taken(); len(loads) != 1 || loads[0].settings.Template != string(data) || !slices.Equal(loads[0].settings.ControlTokens, []string{"<|turn>"}) {
		t.Errorf("the app was given %d loads without the template and the control tokens", len(loads))
	}
}

// Our templates give the maker's prompt but for what the engine can't take, which each such case says.
func TestInferTemplatesPromptAsTheMakers(t *testing.T) {
	counts := map[string]int{}
	for _, one := range testInferReadTemplates(t).Cases {
		if (one.Prompt == "") != (one.Why == "") || one.Prompt == one.Maker {
			t.Errorf("%s, %s: a prompt of its own says why, and no other has one", one.Template, one.Name)
		}
		if one.Prompt == "" {
			counts[one.Template] += 1
		}
	}
	if counts["gemma-4.jinja"] != 9 || counts["qwen3.5.jinja"] != 7 {
		t.Errorf("as the makers' are %v", counts)
	}
}
