//go:build !ios_extension && !sidecar_http && !js

// The models key (DESIGN-COMPUTE §16.4; CACL-M11-01): each field read and held to its bounds, a write strict where a
// read passes over what a later release may add, and the key narrowing only what the network grants.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestModelsKeyParse(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	full := `{
		"default": "local-gemma-4-e4b-off",
		"allow": ["local-*", "chutes-*", "chutes-qwen3.8-27b-tee-high"],
		"tee_only": true,
		"sign_in_mail": "allow",
		"harness": {"codex": {"model": "chutes-qwen3.8-27b-tee-high"},
		            "claude": {"opus": "chutes-qwen3.8-27b-tee-high", "sonnet": "chutes-qwen3.8-27b-tee-medium", "haiku": "local-gemma-4-e4b-off"}},
		"agents": {"reviewer": {"default": "chutes-qwen3.8-27b"}}
	}`
	key, warnings, err := ParseHarnessModelsKey(json.RawMessage(full), true, settings, infer)
	if err != nil {
		t.Fatal(err)
	}
	if key.Default != "local-gemma-4-e4b-off" || len(key.Allow) != 3 || !key.TeeOnly || key.SignInMailMode() != HarnessSignInMailAllow ||
		key.Harness[HarnessModelsCodex][HarnessModelsTierModel] != "chutes-qwen3.8-27b-tee-high" ||
		key.Harness[HarnessModelsClaudeCode][HarnessModelsTierOpus] != "chutes-qwen3.8-27b-tee-high" ||
		key.Harness[HarnessModelsClaudeCode][HarnessModelsTierSonnet] != "chutes-qwen3.8-27b-tee-medium" ||
		key.Harness[HarnessModelsClaudeCode][HarnessModelsTierHaiku] != "local-gemma-4-e4b-off" ||
		key.Agents["reviewer"].Default != "chutes-qwen3.8-27b" || len(warnings) != 0 {
		t.Fatalf("parsed %+v, warnings %v", key, warnings)
	}
	// the written form reads back as the same key
	again, _, err := ParseHarnessModelsKey(harnessModelsKeyJson(key), true, settings, infer)
	if err != nil || fmt.Sprintf("%+v", again.Harness) != fmt.Sprintf("%+v", key.Harness) || again.Default != key.Default ||
		strings.Join(again.Allow, ",") != strings.Join(key.Allow, ",") || again.Agents["reviewer"].Default != "chutes-qwen3.8-27b" {
		t.Fatalf("the written form reads %+v, %v", again, err)
	}
	// allow absent is every model, [] is none
	empty, _, err := ParseHarnessModelsKey(json.RawMessage(`{"allow": []}`), true, settings, infer)
	if err != nil || empty.Allow == nil || len(empty.Allow) != 0 {
		t.Fatalf("an empty allow reads %+v, %v", empty, err)
	}

	tooMany := make([]string, settings.AllowMaxCount+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`"local-m%d-*"`, i)
	}
	agents := []string{}
	for i := range settings.AgentMaxCount + 1 {
		agents = append(agents, fmt.Sprintf(`"agent%d": {}`, i))
	}
	refused := []string{
		`{"default": "Local-Gemma"}`,
		`{"default": "nohyphen"}`,
		`{"default": 7}`,
		`{"default": null}`,
		`{"allow": "local-*"}`,
		`{"allow": [""]}`,
		`{"allow": ["local-/x"]}`,
		`{"allow": ["` + strings.Repeat("a", infer.NameMaxByteCount+1) + `"]}`,
		`{"allow": ["*-*-*-*-*-x"]}`,
		`{"allow": ["notaname"]}`,
		`{"allow": [` + strings.Join(tooMany, ",") + `]}`,
		`{"tee_only": "yes"}`,
		`{"sign_in_mail": "sometimes"}`,
		`{"harness": {"codex": {"opus": "local-gemma-4-e4b-off"}}}`,
		`{"harness": {"codex": {"model": "BAD"}}}`,
		`{"harness": {"grok": {"model": "local-gemma-4-e4b-off"}}}`,
		`{"harness": []}`,
		`{"agents": {"-bad": {"default": "local-gemma-4-e4b-off"}}}`,
		`{"agents": {"reviewer": {"default": "BAD"}}}`,
		`{"agents": {"reviewer": {"model": "local-gemma-4-e4b-off"}}}`,
		`{"agents": {` + strings.Join(agents, ",") + `}}`,
		`{"later": true}`,
		`{"tee_only": true, "tee_only": false}`,
	}
	for _, raw := range refused {
		if _, _, err := ParseHarnessModelsKey(json.RawMessage(raw), true, settings, infer); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("%.80s: %v", raw, err)
		}
	}
	// a read passes over a field, harness or tier this build does not know, naming each
	lenient, warnings, err := ParseHarnessModelsKey(json.RawMessage(
		`{"later": 1, "tee_only": true, "harness": {"grok": {"model": "x"}, "codex": {"model": "local-gemma-4-e4b-off", "fast": "y"}},
		  "agents": {"reviewer": {"default": "local-gemma-4-e4b-off", "budget": 5}}}`), false, settings, infer)
	if err != nil || !lenient.TeeOnly || lenient.Harness[HarnessModelsCodex][HarnessModelsTierModel] != "local-gemma-4-e4b-off" || len(warnings) != 4 {
		t.Fatalf("a lenient read: %+v, %v, %v", lenient, warnings, err)
	}
	// and still refuses a known field's bad value
	if _, _, err := ParseHarnessModelsKey(json.RawMessage(`{"later": 1, "default": "BAD"}`), false, settings, infer); !errors.Is(err, ErrModelsKeyInvalid) {
		t.Fatalf("a lenient read of a bad default: %v", err)
	}
	// a write holds the key to the same rules
	for _, key := range []*HarnessModelsKey{
		{Default: "BAD"},
		{Allow: []string{"a**b-*-*-*-*"}},
		{SignInMail: "sometimes"},
		{Harness: map[string]map[string]string{"grok": {"model": "local-gemma-4-e4b-off"}}},
		{Harness: map[string]map[string]string{HarnessModelsClaudeCode: {"model": "local-gemma-4-e4b-off"}}},
		{Agents: map[string]*HarnessModelsAgent{"-bad": {}}},
		{Agents: map[string]*HarnessModelsAgent{"ok": nil}},
	} {
		if err := checkHarnessModelsKey(key, settings, infer); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("%+v: %v", key, err)
		}
	}
}

// An edit to a current tier leaves both retired entries byte for byte as written. Neither supplies a tier to
// models.settings, even where the same tier of the current harness is absent.
func TestModelsKeyLegacyHarnessEntriesStayUnknown(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	original := "{\"version\":1,\"models\":{\"harness\":{\n" +
		"  \"claude-code\" : { \"opus\": \"chutes-qwen3.8-27b-tee-high\" },\n" +
		"  \"cursor\" : { \"model\": \"local-gemma-4-e4b-off\" },\n" +
		"  \"claude\":{\"sonnet\":\"chutes-qwen3.8-27b-tee-medium\"}\n" +
		"}}}\n"
	world.vault.put(world.laptop, []byte(original))
	read := func(sonnet string) *HarnessModelsKeyRead {
		t.Helper()
		result, err := ReadHarnessModelsKey(t.Context(), world.store, world.settings, world.infer)
		if err != nil {
			t.Fatal(err)
		}
		shown := InferModelsSettingsOf(result.Key, result)
		if shown.Unreadable || len(shown.Harness) != 1 || len(shown.Harness["claude"]) != 1 || shown.Harness["claude"]["sonnet"] != sonnet {
			t.Fatalf("models.settings: %+v", shown)
		}
		if len(shown.Warnings) != 2 || !strings.Contains(shown.Warnings[0], "models.harness.claude-code ") ||
			!strings.Contains(shown.Warnings[1], "models.harness.cursor ") {
			t.Fatalf("unknown harness warnings: %v", shown.Warnings)
		}
		return result
	}
	before := read("chutes-qwen3.8-27b-tee-medium")
	raw, ok := before.Config.Key("models")
	if !ok {
		t.Fatal("missing models key")
	}
	if _, _, err := ParseHarnessModelsKey(raw, true, world.settings, world.infer); !errors.Is(err, ErrModelsKeyInvalid) {
		t.Fatalf("strict parsing accepted a retired harness: %v", err)
	}
	_, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, func(key *HarnessModelsKey) error {
		key.Harness[HarnessModelsClaudeCode][HarnessModelsTierSonnet] = "local-gemma-4-e4b-off"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	after := read("local-gemma-4-e4b-off")
	want := strings.Replace(original, "chutes-qwen3.8-27b-tee-medium", "local-gemma-4-e4b-off", 1)
	if got := string(after.Config.Bytes()); got != want {
		t.Fatalf("models edit wrote\n%s\nwant\n%s", got, want)
	}
}

func TestModelsKeyNarrowsOnly(t *testing.T) {
	infer := DefaultInferSettings()
	network := &ComputeNetworkModels{Floor: ComputeLabelAp, Providers: []string{"chutes"}}
	// the widest key a person can write: every model, tee_only off
	widest := &HarnessModelsKeyRead{Key: &HarnessModelsKey{Allow: []string{"*"}}}
	gate := NewComputeModelGate(network, widest, infer)
	cases := []struct {
		name  string
		label ComputeLabel
		rule  ComputeModelRule
	}{
		// below the network's floor, whatever the key says
		{name: "chutes-qwen3.8-27b-high", label: ComputeLabelNone, rule: ComputeModelRuleFloor},
		// off the network's providers, whatever the key says
		{name: "saygm-qwen3.8-27b-high", label: ComputeLabelA1, rule: ComputeModelRuleProvider},
		// the network's own grant
		{name: "chutes-qwen3.8-27b-tee-high", label: ComputeLabelAp},
	}
	for _, c := range cases {
		err := gate.Allows(c.name, c.label)
		refused := &ComputeModelRefusedError{}
		switch {
		case c.rule == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.rule != "" && (!errors.As(err, &refused) || refused.Rule != c.rule):
			t.Errorf("%s: %v, want rule %s", c.name, err, c.rule)
		}
	}
	// and a narrower key narrows the network's grant
	narrow := &HarnessModelsKeyRead{Key: &HarnessModelsKey{Allow: []string{"local-*"}}}
	refused := &ComputeModelRefusedError{}
	if err := NewComputeModelGate(network, narrow, infer).Allows("chutes-qwen3.8-27b-tee-high", ComputeLabelAp); !errors.As(err, &refused) || refused.Rule != ComputeModelRuleAllow {
		t.Fatalf("a narrower allow: %v", err)
	}
	teeOnly := &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: true}}
	if err := NewComputeModelGate(DefaultComputeNetworkModels(), teeOnly, infer).Allows("chutes-qwen3.8-27b-high", ComputeLabelNone); !errors.As(err, &refused) || refused.Rule != ComputeModelRuleTeeOnly {
		t.Fatalf("tee_only: %v", err)
	}
	// the gate's assurance, which the catalog's list is limited by, carries the person's tee_only
	if assurance := NewComputeModelGate(network, teeOnly, infer).Assurance(); !assurance.TeeOnly || assurance.Floor != ComputeLabelAp {
		t.Fatalf("assurance %+v", assurance)
	}
}

func TestModelsKeyWriteChangesOnlyWhatChanged(t *testing.T) {
	was := &HarnessModelsKey{
		Default: "local-gemma-4-e4b-off",
		Allow:   []string{"local-*"},
		Harness: map[string]map[string]string{HarnessModelsCodex: {HarnessModelsTierModel: "local-gemma-4-e4b-off"}},
		Agents:  map[string]*HarnessModelsAgent{"reviewer": {Default: "local-gemma-4-e4b-off"}, "writer": {}},
	}
	now := was.Clone()
	now.Allow = nil
	now.Harness[HarnessModelsClaudeCode] = map[string]string{HarnessModelsTierOpus: "chutes-qwen3.8-27b-tee-high"}
	delete(now.Agents, "writer")
	now.Agents["planner"] = &HarnessModelsAgent{Default: "chutes-qwen3.8-27b"}
	edits := harnessModelsKeyEdits(was, now)
	got := []string{}
	for _, edit := range edits {
		value := "removed"
		if edit.Value != nil {
			value = string(edit.Value)
		}
		got = append(got, fmt.Sprintf("%s=%s", strings.Join(edit.Path, "."), value))
	}
	want := []string{
		"models.allow=removed",
		`models.harness.claude.opus="chutes-qwen3.8-27b-tee-high"`,
		`models.agents.planner={"default":"chutes-qwen3.8-27b"}`,
		"models.agents.writer=removed",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("edits\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(harnessModelsKeyEdits(was, was.Clone())) != 0 {
		t.Fatal("an unchanged key makes edits")
	}
}

// On a running Sidecar the models component stands from its start: the key reads nothing before a config follower
// installs a verified state, and a write is refused for its origin before anything is read.
func TestSidecarModelsKeyBeforeAFollower(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, testSidecarSettings(platform))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
	defer cancel()
	defer sidecar.CloseAndWait(ctx)
	if store, err := sidecar.MemberHarnessConfig(); err != nil || store == nil {
		t.Fatalf("the store: %v", err)
	}
	if _, err := sidecar.ModelsKey(ctx); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("the key before a follower: %v", err)
	}
	_, err = sidecar.SetModelsKey(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActMcp}, func(key *HarnessModelsKey) error {
		key.TeeOnly = false
		return nil
	})
	if !errors.Is(err, ErrHarnessConfigRefused) {
		t.Fatalf("a write through MCP: %v", err)
	}
}

// The engine the person's searches may ask (decision 1498): absent or auto is the signed list's order; written, changed
// and taken out alone, and of two versions of the vault the one that names an engine holds.
func TestModelsKeySearchEngine(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	for _, c := range []struct {
		raw, engine      string
		strict, readable bool
	}{
		{raw: `{}`, strict: true, readable: true},
		{raw: `{"search_engine": "auto"}`, strict: true, readable: true},
		{raw: `{"search_engine": "brave"}`, engine: "brave", strict: true, readable: true},
		{raw: `{"search_engine": "parallel"}`, engine: "parallel", strict: true, readable: true},
		// a later build's engine holds here too, and is no choice to write
		{raw: `{"search_engine": "other"}`, engine: "other", readable: true},
		{raw: `{"search_engine": "other"}`, strict: true},
		{raw: `{"search_engine": "Brave!"}`}, {raw: `{"search_engine": null}`}, {raw: `{"search_engine": 1}`},
	} {
		key, _, err := ParseHarnessModelsKey(json.RawMessage(c.raw), c.strict, settings, infer)
		if (err == nil) != c.readable || err != nil && !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("%s, strict %v: %v", c.raw, c.strict, err)
			continue
		}
		if err != nil {
			continue
		}
		again, _, err := ParseHarnessModelsKey(harnessModelsKeyJson(key), c.strict, settings, infer)
		if err != nil || key.SearchEngine != c.engine || again.SearchEngine != c.engine {
			t.Errorf("%s reads %q, written and read %+v, %v", c.raw, key.SearchEngine, again, err)
		}
	}

	// a change writes its one key, and auto takes it out
	brave, auto, other := WebSearchEngineBrave, WebSearchEngineAuto, "other"
	was := &HarnessModelsKey{TeeOnly: true}
	now := was.Clone()
	if err := (&InferModelsChange{SearchEngine: &brave}).Apply(now); err != nil {
		t.Fatal(err)
	}
	if edits := harnessModelsKeyEdits(was, now); len(edits) != 1 || strings.Join(edits[0].Path, ".") != "models.search_engine" || string(edits[0].Value) != `"brave"` {
		t.Fatalf("choosing Brave edits %+v", edits)
	}
	back := now.Clone()
	if err := (&InferModelsChange{SearchEngine: &auto}).Apply(back); err != nil {
		t.Fatal(err)
	}
	if edits := harnessModelsKeyEdits(now, back); len(edits) != 1 || edits[0].Value != nil {
		t.Fatalf("back to auto edits %+v", edits)
	}
	if err := (&InferModelsChange{SearchEngine: &other}).Apply(now); !errors.Is(err, ErrModelsKeyInvalid) || now.SearchEngine != brave {
		t.Fatalf("an engine this build doesn't know: %v", err)
	}
	if (&InferModelsChange{SearchEngine: &auto}).Empty() {
		t.Fatal("a change naming search_engine reads empty")
	}

	// of two versions of the vault, the one that names an engine is the stricter; two engines are a question. A version
	// that leaves it out has a nil value
	named := func(engine string) json.RawMessage { return json.RawMessage(`"` + engine + `"`) }
	for _, c := range []struct {
		held, wanted json.RawMessage
		want         string
		comparable   bool
	}{
		{wanted: named("brave"), want: `"brave"`, comparable: true},
		{held: named("brave"), want: `"brave"`, comparable: true},
		{held: named("brave"), wanted: named("auto"), want: `"brave"`, comparable: true},
		{held: named("brave"), wanted: named("brave"), want: `"brave"`, comparable: true},
		{held: named("brave"), wanted: named("parallel")},
	} {
		stricter, comparable, err := stricterSearchEngine(c.held, c.wanted)
		if err != nil || comparable != c.comparable || string(stricter) != c.want {
			t.Errorf("%s against %s: %s, %v, %v", c.held, c.wanted, stricter, comparable, err)
		}
	}
}

// mcp_mail (QD-1658): absent reads on, the default; true and false read as written and round trip through the written
// form; a value of another type is refused, and a write changes it alone; a change from ur models set or an app's
// SetSettings takes it, and the settings show it as the daemon acts on it, off where the key does not read.
func TestModelsKeyMcpMail(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	absent, _, err := ParseHarnessModelsKey(json.RawMessage(`{"tee_only": false}`), true, settings, infer)
	if err != nil || absent.McpMail != nil || !absent.McpMailOn() || !(&HarnessModelsKey{}).McpMailOn() {
		t.Fatalf("absent: %+v, %v", absent, err)
	}
	for _, c := range []struct {
		raw string
		on  bool
	}{{raw: `{"mcp_mail": true}`, on: true}, {raw: `{"mcp_mail": false}`, on: false}} {
		key, _, err := ParseHarnessModelsKey(json.RawMessage(c.raw), true, settings, infer)
		if err != nil || key.McpMail == nil || key.McpMailOn() != c.on {
			t.Fatalf("%s: %+v, %v", c.raw, key, err)
		}
		again, _, err := ParseHarnessModelsKey(harnessModelsKeyJson(key), true, settings, infer)
		if err != nil || again.McpMail == nil || *again.McpMail != c.on {
			t.Fatalf("%s: the written form reads %+v, %v", c.raw, again, err)
		}
		clone := key.Clone()
		*clone.McpMail = !c.on
		if *key.McpMail != c.on {
			t.Fatal("a clone shares the switch")
		}
	}
	for _, raw := range []string{`{"mcp_mail": "off"}`, `{"mcp_mail": null}`, `{"mcp_mail": 0}`} {
		if _, _, err := ParseHarnessModelsKey(json.RawMessage(raw), false, settings, infer); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("%s: %v", raw, err)
		}
	}

	off, on := false, true
	was := &HarnessModelsKey{TeeOnly: true}
	now := was.Clone()
	now.McpMail = &off
	got := []string{}
	for _, edit := range harnessModelsKeyEdits(was, now) {
		got = append(got, strings.Join(edit.Path, ".")+"="+string(edit.Value))
	}
	if strings.Join(got, ",") != "models.mcp_mail=false" {
		t.Fatalf("turning it off edits %v", got)
	}
	back := now.Clone()
	back.McpMail = nil
	if edits := harnessModelsKeyEdits(now, back); len(edits) != 1 || edits[0].Value != nil {
		t.Fatalf("taking it out edits %+v", edits)
	}
	if len(harnessModelsKeyEdits(now, now.Clone())) != 0 {
		t.Fatal("an unchanged switch makes edits")
	}

	key := &HarnessModelsKey{}
	if err := (&InferModelsChange{McpMail: &off}).Apply(key); err != nil || key.McpMailOn() {
		t.Fatalf("a change to off: %+v, %v", key, err)
	}
	if (&InferModelsChange{McpMail: &on}).Empty() {
		t.Fatal("a change naming mcp_mail reads empty")
	}
	if shown := InferModelsSettingsOf(key, nil); shown.McpMail {
		t.Fatalf("off shows %+v", shown)
	}
	if shown := InferModelsSettingsOf(&HarnessModelsKey{}, &HarnessModelsKeyRead{Unreadable: true}); shown.McpMail {
		t.Fatal("an unreadable key shows mail on")
	}
	if shown := InferModelsSettingsOf(&HarnessModelsKey{}, &HarnessModelsKeyRead{}); !shown.McpMail {
		t.Fatal("the defaults show mail off")
	}
}
