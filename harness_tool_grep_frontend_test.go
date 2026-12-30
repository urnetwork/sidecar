//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const harnessGnuGrepInvalidEnvelope = `grep: invalid argv envelope: rg expects an object with an "args" array of strings`

// What the reading of a call answers before the tool runs, for a member that no grep has and for a second way to search.
const (
	harnessGrepUnknownMember = `Arguments accepts only "args", "background", "context", "glob", "ignoreCase", "limit", "literal", "path", "pattern".`
	harnessGrepBothWays      = `"args" and "ignoreCase" both say how to search. Give "args" alone, or "pattern" with the other members.`
)

type harnessGnuGrepFrontendTestCall struct {
	id      string
	input   string
	text    string
	details string
	isError bool
}

// Runs both declarations through native model turns with a synthetic workspace.
func TestHarnessGnuGrepFrontendNative(t *testing.T) {
	const piInput = `{"pattern":"a+b","path":"notes.txt","literal":true,"ignoreCase":true}`
	const piText = "notes.txt:2: A+B\nnotes.txt:3: a+b"
	const mixedInput = `{"pattern":"a+b","path":"notes.txt","literal":true,"ignoreCase":true,"args":["-F","absent","notes.txt"]}`
	const outputStop = "[sidecar] grep stopped at the output byte limit. Narrow the workspace paths.\n"
	const readStop = "[sidecar] grep stopped at the workspace read limit. Narrow the workspace paths.\n"

	// The opt-in declaration, then the default registry's Pi grep, each in its own Harness.
	testHarnessGnuGrepFrontend(t, HarnessGnuGrepToolSpec(), []harnessGnuGrepFrontendTestCall{
		{id: "pi", input: piInput, text: piText},
		{
			id:    "nested-args",
			input: `{"pattern":"a+b","path":"notes.txt","literal":true,"ignoreCase":true,"previous":{"args":["absent"]}}`,
			text:  harnessGrepUnknownMember, isError: true,
		},
		{
			id: "argv", input: `{"\u0061rgs":["-Fn","a+b","notes.txt"]}`,
			text: "3:a+b\n", details: `{"exit_code":0}`,
		},
		{
			id: "quiet", input: `{"args":["-qF","a+b","notes.txt"]}`,
			text: "exit 0 (a match)\n", details: `{"exit_code":0}`,
		},
		{
			id: "no-match", input: `{"args":["-F","absent","notes.txt"]}`,
			text: "exit 1 (no match)\n[sidecar] Nothing holds \"absent\", nor a word like it, in the 1 file searched: notes.txt\n", details: `{"exit_code":1}`,
		},
		{
			id: "directory-option", input: `{"args":["-dopen","a+b","notes.txt"]}`,
			text:    "grep: invalid argument \"open\" for --directories, expected read, recurse or skip\nexit 1\n",
			details: `{"exit_code":1}`,
		},
		{
			id: "file-limit", input: `{"args":["-F","a+b","wide.txt"]}`,
			text: "grep: wide.txt: file byte limit reached\nexit 2\n", details: `{"exit_code":2}`,
		},
		{
			id: "read-limit", input: `{"args":["--ur-max-read=2","-F","a+b","notes.txt"]}`,
			text: readStop + "exit 1 (no match)\n", details: `{"exit_code":1,"stop":"workspace read limit"}`,
		},
		{
			id:    "output-limit",
			input: `{"args":["-HnF","a+b","notes.txt","notes.txt","notes.txt","notes.txt","notes.txt","notes.txt","notes.txt"]}`,
			text:  strings.Repeat("notes.txt:3:a+b\n", 6) + outputStop, details: `{"exit_code":0,"stop":"output byte limit"}`,
		},
		// The call is read and each word checked against the declaration before the tool runs; the tool's own envelope
		// check, which refuses the same calls, is TestHarnessGnuGrepFrontendRawEnvelope's.
		{
			id: "malformed", input: `{"args":["-F",null,"notes.txt"]}`,
			text: `Arguments member "args" item 2 must have type string.`, isError: true,
		},
		{id: "mixed", input: mixedInput, text: harnessGrepBothWays, isError: true},
		{id: "pi-no-pattern", input: `{"path":"notes.txt","literal":true}`, text: harnessGnuGrepNoPattern, isError: true},
		{
			id: "extra-member", input: `{"args":["-F","a+b","notes.txt"],"unused":true}`,
			text: harnessGrepUnknownMember, isError: true,
		},
		{
			id: "evs", input: `{"args":["-f","missing-pattern","notes.txt","ur://fixture/opaque"]}`,
			text: "grep: EVS paths require an authorized EVS search\nexit 2\n", details: `{"exit_code":2}`,
		},
		{
			id: "outside", input: `{"args":["-F","a+b","../outside.txt"]}`,
			text: "grep: the path is outside the workspace or names .git: a .. component\nexit 2\n", details: `{"exit_code":2}`,
		},
	})
	testHarnessGnuGrepFrontend(t, nil, []harnessGnuGrepFrontendTestCall{
		{id: "pi", input: piInput, text: piText},
		{id: "pi-mixed", input: mixedInput, text: harnessGrepBothWays, isError: true},
		// Pi's grep declares no args and requires a pattern, so the call admission refuses an args call to it before
		// any search runs.
		{
			id: "legacy-unknown-field", input: `{"args":["-F","absent","notes.txt"]}`,
			text: `Arguments needs the required member "pattern".`, isError: true,
		},
	})
}

func testHarnessGnuGrepFrontend(t *testing.T, optIn *HarnessToolSpec, calls []harnessGnuGrepFrontendTestCall) {
	t.Helper()
	settings := DefaultHarnessSettings()
	settings.GrepFileByteCount = 32
	settings.OutputByteCount = harnessGnuGrepFooterBytes + 96
	router := newHarnessScriptedRouter(t)
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	var specs map[string]*HarnessToolSpec
	wantSpec := harnessToolSpecs["grep"]
	wantDescription, wantSchema := harnessGrepDescription, harnessGrepSchema
	if optIn != nil {
		specs = map[string]*HarnessToolSpec{"grep": optIn}
		wantSpec = optIn
		wantDescription, wantSchema = harnessGnuGrepDescription, harnessGnuGrepSchema
	}
	harness, err := NewHarness(&HarnessArgs{
		Settings: settings, Router: router, Runs: runs, Clock: newHarnessTestClock(),
		Journal: newHarnessTestJournal(t), Skill: &harnessTestSkill{text: "Search the workspace fixture."},
		Tools: specs, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	tool, spec, ok := harness.Tools().Tool("grep", HarnessProfileLocal)
	if !ok || spec != wantSpec || spec.Name != "grep" || !spec.BuiltIn ||
		tool.Name() != "grep" || tool.Mode() != HarnessToolParallel || tool.Tier() != HarnessToolTierRead {
		t.Fatalf("local grep registration: tool %v, spec %v", tool, spec)
	}
	if string(tool.Schema()) != wantSchema {
		t.Fatal("the private grep schema changed")
	}
	// the opt-in grep serves the desktop alone; the registry's own is one of the file tools, which the measured guest's
	// build has in its enclave too (harnessFileProfiles)
	inEnclave := optIn == nil && slices.Contains(harnessFileProfiles(), HarnessProfileEnclave)
	if _, _, ok := harness.Tools().Tool("grep", HarnessProfileEnclave); ok != inEnclave {
		t.Fatalf("the enclave has workspace grep: %v, want %v", ok, inEnclave)
	}
	agent, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{
		Name: "grep-fixture", Model: harnessTestModel, Profile: HarnessProfileLocal, Tools: []string{"grep"},
	})
	if err != nil {
		t.Fatal(err)
	}
	workspace := agent.(*harnessAgent).workspace
	if _, err := workspace.WriteFile("notes.txt", []byte("plain\nA+B\na+b\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("wide.txt", []byte(strings.Repeat("a+b ", 10))); err != nil {
		t.Fatal(err)
	}
	arguments := make([][3]string, 0, len(calls))
	for _, call := range calls {
		arguments = append(arguments, [3]string{call.id, "grep", call.input})
	}
	router.script(harnessToolsCall(arguments...), harnessTextCall("Fixture complete."))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Search the fixture.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		t.Fatalf("stop reason = %q", reason)
	}
	var toolMessages []*HarnessPiMessage
	for _, event := range events {
		if event.Type == HarnessEventMessageEnd {
			if message := event.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
				toolMessages = append(toolMessages, message)
			}
		}
	}
	requests := router.made()
	if len(requests) != 2 || len(toolMessages) != len(calls) {
		t.Fatalf("got %d requests and %d tool results for %d calls", len(requests), len(toolMessages), len(calls))
	}
	var rendered []*InferMessage
	for _, message := range requests[1].Messages {
		if message.Role == InferRoleTool {
			rendered = append(rendered, message)
		}
	}
	if len(rendered) != len(calls) {
		t.Fatalf("the second request rendered %d tool results for %d calls", len(rendered), len(calls))
	}
	for i, want := range calls {
		got := toolMessages[i]
		if got.ToolCallId() != want.id || got.ToolName() != "grep" || got.Text() != want.text ||
			string(got.Details()) != want.details || got.IsError() != want.isError {
			t.Errorf("%s: got %s from %s, text %q, details %s, error %v. Want text %q, details %s, error %v",
				want.id, got.ToolCallId(), got.ToolName(), got.Text(), got.Details(), got.IsError(), want.text, want.details, want.isError)
		}
		if message := rendered[i]; message.ToolCallId != want.id || message.Text() != want.text {
			t.Errorf("%s: model received %s with text %q", want.id, message.ToolCallId, message.Text())
		}
	}
	// Both the model and the provider see the additional optional job flag.
	advertised := testHarnessJobDeclaration(t, []byte(wantSchema))
	testHarnessGnuGrepDeclaration(t, requests[0], wantDescription, string(advertised))
}

// Checks the model declaration and the actual encoder for the scripted model's provider without sending a request.
func testHarnessGnuGrepDeclaration(t *testing.T, request *InferRequest, description string, schema string) {
	t.Helper()
	if len(request.Tools) != 1 || request.Tools[0].Name != "grep" ||
		request.Tools[0].Description != description || string(request.Tools[0].Schema) != schema {
		t.Fatalf("native grep declaration: %+v", request.Tools)
	}
	salt, _ := InferCacheSaltCut(request.Messages[0].Text())
	provider := &inferProviderEngy{}
	encoded, err := provider.BuildRequest(&InferProviderRequestArgs{
		Call:            &InferCall{Request: request, Entry: &InferCatalogEntry{MaxOutput: 2048}},
		ProviderModelId: "fixture", CacheSaltLine: salt, CallerValue: make([]byte, 16),
	})
	if err != nil {
		t.Fatal(err)
	}
	var body inferOpenAiBody
	if err := json.Unmarshal(encoded.Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Tools) != 1 || body.Tools[0].Function.Name != "grep" ||
		body.Tools[0].Function.Description != description || string(body.Tools[0].Function.Parameters) != schema {
		t.Fatalf("encoded grep declaration: %s", encoded.Body)
	}
}

// Checks that the opt-in declaration carries Pi's members as Pi's grep declares them, adds args, and stays inside the
// keywords the call admission reads, and that the dispatcher takes args under every spelling Pi's decoder folds to it.
func TestHarnessGnuGrepFrontendPiSchema(t *testing.T) {
	var gnu, pi map[string]json.RawMessage
	if err := json.Unmarshal([]byte(harnessGnuGrepSchema), &gnu); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(harnessGrepSchema), &pi); err != nil {
		t.Fatal(err)
	}
	if len(gnu) != 2 || string(gnu["type"]) != `"object"` || gnu["properties"] == nil {
		t.Fatalf("the declaration is one object of properties and requires no member: %s", harnessGnuGrepSchema)
	}
	var gnuProperties, piProperties map[string]json.RawMessage
	if err := json.Unmarshal(gnu["properties"], &gnuProperties); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(pi["properties"], &piProperties); err != nil {
		t.Fatal(err)
	}
	if len(gnuProperties) != len(piProperties)+1 {
		t.Fatalf("got %d properties for Pi's %d and args", len(gnuProperties), len(piProperties))
	}
	for name, property := range piProperties {
		if string(gnuProperties[name]) != string(property) {
			t.Errorf("%s: %s, where Pi's grep declares %s", name, gnuProperties[name], property)
		}
	}
	var args struct {
		Type  string `json:"type"`
		Items struct {
			Type string `json:"type"`
		} `json:"items"`
	}
	if err := json.Unmarshal(gnuProperties["args"], &args); err != nil || args.Type != "array" || args.Items.Type != "string" {
		t.Errorf("args: %s, %v", gnuProperties["args"], err)
	}
	if shape, ok := readHarnessToolSchemaJSON([]byte(harnessGnuGrepSchema)); !ok || compileHarnessToolSchema(shape) == nil {
		t.Fatal("the call admission cannot read the declaration, so it would refuse every call")
	}
	for _, tc := range []struct {
		key  string
		argv bool
	}{
		{key: "previous"}, {key: "args\n"}, {key: "argsSuffix"},
		{key: "args", argv: true}, {key: "ArGs", argv: true}, {key: "argſ", argv: true},
	} {
		input, err := json.Marshal(map[string]any{"pattern": "needle", tc.key: []string{"needle", "notes.txt"}})
		if err != nil {
			t.Fatal(err)
		}
		if argv := harnessGrepHasArgvMember(input); argv != tc.argv {
			t.Errorf("%q: dispatches argv %v, want %v", tc.key, argv, tc.argv)
		}
	}
}

// A Pi call to the alias needs the pattern member Pi's declaration requires, under that exact name. The check comes
// before workspace lookup; what does not read as an object is left to Pi's decoder.
func TestHarnessGnuGrepFrontendPiPattern(t *testing.T) {
	tool, err := HarnessGnuGrepToolSpec().New(&Harness{settings: DefaultHarnessSettings()})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{``, ` `, `null`, `{}`, `{"path":"notes.txt"}`, `{"Pattern":"a","path":"notes.txt"}`} {
		result, err := tool.Execute(t.Context(), "pi", []byte(input), nil)
		if result != nil || err == nil || err.Error() != harnessGnuGrepNoPattern {
			t.Errorf("%q: result %+v, error %v", input, result, err)
		}
	}
	result, err := tool.Execute(t.Context(), "pi", []byte(`{"pattern":"a",`), nil)
	if result != nil || err == nil || err.Error() == harnessGnuGrepNoPattern {
		t.Errorf("malformed Pi call: result %+v, error %v", result, err)
	}
}

// Raw calls with an argv key fail before workspace lookup, including duplicates preserved by the caller.
func TestHarnessGnuGrepFrontendRawEnvelope(t *testing.T) {
	tool, err := HarnessGnuGrepToolSpec().New(&Harness{settings: DefaultHarnessSettings()})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		`{"args":[`,
		`{"Args":["a","file"]}`,
		`{"args":["a","file"],"args":["b","file"]}`,
		`{"args":["a","file"],"\u0061rgs":["b","file"]}`,
		`{"pattern":"a","path":"file","args":null}`,
	} {
		result, err := tool.Execute(t.Context(), "raw", []byte(input), nil)
		if result != nil || err == nil || err.Error() != harnessGnuGrepInvalidEnvelope {
			t.Errorf("%s: result %+v, error %v", input, result, err)
		}
	}
}
