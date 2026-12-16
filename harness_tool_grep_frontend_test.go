//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

const harnessGnuGrepInvalidEnvelope = `grep: invalid argv envelope: rg expects an object with an "args" array of strings`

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

	t.Run("opt-in", func(t *testing.T) {
		testHarnessGnuGrepFrontend(t, HarnessGnuGrepToolSpec(), []harnessGnuGrepFrontendTestCall{
			{id: "pi", input: piInput, text: piText},
			{
				id:    "nested-args",
				input: `{"pattern":"a+b","path":"notes.txt","literal":true,"ignoreCase":true,"previous":{"args":["absent"]}}`,
				text:  piText,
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
				text: "exit 1 (no match)\n", details: `{"exit_code":1}`,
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
			{
				id: "malformed", input: `{"args":["-F",null,"notes.txt"]}`,
				text: harnessGnuGrepInvalidEnvelope, isError: true,
			},
			{id: "mixed", input: mixedInput, text: harnessGnuGrepInvalidEnvelope, isError: true},
			{
				id: "extra-member", input: `{"args":["-F","a+b","notes.txt"],"unused":true}`,
				text: harnessGnuGrepInvalidEnvelope, isError: true,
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
	})
	t.Run("default", func(t *testing.T) {
		testHarnessGnuGrepFrontend(t, nil, []harnessGnuGrepFrontendTestCall{
			{id: "pi", input: piInput, text: piText},
			{id: "pi-extra", input: mixedInput, text: piText},
			{
				id: "legacy-unknown-field", input: `{"args":["-F","absent","notes.txt"]}`,
				text: "notes.txt:1: plain\nnotes.txt:2: A+B\nnotes.txt:3: a+b\nnotes.txt:4: ",
			},
		})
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
	if _, _, ok := harness.Tools().Tool("grep", HarnessProfileEnclave); ok {
		t.Fatal("enclave exposes workspace grep")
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
	testHarnessGnuGrepDeclaration(t, requests[0], wantDescription, wantSchema)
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

// Checks that the opt-in declaration preserves legacy Pi members and excludes keys reserved for argv.
func TestHarnessGnuGrepFrontendPiSchema(t *testing.T) {
	var schema struct {
		OneOf []struct {
			AllOf []json.RawMessage `json:"allOf"`
		} `json:"oneOf"`
	}
	if err := json.Unmarshal([]byte(harnessGnuGrepSchema), &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.OneOf) != 2 || len(schema.OneOf[0].AllOf) != 2 || string(schema.OneOf[0].AllOf[0]) != harnessGrepSchema {
		t.Fatalf("Pi branch must carry the original declaration: %s", harnessGnuGrepSchema)
	}
	var policy struct {
		PropertyNames struct {
			Not struct {
				Pattern   string `json:"pattern"`
				MaxLength int    `json:"maxLength"`
			} `json:"not"`
		} `json:"propertyNames"`
	}
	if err := json.Unmarshal(schema.OneOf[0].AllOf[1], &policy); err != nil {
		t.Fatal(err)
	}
	reserved := policy.PropertyNames.Not
	pattern, err := regexp.Compile(reserved.Pattern)
	if err != nil || reserved.Pattern == "" || reserved.MaxLength != 4 {
		t.Fatalf("Pi property name restriction: %+v, %v", reserved, err)
	}
	for _, tc := range []struct {
		key      string
		excluded bool
	}{
		{key: "previous"}, {key: "args\n"}, {key: "argsSuffix"},
		{key: "args", excluded: true}, {key: "ArGs", excluded: true}, {key: "argſ", excluded: true},
	} {
		input, err := json.Marshal(map[string]any{"pattern": "needle", tc.key: []string{"needle", "notes.txt"}})
		if err != nil {
			t.Fatal(err)
		}
		schemaExcludes := utf8.RuneCountInString(tc.key) <= reserved.MaxLength && pattern.MatchString(tc.key)
		if dispatchesArgv := harnessGrepHasArgvMember(input); schemaExcludes != tc.excluded || dispatchesArgv != tc.excluded {
			t.Errorf("%q: schema excludes %v, dispatches argv %v, want %v", tc.key, schemaExcludes, dispatchesArgv, tc.excluded)
		}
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
