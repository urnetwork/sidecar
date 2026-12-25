//go:build !ios_extension && !sidecar_http

// The bodies of calls on a person's own key (DESIGN-THIRD-PASS §56.2, §56.8; OWN-3): each form whole, as its provider's
// reference has it, reasoning going back to its own provider alone, nothing about the person or the run in any of them,
// and what a form can't say refused before anything is sent.

package sidecar

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A call of provider's key as the path makes it.
func testProviderKeyCall(provider string, effort InferEffort, request *InferRequest) *providerKeyCall {
	return &providerKeyCall{
		definition: ProviderKeyDefinitionOf(provider), slug: provider + "key",
		model:   &ProviderKeyModel{Id: "maker/model-1", Name: "model-1", Window: 200_000, MaxOutput: 64_000, Images: true},
		effort:  effort,
		request: request,
	}
}

// One carry item as a session keeps it.
func testProviderKeyCarry(t testing.TB, item *providerKeyCarryItem) []byte {
	t.Helper()
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testProviderKeyText(role InferRole, text string) *InferMessage {
	return &InferMessage{Role: role, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
}

// A conversation in the middle of a turn: a system text, a question with an image, an answer that called a tool, its
// result, and a system text that came later. Every member that names the person, the run or the device is filled in.
func testProviderKeyConversation(carry *planReasoning) *InferRequest {
	run, agent, billing := NewId(), NewId(), NewId()
	temperature := 0.5
	return &InferRequest{
		Model: "a-name-of-ours", RunId: &run, AgentId: &agent, billingAgentId: &billing, cacheProgramId: NewId(),
		gatewayCacheKey: "a-cache-key", cacheTaskType: "a-task-type", MaxOutput: 4096,
		Binding: &InferBinding{GrantId: NewId()}, Sampling: &InferSampling{Temperature: &temperature},
		Messages: []*InferMessage{
			testProviderKeyText(InferRoleSystem, "Be brief."),
			{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "What is it?"}, {Kind: InferPartImage, MediaType: "image/png", Data: []byte("png")}}},
			{
				Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: "I'll look."}}, Reasoning: "words nobody sends back",
				ToolCalls: []*InferToolCall{{Id: "call_1", Name: "look", Arguments: `{"at":"x"}`}}, planReasoning: carry,
			},
			{Role: InferRoleTool, ToolCallId: "call_1", Parts: []*InferPart{{Kind: InferPartText, Text: "a cat"}}},
			testProviderKeyText(InferRoleSystem, "The person is waiting."),
		},
		Tools:      []*InferTool{{Name: "look", Description: "Looks.", Schema: json.RawMessage(`{"type":"object","properties":{"at":{"type":"string"}}}`)}},
		ToolChoice: "auto",
	}
}

// Holds body against want, both as JSON values.
func testProviderKeyBody(t testing.TB, body []byte, want string) {
	t.Helper()
	got, expected := any(nil), any(nil)
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("a body that is no JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatalf("the test's own JSON: %v", err)
	}
	if !reflect.DeepEqual(got, expected) {
		pretty, _ := json.MarshalIndent(got, "", "  ")
		t.Errorf("the body is\n%s", pretty)
	}
}

const testProviderKeyToolSchemaJson = `{"type":"object","properties":{"at":{"type":"string"}}}`

// Anthropic's: the head's system text in its own field, a later one beside the tool's result, the thinking whole before
// the call it led to, no temperature, and the prefix cached at the lifetime that costs least.
func TestProviderKeyFormMessages(t *testing.T) {
	carry := &planReasoning{Provider: "anthropickey", Items: [][]byte{
		testProviderKeyCarry(t, &providerKeyCarryItem{Kind: providerKeyCarryBlock, Value: json.RawMessage(`{"type":"thinking","thinking":"","signature":"c2lnbg=="}`)}),
		testProviderKeyCarry(t, &providerKeyCarryItem{Kind: providerKeyCarryBlock, AfterTextByteCount: 10, Value: json.RawMessage(`{"type":"redacted_thinking","data":"ZGF0YQ=="}`)}),
	}}
	call := testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, testProviderKeyConversation(carry))
	call.model.Adaptive = true
	body, err := call.body(DefaultProviderKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	testProviderKeyBody(t, body, `{
		"model":"maker/model-1","stream":true,"max_tokens":4096,"cache_control":{"type":"ephemeral"},
		"thinking":{"type":"adaptive"},"output_config":{"effort":"high"},
		"system":[{"type":"text","text":"Be brief."}],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"What is it?"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"cG5n"}}]},
			{"role":"assistant","content":[
				{"type":"thinking","thinking":"","signature":"c2lnbg=="},
				{"type":"text","text":"I'll look."},
				{"type":"redacted_thinking","data":"ZGF0YQ=="},
				{"type":"tool_use","id":"call_1","name":"look","input":{"at":"x"}}]},
			{"role":"user","content":[
				{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"text","text":"a cat"}]},
				{"type":"text","text":"The person is waiting."}]}],
		"tools":[{"name":"look","description":"Looks.","input_schema":`+testProviderKeyToolSchemaJson+`}],
		"tool_choice":{"type":"auto"}}`)
}

// OpenAI's and xAI's: nothing stored, the reasoning asked for sealed and given back as it came.
func TestProviderKeyFormResponses(t *testing.T) {
	for _, provider := range []string{ProviderKeyOpenAi, ProviderKeyXai} {
		carry := &planReasoning{Provider: provider + "key", Items: [][]byte{[]byte(`{"type":"reasoning","id":"rs_1","encrypted_content":"c2VhbGVk","summary":[]}`)}}
		body, err := testProviderKeyCall(provider, InferEffortXhigh, testProviderKeyConversation(carry)).body(DefaultProviderKeySettings())
		if err != nil {
			t.Fatal(err)
		}
		testProviderKeyBody(t, body, `{
			"model":"maker/model-1","stream":true,"store":false,"include":["reasoning.encrypted_content"],"max_output_tokens":4096,
			"reasoning":{"effort":"xhigh"},
			"input":[
				{"type":"message","role":"system","content":[{"type":"input_text","text":"Be brief."}]},
				{"type":"message","role":"user","content":[{"type":"input_text","text":"What is it?"},{"type":"input_image","image_url":"data:image/png;base64,cG5n"}]},
				{"type":"reasoning","id":"rs_1","encrypted_content":"c2VhbGVk","summary":[]},
				{"type":"message","role":"assistant","content":[{"type":"output_text","text":"I'll look."}]},
				{"type":"function_call","call_id":"call_1","name":"look","arguments":"{\"at\":\"x\"}"},
				{"type":"function_call_output","call_id":"call_1","output":"a cat"},
				{"type":"message","role":"system","content":[{"type":"input_text","text":"The person is waiting."}]}],
			"tools":[{"type":"function","name":"look","description":"Looks.","parameters":`+testProviderKeyToolSchemaJson+`}],
			"tool_choice":"auto"}`)
	}
}

// Only OpenAI has a list of the tools that may be called; elsewhere the choice goes alone.
func TestProviderKeyFormAllowedTools(t *testing.T) {
	for provider, want := range map[string]string{
		ProviderKeyOpenAi: `{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"look"}]}`,
		ProviderKeyXai:    `"auto"`,
	} {
		request := testProviderKeyConversation(nil)
		request.Tools = append(request.Tools, &InferTool{Name: "touch"})
		request.allowedTools = []string{"look"}
		body, err := testProviderKeyCall(provider, InferEffortLow, request).body(DefaultProviderKeySettings())
		if err != nil {
			t.Fatal(err)
		}
		written := struct {
			Choice json.RawMessage `json:"tool_choice"`
		}{}
		if err := json.Unmarshal(body, &written); err != nil {
			t.Fatal(err)
		}
		testProviderKeyBody(t, written.Choice, want)
	}
}

// Chat Completions, whose three providers differ in how an effort and the reasoning are written.
func TestProviderKeyFormChat(t *testing.T) {
	for _, test := range []struct {
		provider string
		effort   InferEffort
		carry    []*providerKeyCarryItem
		// the members beside the shared ones, and what the assistant's message has beside its shared ones
		members   string
		assistant string
		toolCall  string
	}{
		{
			provider: ProviderKeyGemini, effort: InferEffortMedium,
			carry:    []*providerKeyCarryItem{{Kind: providerKeyCarryExtra, ToolCallId: "call_1", Value: json.RawMessage(`{"google":{"thought_signature":"c2ln"}}`)}},
			members:  `"stream_options":{"include_usage":true},"reasoning_effort":"medium"`,
			toolCall: `,"extra_content":{"google":{"thought_signature":"c2ln"}}`,
		},
		{
			provider: ProviderKeyOpenRouter, effort: InferEffortOff,
			carry:     []*providerKeyCarryItem{{Kind: providerKeyCarryDetail, Value: json.RawMessage(`{"type":"reasoning.encrypted","data":"ZGF0YQ==","index":0}`)}},
			members:   `"provider":{"data_collection":"deny"},"reasoning":{"effort":"none"}`,
			assistant: `,"reasoning_details":[{"type":"reasoning.encrypted","data":"ZGF0YQ==","index":0}]`,
		},
		{provider: ProviderKeyCustom, members: `"stream_options":{"include_usage":true}`},
	} {
		t.Log(test.provider)
		carry := &planReasoning{Provider: test.provider + "key"}
		for _, item := range test.carry {
			carry.Items = append(carry.Items, testProviderKeyCarry(t, item))
		}
		body, err := testProviderKeyCall(test.provider, test.effort, testProviderKeyConversation(carry)).body(DefaultProviderKeySettings())
		if err != nil {
			t.Fatal(err)
		}
		testProviderKeyBody(t, body, `{
				"model":"maker/model-1","stream":true,"max_tokens":4096,"temperature":0.5,`+test.members+`,
				"messages":[
					{"role":"system","content":"Be brief."},
					{"role":"user","content":[{"type":"text","text":"What is it?"},{"type":"image_url","image_url":{"url":"data:image/png;base64,cG5n"}}]},
					{"role":"assistant","content":"I'll look."`+test.assistant+`,
						"tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":"{\"at\":\"x\"}"}`+test.toolCall+`}]},
					{"role":"tool","tool_call_id":"call_1","content":"a cat"},
					{"role":"system","content":"The person is waiting."}],
				"tools":[{"type":"function","function":{"name":"look","description":"Looks.","parameters":`+testProviderKeyToolSchemaJson+`}}],
				"tool_choice":"auto"}`)
	}
}

// No body says who calls, from where, or for which run, and none has a member its provider's reference doesn't list here.
func TestProviderKeyFormNamesNobody(t *testing.T) {
	members := map[InferApiForm][]string{
		InferApiMessages:        {"model", "stream", "messages", "system", "max_tokens", "cache_control", "output_config", "thinking", "stop_sequences", "tools", "tool_choice"},
		InferApiResponses:       {"model", "stream", "input", "store", "include", "max_output_tokens", "reasoning", "text", "tools", "tool_choice"},
		InferApiChatCompletions: {"model", "stream", "messages", "max_tokens", "provider", "reasoning", "reasoning_effort", "stream_options", "response_format", "temperature", "top_p", "stop", "tools", "tool_choice"},
	}
	for _, definition := range ProviderKeyDefinitions() {
		request := testProviderKeyConversation(&planReasoning{Provider: "chatgpt", Items: [][]byte{[]byte(`{"type":"reasoning","encrypted_content":"of-another"}`)}})
		request.Schema = json.RawMessage(`{"type":"object"}`)
		body, err := testProviderKeyCall(definition.Id, InferEffortHigh, request).body(DefaultProviderKeySettings())
		if err != nil {
			t.Fatalf("%s: %v", definition.Id, err)
		}
		written := map[string]json.RawMessage{}
		if err := json.Unmarshal(body, &written); err != nil {
			t.Fatal(err)
		}
		for member := range written {
			if !slices.Contains(members[definition.Form], member) {
				t.Errorf("%s: the body has %q", definition.Id, member)
			}
		}
		for _, never := range []string{
			request.RunId.String(), request.AgentId.String(), request.billingAgentId.String(), request.cacheProgramId.String(), request.Binding.GrantId.String(),
			"a-name-of-ours", "a-cache-key", "a-task-type", "words nobody sends back", "of-another",
		} {
			if strings.Contains(string(body), never) {
				t.Errorf("%s: the body holds %q", definition.Id, never)
			}
		}
	}
}

// Reasoning made on one key goes back to that key's provider alone, and an address's to that address alone.
func TestProviderKeyFormReasoningStaysHome(t *testing.T) {
	item := testProviderKeyCarry(t, &providerKeyCarryItem{Kind: providerKeyCarryDetail, Value: json.RawMessage(`{"type":"reasoning.text","text":"private thought"}`)})
	for slug, want := range map[string]bool{"workkey": true, "homekey": false, "openrouterkey": false} {
		call := testProviderKeyCall(ProviderKeyCustom, "", testProviderKeyConversation(&planReasoning{Provider: "workkey", Items: [][]byte{item}}))
		call.slug = slug
		body, err := call.body(DefaultProviderKeySettings())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "private thought") != want {
			t.Errorf("%s: %s", slug, body)
		}
	}
}

// What a form can't say is refused here, and nothing is quietly left out.
func TestProviderKeyFormRefuses(t *testing.T) {
	for name, test := range map[string]struct {
		provider string
		change   func(call *providerKeyCall)
	}{
		"an image where the model takes none": {provider: ProviderKeyOpenRouter, change: func(call *providerKeyCall) { call.model.Images = false }},
		"stop sequences at Responses":         {provider: ProviderKeyOpenAi, change: func(call *providerKeyCall) { call.request.Sampling.Stops = []string{"END"} }},
		"words put in Anthropic's mouth": {provider: ProviderKeyAnthropic, change: func(call *providerKeyCall) {
			call.request.Messages = append(call.request.Messages, testProviderKeyText(InferRoleAssistant, "It is"))
		}},
		"a tool call without whole arguments": {provider: ProviderKeyAnthropic, change: func(call *providerKeyCall) { call.request.Messages[2].ToolCalls[0].Arguments = `{"at":` }},
		"a schema that is no JSON":            {provider: ProviderKeyGemini, change: func(call *providerKeyCall) { call.request.Schema = json.RawMessage(`{`) }},
		"no message":                          {provider: ProviderKeyXai, change: func(call *providerKeyCall) { call.request.Messages = nil }},
	} {
		call := testProviderKeyCall(test.provider, InferEffortHigh, testProviderKeyConversation(nil))
		if _, err := call.body(DefaultProviderKeySettings()); err != nil {
			t.Fatalf("%s: refused before the change: %v", name, err)
		}
		test.change(call)
		_, err := call.body(DefaultProviderKeySettings())
		refused := (*InferError)(nil)
		if !errors.As(err, &refused) || refused.Code != InferErrorModelRefused {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The longest answer: the request's, never past the model's, and the settings' where nobody said.
func TestProviderKeyFormMaxOutput(t *testing.T) {
	settings := DefaultProviderKeySettings()
	for _, test := range []struct {
		model   int64
		request int
		want    int64
	}{{model: 64_000, request: 0, want: 64_000}, {model: 64_000, request: 1_000, want: 1_000}, {model: 64_000, request: 90_000, want: 64_000}, {model: 0, request: 0, want: int64(settings.MaxOutputAssumed)}, {model: 0, request: 100, want: 100}} {
		call := testProviderKeyCall(ProviderKeyCustom, "", &InferRequest{MaxOutput: test.request})
		call.model.MaxOutput = test.model
		if got := call.maxOutput(settings); got != test.want {
			t.Errorf("model %d, request %d: %d", test.model, test.request, got)
		}
	}
}
