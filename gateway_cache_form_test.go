//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// The gateway fixture runs through the same routing and translation as the
// Claude front. Each upstream consumes those parts on its own API.
package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The attribution block is stripped before translation. The marker on a
// pre-salt tool must never produce a shared cache entry.
func TestGatewayCacheFormClaudeMarkers(t *testing.T) {
	body := strings.Replace(testGatewayClaudeBody(true), `"defer_loading":false`, `"defer_loading":true`, 1)
	routed, refusal := gatewayRouteMessages(DefaultGatewaySettings(), []byte(body), nil)
	if refusal != nil {
		t.Fatal(refusal)
	}
	translated, _, refusal := gatewayTranslateMessages(routed)
	if refusal != nil {
		t.Fatal(refusal)
	}
	args := testCacheFormArgs(translated)
	form := &InferCacheForm{Api: InferApiMessages, Settings: DefaultInferCacheFormSettings()}
	messages := testCacheFormBody(t, form, args)
	if strings.Count(messages, `"cache_control":{"type":"ephemeral"}`) != 2 || !strings.Contains(messages, `"defer_loading":true`) ||
		!strings.Contains(messages, args.CacheSaltLine+`\nYou are a synthetic coding agent.`) || strings.Contains(messages, testGatewayAttribution) {
		t.Fatal(messages)
	}
	form.PersonalAccount = true
	if personal := testCacheFormBody(t, form, args); strings.Count(personal, "cache_control") != 3 {
		t.Fatal(personal)
	}
	form.PersonalAccount = false
	form.Api = InferApiResponses
	responses := testCacheFormBody(t, form, args)
	if strings.Count(responses, inferCacheBreakpointMember) != 2 || strings.Contains(responses, "cache_control") || strings.Contains(responses, "defer_loading") {
		t.Fatal(responses)
	}
	form.Api = InferApiChatCompletions
	args.Call.Entry.Remote.Cache.Mode = InferCacheModeAutomatic
	automatic := testCacheFormBody(t, form, args)
	if strings.Contains(automatic, "cache_control") || strings.Contains(automatic, "defer_loading") || strings.Contains(automatic, inferCacheBreakpointMember) {
		t.Fatal(automatic)
	}
	items, err := sessionGatewayItemsOf(SessionGatewayApiMessages, routed)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal([]any{items.params, items.input, items.system})
	if err != nil || bytes.Contains(encoded, []byte("cache_control")) {
		t.Fatalf("marker in record: %s %v", encoded, err)
	}
}

// The gateway routes through the first usable marker, before a changing
// suffix of system text. A deferred list stays in its declared order.
func TestGatewayCacheFormDeferredToolHead(t *testing.T) {
	tools := []string{}
	for i := range 40 {
		tools = append(tools, fmt.Sprintf(`{"name":"mcp_%02d","input_schema":{"type":"object"},"defer_loading":true}`, i))
	}
	var first []byte
	for turn := range 6 {
		conversation := `[{"role":"user","content":"ask"}]`
		if turn >= 3 {
			conversation = `[{"role":"user","content":"ask"},{"role":"assistant","content":[{"type":"tool_use","name":"read","id":"load","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"load","content":[{"type":"tool_reference","tool_name":"mcp_01"},{"type":"tool_reference","tool_name":"mcp_07"}]}]}]`
		}
		body := testGatewayMessagesBody(conversation, `"tools":[`+strings.Join(tools, ",")+`]`,
			fmt.Sprintf(`"system":[{"type":"text","text":"steady","cache_control":{"type":"ephemeral"}},{"type":"text","text":"after %d"}]`, turn))
		request, _, refusal := gatewayTranslateMessages([]byte(body))
		if refusal != nil {
			t.Fatal(refusal)
		}
		sum, _ := gatewayCacheHead(request)
		if turn == 0 {
			first = sum
		} else if !bytes.Equal(first, sum) {
			t.Fatalf("turn %d hashed past the first marker", turn)
		}
		form := &InferCacheForm{Api: InferApiMessages, Settings: DefaultInferCacheFormSettings()}
		encoded := testCacheFormBody(t, form, testCacheFormArgs(request))
		if turn >= 3 && strings.Count(encoded, `"type":"tool_reference"`) != 2 {
			t.Fatalf("turn %d omitted the loaded tools", turn)
		}
		if strings.Count(encoded, `"defer_loading":true`) != 40 || strings.Index(encoded, "mcp_39") <= strings.Index(encoded, "mcp_00") {
			t.Fatalf("turn %d lost the tool list", turn)
		}
	}
}

// Instructions become a leading developer message. A shared account substitutes
// the opaque key. The original breakpoint stays out of the record and hashes.
func TestGatewayCacheFormCodexDeveloperHead(t *testing.T) {
	source := []byte(`{"model":"test-synth","instructions":"fixed","input":[{"role":"user","content":"ask","prompt_cache_breakpoint":{"ttl":"30m"}}],"prompt_cache_key":"synthetic-session"}`)
	request, _, refusal := gatewayTranslateResponses(source)
	if refusal != nil {
		t.Fatal(refusal)
	}
	args := testCacheFormArgs(request)
	form := &InferCacheForm{Api: InferApiResponses, Settings: DefaultInferCacheFormSettings()}
	key, err := InferCacheSaltRoutingKey(args.CacheSaltLine)
	if err != nil {
		t.Fatal(err)
	}
	shared := testCacheFormBody(t, form, args)
	if strings.Contains(shared, "synthetic-session") || !strings.Contains(shared, key) || strings.Contains(shared, `"instructions"`) ||
		!strings.Contains(shared, args.CacheSaltLine+`\nfixed`) || !strings.Contains(shared, `"role":"developer"`) || strings.Count(shared, inferCacheBreakpointMember) != 1 {
		t.Fatal(shared)
	}
	form.PersonalAccount = true
	if !strings.Contains(testCacheFormBody(t, form, args), "synthetic-session") {
		t.Fatal("personal account lost its key")
	}
	items, err := sessionGatewayItemsOf(SessionGatewayApiResponses, source)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := json.Marshal(items.input)
	if err != nil || bytes.Contains(recorded, []byte(inferCacheBreakpointMember)) {
		t.Fatalf("marker in record: %s %v", recorded, err)
	}
	prefix, err := InferCachePrefixOfBody([]byte(shared))
	if err != nil {
		t.Fatal(err)
	}
	without, err := InferCachePrefixOfBody([]byte(strings.Replace(shared, `"prompt_cache_breakpoint":{"ttl":"30m"},`, "", 1)))
	if err != nil || prefix.SharedByteCount(without) != prefix.ByteCount() {
		t.Fatalf("the breakpoint changed the hashed bytes: %v", err)
	}
}

// A harness's own breakpoint at Responses' dearer lifetime keeps its place on a shared account and takes the shortest,
// since the provider's one count of all writes could not say what it cost. On the person's own account it passes as it
// came. Messages counts an hour's writes apart, so Claude Code's marker passes on either.
func TestGatewayCacheFormSharedAccountTakesNoDearerResponsesWrite(t *testing.T) {
	source := []byte(`{"model":"test-synth","instructions":"fixed","input":[{"role":"user","content":"ask","prompt_cache_breakpoint":{"ttl":"12h"}}]}`)
	responses, _, refusal := gatewayTranslateResponses(source)
	if refusal != nil {
		t.Fatal(refusal)
	}
	messages, _, refusal := gatewayTranslateMessages([]byte(testGatewayMessagesBody(`[{"role":"user","content":"ask"}]`,
		`"system":[{"type":"text","text":"fixed","cache_control":{"type":"ephemeral","ttl":"1h"}}]`)))
	if refusal != nil {
		t.Fatal(refusal)
	}
	for _, test := range []struct {
		api      InferApiForm
		request  *InferRequest
		personal bool
		want     string
	}{
		{api: InferApiResponses, request: responses, want: `"prompt_cache_breakpoint":{"ttl":"30m"}`},
		{api: InferApiResponses, request: responses, personal: true, want: `"prompt_cache_breakpoint":{"ttl":"12h"}`},
		{api: InferApiMessages, request: messages, want: `"cache_control":{"type":"ephemeral","ttl":"1h"}`},
		{api: InferApiMessages, request: messages, personal: true, want: `"cache_control":{"type":"ephemeral","ttl":"1h"}`},
	} {
		form := &InferCacheForm{Api: test.api, Settings: DefaultInferCacheFormSettings(), PersonalAccount: test.personal}
		body := testCacheFormBody(t, form, testCacheFormArgs(test.request))
		if strings.Count(body, test.want) != 1 || strings.Contains(body, "12h") != strings.Contains(test.want, "12h") {
			t.Errorf("%s, personal %t: %s", test.api, test.personal, body)
		}
	}
}

// Claude Code marks the text inside its latest tool result, as its recorded
// second turn does. That marker reaches a Messages upstream where it was, and a
// Responses upstream on the result's one item. Without it, every later call
// reads no more than the system text from the cache.
func TestGatewayCacheFormToolResultMarkers(t *testing.T) {
	const marker = `"cache_control":{"type":"ephemeral"}`
	for _, test := range []struct {
		name, result, messages string
		messagesCount          int
	}{
		{name: "inside the result", result: `"content":[{"type":"text","text":"first"},{"type":"text","text":"notes",` + marker + `}]`, messagesCount: 1,
			messages: `{"content":[{"text":"first","type":"text"},{` + marker + `,"text":"notes","type":"text"}],"tool_use_id":"load","type":"tool_result"}`},
		{name: "on the result", result: `"content":[{"type":"text","text":"notes"}],` + marker, messagesCount: 1,
			messages: `{` + marker + `,"content":[{"text":"notes","type":"text"}],"tool_use_id":"load","type":"tool_result"}`},
		{name: "on both", result: `"content":[{"type":"text","text":"notes",` + marker + `}],` + marker, messagesCount: 2,
			messages: `{` + marker + `,"content":[{` + marker + `,"text":"notes","type":"text"}],"tool_use_id":"load","type":"tool_result"}`},
	} {
		request, _, refusal := gatewayTranslateMessages([]byte(testGatewayMessagesBody(
			`[{"role":"user","content":"ask"},{"role":"assistant","content":[{"type":"tool_use","name":"read","id":"load","input":{}}]},` +
				`{"role":"user","content":[{"type":"tool_result","tool_use_id":"load",` + test.result + `}]}]`)))
		if refusal != nil {
			t.Fatalf("%s: %v", test.name, refusal)
		}
		args := testCacheFormArgs(request)
		form := &InferCacheForm{Api: InferApiMessages, Settings: DefaultInferCacheFormSettings()}
		if body := testCacheFormBody(t, form, args); strings.Count(body, marker) != test.messagesCount || !strings.Contains(body, test.messages) {
			t.Fatalf("%s on Messages: %s", test.name, body)
		}
		form.Api = InferApiResponses
		if body := testCacheFormBody(t, form, args); strings.Count(body, inferCacheBreakpointMember) != 1 || strings.Contains(body, "cache_control") ||
			!strings.Contains(body, `"`+inferCacheBreakpointMember+`":{"ttl":"30m"},"type":"function_call_output"`) {
			t.Fatalf("%s on Responses: %s", test.name, body)
		}
		form.Api = InferApiChatCompletions
		args.Call.Entry.Remote.Cache.Mode = InferCacheModeAutomatic
		if body := testCacheFormBody(t, form, args); strings.Contains(body, "cache_control") || strings.Contains(body, inferCacheBreakpointMember) {
			t.Fatalf("%s on an automatic cache: %s", test.name, body)
		}
	}
}
