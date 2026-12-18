//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// A translated request with system text and tools, and one message after them.
func testGatewayCacheRequest(system string, tool string, prompt string) *InferRequest {
	return &InferRequest{
		Model: "teeone-synth-27b",
		Messages: []*InferMessage{
			{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: system}}},
			{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: prompt}}},
		},
		Tools: []*InferTool{{Name: tool, Description: "reads a file", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
}

// Entry 25 §50.6, D-CACHE-8, CACHE-8: a gateway call keeps its instance by its run handle's run; an unbound call by
// the session its headers name, within the grant's run of unbound calls; else by the hash of its head, its system text
// and tools, which every call of one conversation shares whatever follows it, with the head's estimated tokens for the
// provider's minimum. A call with neither head nor session names nothing to keep.
func TestGatewayCacheAffinityByHandleSessionOrHead(t *testing.T) {
	settings := DefaultGatewaySettings()
	runId, unboundRunId := NewId(), NewId()
	request := testGatewayCacheRequest(strings.Repeat("You are a coding agent. ", 100), "read_file", "first question")

	handled := gatewayCacheAffinity(settings, &GatewayBinding{RunId: runId, Handle: "pid:41@1700000000"}, "session-1", request)
	if handled == nil || handled.RunId != runId || handled.Conversation != "" || handled.HeadTokenCount != 0 {
		t.Fatalf("a run handle's call names %+v, not its run", handled)
	}

	unbound := &GatewayBinding{RunId: unboundRunId}
	session := gatewayCacheAffinity(settings, unbound, "session-1", request)
	if session == nil || session.RunId != unboundRunId || !strings.HasPrefix(session.Conversation, gatewayCacheAffinitySession) ||
		strings.Contains(session.Conversation, "session-1") || session.HeadTokenCount != 0 {
		t.Fatalf("a session's call names %+v", session)
	}
	if again := gatewayCacheAffinity(settings, unbound, "session-1", testGatewayCacheRequest("other", "other", "other")); *again != *session {
		t.Fatal("one session's calls name two affinities")
	}
	if other := gatewayCacheAffinity(settings, unbound, "session-2", request); other.Conversation == session.Conversation {
		t.Fatal("two sessions share an affinity")
	}

	head := gatewayCacheAffinity(settings, unbound, "", request)
	if head == nil || head.RunId != unboundRunId || !strings.HasPrefix(head.Conversation, gatewayCacheAffinityHead) {
		t.Fatalf("a call of neither names %+v", head)
	}
	headByteCount := len(request.Messages[0].Text()) + len("read_file") + len("reads a file") + len(`{"type":"object"}`)
	if wantTokens := int64(math.Ceil(float64(headByteCount) / settings.EstimateBytesPerToken)); head.HeadTokenCount != wantTokens {
		t.Fatalf("the head counts %d tokens, not %d", head.HeadTokenCount, wantTokens)
	}
	later := testGatewayCacheRequest(request.Messages[0].Text(), "read_file", "a later turn")
	later.Messages = append(later.Messages, &InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: "an answer"}}})
	if same := gatewayCacheAffinity(settings, unbound, "", later); *same != *head {
		t.Fatal("a later call of the conversation names another affinity than its head's")
	}
	if changed := gatewayCacheAffinity(settings, unbound, "", testGatewayCacheRequest(request.Messages[0].Text(), "write_file", "first question")); changed.Conversation == head.Conversation {
		t.Fatal("another tool list shares the head's affinity")
	}
	// field boundaries count: moving bytes from the system text into the tool's name makes another head
	if shifted := gatewayCacheAffinity(settings, unbound, "", testGatewayCacheRequest(request.Messages[0].Text()+"read", "_file", "first question")); shifted.Conversation == head.Conversation {
		t.Fatal("two heads of the same bytes in other fields share an affinity")
	}

	bare := &InferRequest{Model: "teeone-synth-27b", Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "hi"}}}}}
	if none := gatewayCacheAffinity(settings, unbound, "", bare); none != nil {
		t.Fatalf("a call with no head and no session names %+v", none)
	}
	if none := gatewayCacheAffinity(settings, &GatewayBinding{}, "session-1", request); none != nil {
		t.Fatalf("a call bound to no run names %+v", none)
	}
}

// §50.6 and §50.10 on an account URnetwork shares: Codex's own prompt_cache_key stays in the gateway, so the router's
// request, which the provider's body is written from, carries no trace of it, and the path sends the run's key instead.
func TestGatewayResponsesFrontTakesNoHarnessCacheKey(t *testing.T) {
	body := []byte(`{"model":"teeone-synth-27b","instructions":"You are Codex.","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}],"prompt_cache_key":"codex-own-session-key-7","stream":true}`)
	request, _, refusal := gatewayTranslateResponses(body)
	if refusal != nil {
		t.Fatalf("the front refused Codex's request: %s", refusal.Message)
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("codex-own-session-key-7")) {
		t.Fatalf("the router's request carries the harness's own key: %s", encoded)
	}
}
