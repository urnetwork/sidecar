//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// GW-M13-01's count_tokens (DESIGN-COMPUTE §8.4): the model's tokenizer where the network gives one for its catalog
// entry, else ceil(bytes / 3.5) of the text a model reads and each image's pixels over 750 at the size it is sent,
// labeled an estimate; a count binds, checks, records and calls nothing.

// A network that gives a tokenizer for every catalog entry, counting every request as count.
type testGatewayTokenizerNetwork struct {
	*testGatewayFrontNetwork
	count int64
	asked []*InferCatalogEntry
}

func (self *testGatewayTokenizerNetwork) GatewayTokenizer(ctx context.Context, entry *InferCatalogEntry) (GatewayTokenizer, bool) {
	self.asked = append(self.asked, entry)
	return testGatewayTokenizer(self.count), true
}

// A tokenizer that counts every request as its value.
type testGatewayTokenizer int64

func (self testGatewayTokenizer) CountTokens(request *InferRequest) (int64, error) {
	return int64(self), nil
}

// Posts a count_tokens request for caller.
func (self *testGatewayFrontWorld) countTokens(caller *GatewayCaller, body string) *httptest.ResponseRecorder {
	self.t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/messages/count_tokens?beta=true", strings.NewReader(body))
	request.Header.Set("Anthropic-Version", "2023-06-01")
	recorder := httptest.NewRecorder()
	self.fronts.serveCountTokens(recorder, request, caller)
	return recorder
}

// The estimate counts the text a model reads over 3.5 bytes a token and an image's pixels over 750, the attribution
// block nothing, since it is never sent, and says it is an estimate; a model the catalog does not hold is estimated
// too; the model's own tokenizer's count is not labeled one; and nothing is bound, checked, recorded or called.
func TestCountTokensEstimateLabeled(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	picture := base64.StdEncoding.EncodeToString(testGatewayPng(t, 100, 75))
	// 14 bytes of system text and 21 of the person's: 35 bytes, 10 tokens; 7,500 pixels, 10 more
	body := testGatewayMessagesBody(`[{"role":"user","content":[{"type":"text","text":"twenty-one bytes long"},`+
		`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"`+picture+`"}}]}]`,
		`"system":[{"type":"text","text":"`+testGatewayAttribution+`"},{"type":"text","text":"fourteen bytes"}]`)
	answer := world.countTokens(world.caller, body)
	if answer.Code != http.StatusOK || answer.Body.String() != `{"input_tokens":20,"ur_estimate":true}` {
		t.Errorf("the estimate: %d %s", answer.Code, answer.Body.String())
	}
	unknown := strings.Replace(body, "chutes-kimi-k3-tee-high", "nobody-unknown-model-high", 1)
	if answer := world.countTokens(world.caller, unknown); answer.Body.String() != `{"input_tokens":20,"ur_estimate":true}` {
		t.Errorf("a model the catalog lacks: %d %s", answer.Code, answer.Body.String())
	}
	begins, _, _ := world.recorder.snapshot()
	if len(world.router.checked) != 0 || len(world.router.inferred()) != 0 || len(begins) != 0 || len(world.binder.unions) != 0 {
		t.Errorf("a count reached the router, the record or the binding")
	}

	tokenizers := &testGatewayTokenizerNetwork{testGatewayFrontNetwork: world.front, count: 4242}
	caller := *world.caller
	caller.Network = tokenizers
	if answer := world.countTokens(&caller, body); answer.Body.String() != `{"input_tokens":4242,"ur_estimate":false}` ||
		len(tokenizers.asked) != 1 || tokenizers.asked[0].Model != "kimi-k3-tee" {
		t.Errorf("the tokenizer's count: %s, asked %v", answer.Body.String(), tokenizers.asked)
	}

	for _, malformed := range []string{`not json`, testGatewayMessagesBody(`[]`)} {
		if refused := world.countTokens(world.caller, malformed); refused.Code != http.StatusBadRequest ||
			!strings.Contains(refused.Body.String(), `"type":"invalid_request_error"`) {
			t.Errorf("%s: %d %s", malformed, refused.Code, refused.Body.String())
		}
	}
}

// What the estimate counts: the system text, each message's text and reasoning, each tool call's name and arguments,
// each tool's name, description and schema, the answer's schema; an image at the size it is sent, so a wide screenshot
// counts its re-encoded pixels; an image whose header does not read counts the most the gateway sends; and settings
// that count bytes as tokens or images as nothing.
func TestCountTokensEstimateCountsWhatAModelReads(t *testing.T) {
	settings := DefaultGatewaySettings()
	request := &InferRequest{
		Model: "chutes-kimi-k3-tee-high",
		Messages: []*InferMessage{
			{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: "1234567"}}},
			{Role: InferRoleAssistant, Reasoning: "1234567", ToolCalls: []*InferToolCall{{Id: "toolu_not_counted", Name: "Bash", Arguments: "123"}}},
		},
		Tools:  []*InferTool{{Name: "Read", Description: "123", Schema: []byte(`{}`)}},
		Schema: []byte(`{"a":1}`),
	}
	// 7 + 7 + 4 + 3 + 4 + 3 + 2 + 7 = 37 bytes, over 3.5: 11 tokens
	if count := gatewayEstimateTokens(settings, request); count != 11 {
		t.Errorf("the text's estimate: %d", count)
	}
	// 3136 by 2 is sent at 1568 by 1: 1,568 pixels, 3 tokens
	wide := &InferRequest{Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartImage, Data: testGatewayPng(t, 3136, 2)}}}}}
	if count := gatewayEstimateTokens(settings, wide); count != 3 {
		t.Errorf("a wide image's estimate: %d", count)
	}
	// a header that does not read counts 1092 by 1092: 1,590 tokens
	unread := &InferRequest{Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartImage, Data: []byte("no image")}}}}}
	if count := gatewayEstimateTokens(settings, unread); count != 1590 {
		t.Errorf("an unread image's estimate: %d", count)
	}
	settings.EstimateBytesPerToken, settings.EstimatePixelsPerToken = 0, 0
	if count := gatewayEstimateTokens(settings, request); count != 37 {
		t.Errorf("bytes as tokens: %d", count)
	}
	if count := gatewayEstimateTokens(settings, wide); count != 0 {
		t.Errorf("images as nothing: %d", count)
	}
}

// The window check counts by the model's tokenizer where the network gives one: past the window, the tokenizer's count
// is the overflow's.
func TestOverflowCountsByTheModelsTokenizer(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	small := testInferRemoteEntry("chutes", "kimi-k3-tee", ComputeLabelAp, InferEffortHigh)
	small.ContextWindow, small.MaxOutput = 1000, 500
	catalog, err := NewInferCatalog([]*InferCatalogEntry{small}, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.router.catalog = catalog
	caller := *world.caller
	caller.Network = &testGatewayTokenizerNetwork{testGatewayFrontNetwork: world.front, count: 5000}
	answer := world.serveMessages(&caller, testGatewayMessagesBody(`[{"role":"user","content":"hi"}]`), nil)
	if answer.Code != http.StatusBadRequest || !strings.Contains(answer.Body.String(), `"message":"prompt is too long: 5000 tokens > 1000 maximum"`) {
		t.Errorf("%d %s", answer.Code, answer.Body.String())
	}
}
