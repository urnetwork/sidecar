//go:build sidecar_testhooks

package computetest

// One provider serving Chat Completions, Responses and Messages, each on its own path (provider_forms.go), held to the
// device's half for it: the bytes this build's writers send, the answer's text, tool calls and usage read back, and
// each model's cache its own.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFakeProviderSpeaksEachApi(t *testing.T) {
	apis := []sidecar.InferApiForm{sidecar.InferApiChatCompletions, sidecar.InferApiResponses, sidecar.InferApiMessages}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	signer := NewFakeBtauthSigner("forms", "k_p")
	models, spoken, caches := []*FakeInferenceModel{}, map[string]sidecar.InferApiForm{}, map[sidecar.InferApiForm]*FakePrefixCache{}
	for _, api := range apis {
		settings := DefaultFakePrefixCacheSettings(FakePrefixCacheForm(api))
		settings.Explicit = api != sidecar.InferApiChatCompletions
		cache, err := NewFakePrefixCache(settings, clock)
		if err != nil {
			t.Fatal(err)
		}
		caches[api] = cache
		for _, part := range []string{"one", "two"} {
			id := strings.ReplaceAll(string(api), "_", "-") + "-" + part
			models = append(models, &FakeInferenceModel{ModelId: id, ContextWindow: 131072, MaxOutput: 4096, InputMicroUsdPerMillion: 1000000, OutputMicroUsdPerMillion: 1000000})
			if api != sidecar.InferApiChatCompletions {
				spoken[id] = api
			}
		}
	}
	provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Seed: "forms", Clock: clock, Apis: apis, Models: models,
		Senders: []*FakeBtauthSigner{signer}, Caches: caches})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	provider.SetBalance(signer.Hotkey(), 1_000_000_000_000)
	half, err := sidecar.NewInferFormHalfForTest(&sidecar.InferFormHalfForTestArgs{Provider: "engy", Apis: spoken, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("a synthetic system prompt. ", 400)
	for _, model := range models {
		call := &sidecar.InferCall{Effort: sidecar.InferEffortOff, Name: "engy-" + model.ModelId + "-off",
			Entry: &sidecar.InferCatalogEntry{Provider: "engy", Model: model.ModelId, MaxOutput: 4096, Remote: &sidecar.InferRemoteModel{
				InputNanoUsdPerMillion: 1000, Cache: &sidecar.InferRemoteCache{Mode: sidecar.InferCacheModeAutomatic}}}}
		api, marked := spoken[model.ModelId]
		if marked {
			call.Entry.Remote.Cache.Mode = sidecar.InferCacheModeMarked
		} else {
			api = sidecar.InferApiChatCompletions
		}
		for turn := range 2 {
			provider.Script(&FakeInferenceTurn{Match: fmt.Sprintf("question %d", turn), Deltas: []string{"two ", "parts"},
				ToolCalls: []*ScriptedToolCall{{Id: "call-a", Name: "read", Arguments: `{"path":"a"}`}, {Name: "read", Arguments: `{"path":"b"}`}},
				Usage:     &FakeInferenceUsage{OutputTokens: 9, ReasoningTokens: 2}, ReceiptNone: true})
			call.Request = &sidecar.InferRequest{Model: call.Name, Tools: []*sidecar.InferTool{{Name: "read", Description: "reads a file"}},
				Messages: []*sidecar.InferMessage{
					{Role: sidecar.InferRoleSystem, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: head}}},
					{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: fmt.Sprintf("question %d", turn)}}},
				}}
			request, err := half.BuildRequest(&sidecar.InferProviderRequestArgs{Call: call, ProviderModelId: model.ModelId, EffortParameter: "none",
				CallerValue: []byte("synthetic-caller"), CacheSaltLine: "[ur:" + strings.Repeat("d", 64) + "]"})
			if err != nil {
				t.Fatalf("%s: %v", model.ModelId, err)
			}
			if path, err := FakeInferenceApiPath(api); err != nil || request.Path != path {
				t.Fatalf("%s is called on %s, %v", model.ModelId, request.Path, err)
			}
			response, body, _ := (&testProviderWorld{provider: provider, clock: clock, signer: signer}).send(t, &testProviderRequest{target: request.Path, body: request.Body})
			if response.StatusCode != http.StatusOK {
				t.Fatalf("%s answered %d %s", model.ModelId, response.StatusCode, body)
			}
			events := []*sidecar.InferEvent{}
			end, err := half.ReadStream(context.Background(), &sidecar.InferProviderAnswer{StatusCode: response.StatusCode, Header: response.Header,
				Body: strings.NewReader(string(body))}, func(event *sidecar.InferEvent) { events = append(events, event) })
			if err != nil || !end.Complete || end.ServedModelId != model.ModelId || end.Usage == nil {
				t.Fatalf("%s's stream ended %+v, %v", model.ModelId, end, err)
			}
			text, calls := "", []string{}
			for _, event := range events {
				switch event.Kind {
				case sidecar.InferEventText:
					text += event.Text
				case sidecar.InferEventToolCallEnd:
					calls = append(calls, event.ToolCall.Id+" "+event.ToolCall.Name+" "+event.ToolCall.Arguments)
				}
			}
			served := provider.Calls()[len(provider.Calls())-1]
			if text != "two parts" || !slices.Equal(calls, []string{`call-a read {"path":"a"}`, "call_" + served.RequestId + `_2 read {"path":"b"}`}) {
				t.Fatalf("%s answered %q and called %q", model.ModelId, text, calls)
			}
			// the device reads the counts the provider's cache kept, on every API: all the input, its reads and its writes
			if end.Usage.InputTokens != served.Usage.InputTokens || end.Usage.CachedTokens != served.Usage.CachedInputTokens ||
				end.Usage.OutputTokens != 9 || (marked && end.Usage.CacheWriteTokens != served.Usage.CacheWriteTokens) ||
				served.Api != api || served.User != fmt.Sprintf("%x", "synthetic-caller") || served.MaxTokens != 4096 {
				t.Fatalf("%s's usage %+v, the provider's %+v on %s for %q", model.ModelId, end.Usage, served.Usage, served.Api, served.User)
			}
			// a model's first call finds nothing another model of the same API wrote; its second reads the head
			if warm := 0 < served.Usage.CachedInputTokens; warm != (turn == 1) {
				t.Fatalf("%s's call %d read %d tokens", model.ModelId, turn, served.Usage.CachedInputTokens)
			}
			if !json.Valid(served.Body) {
				t.Fatal("the provider kept a body that is not JSON")
			}
		}
	}
	if provider.Remaining() != 0 || len(provider.Refusals()) != 0 {
		t.Fatalf("%d turns left, refusals %v", provider.Remaining(), provider.Refusals())
	}
	// neither new API answers a call that asks for no stream
	_, body, _ := (&testProviderWorld{provider: provider, clock: clock, signer: signer}).send(t, &testProviderRequest{target: "/v1/messages",
		body: []byte(`{"model":"messages-one","max_tokens":8,"system":[],"messages":[{"role":"user","content":"hi"}]}`)})
	if testProviderError(body) == "" {
		t.Fatalf("an answer with no stream: %s", body)
	}
}

// The stand-in's receipt on Messages carries the API's own usage, so a write's lifetimes reach both of its readers
// apart, and it holds for its own body and key alone.
func TestFakeProviderFormReceiptKeepsLifetimesApart(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	signer := NewFakeBtauthSigner("form-receipt", "k_p")
	settings := DefaultFakePrefixCacheSettings(FakePrefixCacheMessages)
	settings.Explicit = true
	cache, err := NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Seed: "form-receipt", Clock: clock,
		Apis:    []sidecar.InferApiForm{sidecar.InferApiMessages},
		Models:  []*FakeInferenceModel{{ModelId: "marked", ContextWindow: 131072, MaxOutput: 4096, InputMicroUsdPerMillion: 1000000, OutputMicroUsdPerMillion: 1000000}},
		Senders: []*FakeBtauthSigner{signer}, Caches: map[sidecar.InferApiForm]*FakePrefixCache{sidecar.InferApiMessages: cache},
		Respond: func(call *FakeInferenceCall) *FakeInferenceTurn {
			return &FakeInferenceTurn{Deltas: []string{call.DeclaredModel}, Usage: &FakeInferenceUsage{OutputTokens: 3}}
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	provider.SetBalance(signer.Hotkey(), 1_000_000_000_000)
	half, err := sidecar.NewInferFormHalfForTest(&sidecar.InferFormHalfForTestArgs{Provider: "engy",
		Apis: map[string]sidecar.InferApiForm{"marked": sidecar.InferApiMessages}, ReceiptKey: provider.ReceiptKey(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	// a head marked for an hour before a message marked at the default five minutes
	body := []byte(fmt.Sprintf(`{"model":"marked","max_tokens":16,"stream":true,"system":[{"type":"text","text":%q,"cache_control":{"type":"ephemeral","ttl":"1h"}}],`+
		`"messages":[{"role":"user","content":[{"type":"text","text":%q,"cache_control":{"type":"ephemeral"}}]}]}`,
		strings.Repeat("a synthetic head. ", 600), strings.Repeat("a synthetic question. ", 300)))
	response, answer, _ := (&testProviderWorld{provider: provider, clock: clock, signer: signer}).send(t, &testProviderRequest{target: "/v1/messages", body: body})
	end, err := half.ReadStream(context.Background(), &sidecar.InferProviderAnswer{StatusCode: response.StatusCode, Header: response.Header,
		Body: strings.NewReader(string(answer))}, func(*sidecar.InferEvent) {})
	if err != nil || !end.Complete || len(end.Receipt) == 0 {
		t.Fatalf("the answer ended %+v, %v", end, err)
	}
	served := provider.Calls()[0].Usage
	receipt, counts, err := sidecar.InferFormReceiptReadForTest(end.Receipt, provider.ReceiptKey(), FakeBtauthBodySha256(body))
	if err != nil || receipt.Model != "marked" || served.CacheLongWriteTokens == 0 || served.CacheWriteTokens == 0 ||
		counts.CacheWriteTokens != served.CacheWriteTokens+served.CacheLongWriteTokens || counts.CacheWriteLongTokens != served.CacheLongWriteTokens ||
		counts.InputTokens != served.InputTokens || counts.OutputTokens != 3 || *counts != *end.Usage {
		t.Fatalf("the receipt counts %+v, the stream %+v, the provider %+v, %v", counts, end.Usage, served, err)
	}
	args := &sidecar.InferProviderReceiptArgs{Receipt: end.Receipt, BodyHash: FakeBtauthBodySha256(body), Model: &sidecar.ComputePolicyDirectModel{Model: "marked", ProviderModelId: "marked"}}
	if vouched, err := half.CheckReceipt(args); err != nil || vouched.ServedModelId != "marked" || *vouched.Usage != *counts {
		t.Fatalf("the device's half read %+v, %v", vouched, err)
	}
	other := NewFakeBtauthSigner("form-receipt", "another key").PublicKey()
	if _, _, err := sidecar.InferFormReceiptReadForTest(end.Receipt, other, FakeBtauthBodySha256(body)); err == nil {
		t.Fatal("a receipt under another key was read")
	}
	if _, _, err := sidecar.InferFormReceiptReadForTest(end.Receipt, provider.ReceiptKey(), FakeBtauthBodySha256([]byte("another body"))); err == nil {
		t.Fatal("a receipt of another body was read")
	}
	args.BodyHash = FakeBtauthBodySha256([]byte("another body"))
	if _, err := half.CheckReceipt(args); err == nil {
		t.Fatal("the device's half took a receipt of another body")
	}
}
