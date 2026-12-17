//go:build !ios_extension && !sidecar_http

package sidecar

// The usage each API's provider reports, read as the router carries it, and the one hit rate h every reader takes
// (DESIGN-SECOND-PASS.md entry 25 §50.5, D-CACHE-1, D-CACHE-24; CACHE-4's usage part).

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
)

// h is cache reads over all input, token-weighted: a write counts as input the cache did not serve, a read past the
// input counts as all of it, no input reads 0, and the meter's percent rounds down, exact at any count.
func TestCacheHitRateIsReadsOverAllInput(t *testing.T) {
	for _, test := range []struct {
		read, input uint64
		rate        float64
		percent     uint64
	}{
		{read: 0, input: 0, rate: 0, percent: 0},
		{read: 940_000, input: 1_210_000, rate: 940_000.0 / 1_210_000, percent: 77},
		{read: 95, input: 100, rate: 0.95, percent: 95},
		{read: 999, input: 1000, rate: 0.999, percent: 99},
		{read: 100, input: 100, rate: 1, percent: 100},
		{read: 120, input: 100, rate: 1, percent: 100},
		{read: math.MaxUint64 - 1, input: math.MaxUint64, rate: 1, percent: 99},
		{read: math.MaxUint64, input: math.MaxUint64, rate: 1, percent: 100},
	} {
		if got := InferCacheHitRate(test.read, test.input); got != test.rate {
			t.Errorf("h of %d over %d: got %v, want %v", test.read, test.input, got, test.rate)
		}
		if got := InferCacheHitPercent(test.read, test.input); got != test.percent {
			t.Errorf("percent of %d over %d: got %d, want %d", test.read, test.input, got, test.percent)
		}
	}
	// a write is input the cache did not serve: 1,000 read and 500 written of 2,000 is 50%, with 500 fresh
	usage := &InferUsage{InputTokens: 2000, CachedTokens: 1000, CacheWriteTokens: 500}
	if usage.CacheHitRate() != 0.5 || usage.FreshInputTokens() != 500 {
		t.Fatalf("h %v, fresh %d", usage.CacheHitRate(), usage.FreshInputTokens())
	}
	// counts past the input leave no fresh input rather than wrapping
	usage = &InferUsage{InputTokens: 100, CachedTokens: 80, CacheWriteTokens: 50}
	if usage.FreshInputTokens() != 0 {
		t.Fatalf("fresh %d", usage.FreshInputTokens())
	}
}

// The chute a Chutes answer names in these tests.
const testCacheUsageChuteId = "chute-cache-0001"

// Reads document into into, failing the test where it does not read.
func testCacheUsageRead(t *testing.T, document string, into any) {
	t.Helper()
	if err := json.Unmarshal([]byte(document), into); err != nil {
		t.Fatal(err)
	}
}

// Each API's usage member, as its provider writes it, reads as all the input with its reads and its writes by
// lifetime: Chat Completions' prompt_tokens with its cached details, in 128-token steps for OpenAI's models before
// GPT-5.6 and Chutes' SGLang models; Responses' input_tokens with cached_tokens and cache_write_tokens within it;
// Messages' three input fields summed, input_tokens counting only what follows the last breakpoint, its writes split
// by lifetime.
func TestCacheUsageReadsEachApiForm(t *testing.T) {
	chat := &InferOpenAiUsage{}
	testCacheUsageRead(t, `{"prompt_tokens":20480,"completion_tokens":512,"total_tokens":20992,`+
		`"prompt_tokens_details":{"cached_tokens":19968},"completion_tokens_details":{"reasoning_tokens":128}}`, chat)
	if got := *chat.Counts(); got != (InferUsage{InputTokens: 20480, OutputTokens: 512, CachedTokens: 19968, ReasoningTokens: 128}) {
		t.Fatalf("Chat Completions: %+v", got)
	}
	if got := chat.Counts(); got.FreshInputTokens() != 512 || InferCacheHitPercent(got.CachedTokens, got.InputTokens) != 97 {
		t.Fatalf("Chat Completions' fresh input %d", got.FreshInputTokens())
	}
	// a provider that reports its writes within the details
	chat = &InferOpenAiUsage{}
	testCacheUsageRead(t, `{"prompt_tokens":4096,"completion_tokens":10,"prompt_tokens_details":{"cached_tokens":1024,"cache_write_tokens":2048}}`, chat)
	if got := *chat.Counts(); got != (InferUsage{InputTokens: 4096, OutputTokens: 10, CachedTokens: 1024, CacheWriteTokens: 2048}) ||
		got.FreshInputTokens() != 1024 {
		t.Fatalf("Chat Completions with writes: %+v", got)
	}

	responses := &InferResponsesUsage{}
	testCacheUsageRead(t, `{"input_tokens":30000,"input_tokens_details":{"cached_tokens":24000,"cache_write_tokens":5000},`+
		`"output_tokens":900,"output_tokens_details":{"reasoning_tokens":300},"total_tokens":30900}`, responses)
	want := InferUsage{InputTokens: 30000, OutputTokens: 900, CachedTokens: 24000, CacheWriteTokens: 5000, ReasoningTokens: 300}
	if got := *responses.Counts(false); got != want || got.FreshInputTokens() != 1000 || got.CacheHitRate() != 0.8 {
		t.Fatalf("Responses: %+v", got)
	}
	// asked for the extended retention, every write is a long one
	want.CacheWriteLongTokens = 5000
	if got := *responses.Counts(true); got != want {
		t.Fatalf("Responses at the extended retention: %+v", got)
	}

	messages := &InferMessagesUsage{}
	testCacheUsageRead(t, `{"input_tokens":50,"cache_creation_input_tokens":3000,"cache_read_input_tokens":40000,`+
		`"cache_creation":{"ephemeral_5m_input_tokens":2000,"ephemeral_1h_input_tokens":1000},"output_tokens":700}`, messages)
	got := *messages.Counts()
	if got != (InferUsage{InputTokens: 43050, OutputTokens: 700, CachedTokens: 40000, CacheWriteTokens: 3000, CacheWriteLongTokens: 1000}) ||
		got.FreshInputTokens() != 50 || InferCacheHitPercent(got.CachedTokens, got.InputTokens) != 92 {
		t.Fatalf("Messages: %+v", got)
	}
	// without the lifetime split every write is a 5-minute one; an hour past all writes is held to them
	messages = &InferMessagesUsage{}
	testCacheUsageRead(t, `{"input_tokens":10,"cache_creation_input_tokens":30,"cache_read_input_tokens":60,"output_tokens":1}`, messages)
	if got := *messages.Counts(); got != (InferUsage{InputTokens: 100, OutputTokens: 1, CachedTokens: 60, CacheWriteTokens: 30}) {
		t.Fatalf("Messages without cache_creation: %+v", got)
	}
	messages = &InferMessagesUsage{}
	testCacheUsageRead(t, `{"input_tokens":10,"cache_creation_input_tokens":30,"cache_read_input_tokens":60,`+
		`"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":90},"output_tokens":1}`, messages)
	if got := messages.Counts(); got.CacheWriteLongTokens != 30 {
		t.Fatalf("an hour past all writes: %+v", got)
	}
	// counts past the type saturate rather than wrap
	messages = &InferMessagesUsage{}
	testCacheUsageRead(t, `{"input_tokens":18446744073709551615,"cache_creation_input_tokens":1,"cache_read_input_tokens":1,"output_tokens":0}`, messages)
	if got := messages.Counts(); got.InputTokens != math.MaxUint64 {
		t.Fatalf("a saturating sum: %+v", got)
	}
}

// Chutes' half reads the usage inside an opened answer as its SGLang engine reports it, reads in 128-token steps, and
// a write it reports beside them.
func TestChutesHalfReadsCacheUsage(t *testing.T) {
	half, err := newInferProviderChutes(DefaultInferProviderOpenAiSettings(), DefaultInferChutesSettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		usage string
		want  InferUsage
	}{
		{usage: `{"prompt_tokens":20537,"completion_tokens":41,"prompt_tokens_details":{"cached_tokens":20480}}`,
			want: InferUsage{InputTokens: 20537, OutputTokens: 41, CachedTokens: 20480}},
		{usage: `{"prompt_tokens":20537,"completion_tokens":41,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":20537}}`,
			want: InferUsage{InputTokens: 20537, OutputTokens: 41, CacheWriteTokens: 20537}},
	} {
		end, err := half.ReadStream(context.Background(), &InferProviderAnswer{
			StatusCode: http.StatusOK,
			Body: strings.NewReader(`{"model":"` + testCacheUsageChuteId + `","choices":[{"index":0,"message":{"role":"assistant",` +
				`"content":"said"},"finish_reason":"stop"}],"usage":` + test.usage + `}`),
			ProviderModelId: testCacheUsageChuteId,
		}, func(event *InferEvent) {})
		if err != nil {
			t.Fatal(err)
		}
		if end.Usage == nil || *end.Usage != test.want {
			t.Fatalf("usage %s read as %+v", test.usage, end.Usage)
		}
	}
}
