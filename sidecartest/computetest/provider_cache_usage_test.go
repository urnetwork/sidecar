package computetest

// FakePrefixCache's usage, in each API's form, reads back through the device's readers to the counts the cache kept
// (DESIGN-SECOND-PASS.md entry 25 §50.5, D-CACHE-24; CACHE-4's usage part): all the input, its reads, its writes by
// lifetime where the form reports them, and the one h over them.

import (
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The fake's usage as each form writes it, read by sidecar's reader of that form.
func TestFakePrefixCacheUsageReadsBackOnTheDevice(t *testing.T) {
	usage := &FakePrefixCacheUsage{InputTokenCount: 10_000, ReadTokenCount: 7_000, WriteTokenCount: 1_500, LongWriteTokenCount: 500}
	read := func(form FakePrefixCacheForm, into any) {
		t.Helper()
		encoded, err := FakePrefixCacheUsageJson(form, usage, 300, 100)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(encoded, into); err != nil {
			t.Fatalf("%s's usage %s: %v", form, encoded, err)
		}
	}
	chat := &sidecar.InferOpenAiUsage{}
	read(FakePrefixCacheChatCompletions, chat)
	// Chat Completions reports no write: the writes stay in the fresh input, as an automatic cache bills them
	if got := *chat.Counts(); got.InputTokens != 10_000 || got.CachedTokens != 7_000 || got.CacheWriteTokens != 0 ||
		got.OutputTokens != 300 || got.FreshInputTokens() != 3_000 || got.CacheHitRate() != 0.7 {
		t.Fatalf("Chat Completions: %+v", got)
	}
	responses := &sidecar.InferResponsesUsage{}
	read(FakePrefixCacheResponses, responses)
	if got := *responses.Counts(false); got.InputTokens != 10_000 || got.CachedTokens != 7_000 || got.CacheWriteTokens != 2_000 ||
		got.FreshInputTokens() != 1_000 || got.CacheHitRate() != 0.7 {
		t.Fatalf("Responses: %+v", got)
	}
	messages := &sidecar.InferMessagesUsage{}
	read(FakePrefixCacheMessages, messages)
	if got := *messages.Counts(); got.InputTokens != 10_000 || got.CachedTokens != 7_000 || got.CacheWriteTokens != 2_000 ||
		got.CacheWriteLongTokens != 500 || got.FreshInputTokens() != 1_000 || got.CacheHitRate() != 0.7 {
		t.Fatalf("Messages: %+v", got)
	}
}
