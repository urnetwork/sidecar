package computetest

// The fake prompt cache's tests (INTEGRATION-SECOND-PASS.md §4's CACHE row): an automatic cache reads the longest prefix
// a request shares byte for byte, in steps and over a minimum, so a moved key or a changed salt reads nothing past it;
// an explicit cache reads only at markers and within their lookback; entries expire, renew, evict and keep to their
// instance or account; Responses' instructions bill uncached; each form reports usage as its API does; and the fake
// provider takes a call's input from its cache and keeps the bytes it was sent.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A Chat Completions body: a system message holding salt and a long head, the tools, then messages, each as written.
func testCacheChatBody(salt string, tools []string, messages ...string) []byte {
	head := strings.Repeat("the head that every call of the run shares. ", 200)
	builder := strings.Builder{}
	builder.WriteString(`{"model":"fake-glm-5","messages":[{"role":"system","content":"` + salt + `\n` + head + `"}`)
	for _, message := range messages {
		builder.WriteString("," + message)
	}
	builder.WriteString(`],"tools":[` + strings.Join(tools, ",") + `],"stream":false,"user":"` + salt + `"}`)
	return []byte(builder.String())
}

// A Chat Completions cache with OpenAI's defaults.
func newTestChatCache(t *testing.T, clock *sidecartest.FakeClock) *FakePrefixCache {
	t.Helper()
	cache, err := NewFakePrefixCache(DefaultFakePrefixCacheSettings(FakePrefixCacheChatCompletions), clock)
	if err != nil {
		t.Fatal(err)
	}
	return cache
}

// Each request starting with the last one's bytes reads them, in 128-token steps and from 1,024 tokens on; a tool
// schema with its keys in another order reads nothing past the system text, and another salt reads nothing at all.
func TestFakePrefixCacheAutomaticReadsSharedBytes(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cache := newTestChatCache(t, clock)
	key := FakePrefixCacheKey{Account: "k_p"}
	tool := `{"type":"function","function":{"name":"read","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}}`
	moved := `{"type":"function","function":{"parameters":{"properties":{"path":{"type":"string"}},"type":"object"},"name":"read"}}`
	user := `{"role":"user","content":"` + strings.Repeat("fix the failing test. ", 40) + `"}`
	answer := `{"role":"assistant","content":"` + strings.Repeat("reading the test. ", 30) + `"}`
	first, err := cache.Observe(key, testCacheChatBody("[ur:aa]", []string{tool}, user))
	if err != nil {
		t.Fatal(err)
	}
	if first.ReadTokenCount != 0 || first.InputTokenCount < 1024 || first.WriteTokenCount != first.InputTokenCount {
		t.Fatalf("a cold call read %d and wrote %d of %d", first.ReadTokenCount, first.WriteTokenCount, first.InputTokenCount)
	}
	second, err := cache.Observe(key, testCacheChatBody("[ur:aa]", []string{tool}, user, answer, `{"role":"user","content":"go on"}`))
	if err != nil {
		t.Fatal(err)
	}
	// everything the first call sent but its last few bytes, in 128-token steps
	if second.ReadTokenCount%128 != 0 || second.ReadTokenCount < first.InputTokenCount-128 || first.InputTokenCount < second.ReadTokenCount {
		t.Fatalf("the next call read %d of the first's %d", second.ReadTokenCount, first.InputTokenCount)
	}
	// the same schema, its keys in another order: the system text is read, the tools and the rest are not
	third, err := cache.Observe(key, testCacheChatBody("[ur:aa]", []string{moved}, user))
	if err != nil {
		t.Fatal(err)
	}
	records := cache.Records()
	systemTokens := int64(strings.Index(string(records[0].Prefix), `{"type":"function"`) / 4)
	if third.ReadTokenCount == 0 || systemTokens+8 < third.ReadTokenCount || third.ReadTokenCount < systemTokens-128 {
		t.Fatalf("a moved key read %d, the system text holding %d", third.ReadTokenCount, systemTokens)
	}
	// another run's salt: nothing shared, nothing read
	other, err := cache.Observe(key, testCacheChatBody("[ur:bb]", []string{tool}, user))
	if err != nil {
		t.Fatal(err)
	}
	if other.ReadTokenCount != 0 {
		t.Fatalf("another salt read %d", other.ReadTokenCount)
	}
	if len(records) != 3 || string(records[0].Body) != string(testCacheChatBody("[ur:aa]", []string{tool}, user)) {
		t.Fatal("the cache kept other bytes than were sent")
	}
	// h: reads over all input, token-weighted, over every request
	read, input := int64(0), int64(0)
	for _, record := range cache.Records() {
		read, input = read+record.Usage.ReadTokenCount, input+record.Usage.InputTokenCount
	}
	if rate := cache.HitRate(); read == 0 || rate != float64(read)/float64(input) {
		t.Fatalf("hit rate %f, %d of %d", rate, read, input)
	}
	// a prefix under the minimum is neither read nor written
	small, err := cache.Observe(key, []byte(`{"messages":[{"role":"system","content":"[ur:aa] short"}]}`))
	if err != nil || small.ReadTokenCount != 0 || small.WriteTokenCount != 0 {
		t.Fatalf("a short prefix: %+v %v", small, err)
	}
}

// An entry lives its lifetime from its write, a read renews it where the provider's does, a scope past its bound drops
// its least recently used entry, and a test evicts a scope's entries as load does.
func TestFakePrefixCacheLifetimeAndEviction(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := DefaultFakePrefixCacheSettings(FakePrefixCacheChatCompletions)
	settings.EntryMaxCount = 2
	cache, err := NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	key := FakePrefixCacheKey{Account: "k_p"}
	body := func(salt string) []byte { return testCacheChatBody(salt, nil) }
	observe := func(salt string) int64 {
		usage, err := cache.Observe(key, body(salt))
		if err != nil {
			t.Fatal(err)
		}
		return usage.ReadTokenCount
	}
	observe("[ur:aa]")
	clock.Advance(4 * time.Minute)
	if observe("[ur:aa]") == 0 {
		t.Fatal("a warm entry was not read")
	}
	// automatic entries renew on the write the read made: 4 more minutes is within 5 of it
	clock.Advance(4 * time.Minute)
	if observe("[ur:aa]") == 0 {
		t.Fatal("a renewed entry was not read")
	}
	clock.Advance(6 * time.Minute)
	if observe("[ur:aa]") != 0 {
		t.Fatal("an expired entry was read")
	}
	// two more entries: the least recently used goes
	clock.Advance(time.Second)
	observe("[ur:bb]")
	clock.Advance(time.Second)
	observe("[ur:cc]")
	if observe("[ur:aa]") != 0 {
		t.Fatal("an entry past the bound was read")
	}
	cache.Evict(key)
	if observe("[ur:cc]") != 0 {
		t.Fatal("an evicted entry was read")
	}
}

// Per instance, a call on another instance reads nothing; per account, any instance of the account reads it; a routing
// key splits entries only where the provider keys by it.
func TestFakePrefixCacheScopes(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	body := testCacheChatBody("[ur:aa]", nil)
	keyed := func(routingKey string) []byte {
		return []byte(strings.Replace(string(body), `"stream":false`, `"stream":false,"prompt_cache_key":"`+routingKey+`"`, 1))
	}
	for _, scope := range []FakePrefixCacheScope{FakePrefixCacheScopeInstance, FakePrefixCacheScopeAccount} {
		settings := DefaultFakePrefixCacheSettings(FakePrefixCacheChatCompletions)
		settings.Scope = scope
		cache, err := NewFakePrefixCache(settings, clock)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cache.Observe(FakePrefixCacheKey{Instance: "a", Account: "k_p"}, body); err != nil {
			t.Fatal(err)
		}
		usage, err := cache.Observe(FakePrefixCacheKey{Instance: "b", Account: "k_p"}, body)
		if err != nil {
			t.Fatal(err)
		}
		if read := 0 < usage.ReadTokenCount; read != (scope == FakePrefixCacheScopeAccount) {
			t.Fatalf("scope %s: another instance read %d", scope, usage.ReadTokenCount)
		}
	}
	for _, scoped := range []bool{false, true} {
		settings := DefaultFakePrefixCacheSettings(FakePrefixCacheChatCompletions)
		settings.RoutingKeyScoped = scoped
		cache, err := NewFakePrefixCache(settings, clock)
		if err != nil {
			t.Fatal(err)
		}
		key := FakePrefixCacheKey{Account: "k_p"}
		if _, err := cache.Observe(key, keyed("one")); err != nil {
			t.Fatal(err)
		}
		usage, err := cache.Observe(key, keyed("two"))
		if err != nil {
			t.Fatal(err)
		}
		if read := 0 < usage.ReadTokenCount; read == scoped {
			t.Fatalf("routing keys scoped %t: another key read %d", scoped, usage.ReadTokenCount)
		}
	}
}

// A Messages body: tools, a system block, then one user message's blocks, a marker (and its lifetime) where marks says.
func testCacheMessagesBody(blockCount int, marks map[int]string) []byte {
	block := func(index int, text string) string {
		marker := ""
		if ttl, marked := marks[index]; marked {
			marker = `,"cache_control":{"type":"ephemeral"`
			if ttl != "" {
				marker += `,"ttl":"` + ttl + `"`
			}
			marker += `}`
		}
		return `{"type":"text","text":"` + text + `"` + marker + `}`
	}
	system := block(0, "[ur:aa]\\n"+strings.Repeat("the head. ", 500))
	blocks := []string{}
	for i := range blockCount {
		blocks = append(blocks, block(i+1, fmt.Sprintf("turn %d: %s", i, strings.Repeat("words ", 30))))
	}
	return []byte(`{"model":"m","system":[` + system + `],"messages":[{"role":"user","content":[` + strings.Join(blocks, ",") + `]}]}`)
}

// Explicit entries sit only at markers: a marker past the 20-block lookback reads nothing of an earlier entry, a second
// marker at the earlier tail reads it, the three input fields sum to all the input, and the long lifetime is written
// and counted apart.
func TestFakePrefixCacheExplicitMarkersAndLookback(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := DefaultFakePrefixCacheSettings(FakePrefixCacheMessages)
	cache, err := NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	key := FakePrefixCacheKey{Account: "k_p"}
	// no marker, nothing written
	usage, err := cache.Observe(key, testCacheMessagesBody(5, nil))
	if err != nil || usage.WriteTokenCount != 0 || usage.ReadTokenCount != 0 {
		t.Fatalf("an unmarked call: %+v %v", usage, err)
	}
	// a marker at the fifth block's end writes the prefix through it
	first, err := cache.Observe(key, testCacheMessagesBody(5, map[int]string{5: ""}))
	if err != nil || first.WriteTokenCount == 0 || first.ReadTokenCount != 0 {
		t.Fatalf("a marked call: %+v %v", first, err)
	}
	// 25 more blocks marked only at the new tail: past the lookback, nothing read
	far, err := cache.Observe(key, testCacheMessagesBody(30, map[int]string{30: ""}))
	if err != nil || far.ReadTokenCount != 0 {
		t.Fatalf("a marker past the lookback read %+v %v", far, err)
	}
	// marking the earlier tail too reads it, and writes from it to the new tail at the long lifetime
	near, err := cache.Observe(key, testCacheMessagesBody(26, map[int]string{5: "", 26: "1h"}))
	if err != nil || near.ReadTokenCount != first.WriteTokenCount || near.LongWriteTokenCount == 0 {
		t.Fatalf("a second marker at the earlier tail: %+v %v, the earlier write %d", near, err, first.WriteTokenCount)
	}
	if near.FreshTokenCount() < 0 || near.ReadTokenCount+near.WriteTokenCount+near.LongWriteTokenCount+near.FreshTokenCount() != near.InputTokenCount {
		t.Fatalf("the input fields do not sum: %+v", near)
	}
	encoded, err := FakePrefixCacheUsageJson(FakePrefixCacheMessages, near, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	reported := &fakePrefixCacheMessagesUsage{}
	if err := json.Unmarshal(encoded, reported); err != nil {
		t.Fatal(err)
	}
	if reported.InputTokens+reported.CacheReadInputTokens+reported.CacheCreationInputTokens != near.InputTokenCount ||
		reported.CacheCreation.Ephemeral1hInputTokens != near.LongWriteTokenCount || reported.CacheReadInputTokens != near.ReadTokenCount {
		t.Fatalf("Messages' usage %s for %+v", encoded, near)
	}
	// the long entry outlives the short one, its marker's own bytes no part of what it keeps
	clock.Advance(30 * time.Minute)
	late, err := cache.Observe(key, testCacheMessagesBody(26, map[int]string{26: ""}))
	if err != nil || late.ReadTokenCount == 0 {
		t.Fatalf("the hour's entry after 30 minutes: %+v %v", late, err)
	}
	// what the provider's template adds is plain input, past what the markers read and wrote
	settings.OpeningTokenCount = 3
	opening, err := NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	if usage, err := opening.Observe(key, testCacheMessagesBody(5, map[int]string{5: ""})); err != nil || usage.FreshTokenCount() != 3 ||
		usage.WriteTokenCount != first.WriteTokenCount || usage.InputTokenCount != first.InputTokenCount+3 {
		t.Fatalf("a call with 3 tokens past its marker: %+v %v, and %+v without", usage, err, first)
	}
	// more markers than the provider takes are refused
	if _, err := cache.Observe(key, testCacheMessagesBody(6, map[int]string{1: "", 2: "", 3: "", 4: "", 5: ""})); err == nil {
		t.Fatal("five markers were taken")
	}
}

// Responses: instructions billed uncached sit outside the prefix, so two calls with other instructions read the same
// input items; the usage reports cached and written tokens; Chat Completions' reports its cached tokens.
func TestFakePrefixCacheResponsesInstructionsAndUsage(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := DefaultFakePrefixCacheSettings(FakePrefixCacheResponses)
	settings.InstructionsUncached = true
	cache, err := NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	head := `{"role":"developer","content":"[ur:aa]\n` + strings.Repeat("the head. ", 600) + `"}`
	body := func(instructions string) []byte {
		return []byte(`{"model":"m","instructions":"` + instructions + `","input":[` + head + `,{"role":"user","content":"hello"}]}`)
	}
	key := FakePrefixCacheKey{Account: "k_p"}
	if _, err := cache.Observe(key, body("one")); err != nil {
		t.Fatal(err)
	}
	usage, err := cache.Observe(key, body("another set of instructions"))
	if err != nil {
		t.Fatal(err)
	}
	if usage.ReadTokenCount == 0 || usage.UncachedInstructionTokenCount == 0 ||
		usage.InputTokenCount != usage.ReadTokenCount+usage.WriteTokenCount+usage.FreshTokenCount() {
		t.Fatalf("instructions billed uncached: %+v", usage)
	}
	// where they are billed as other input, they lead it in the prefix: the same ones are read, others move all after them
	settings.InstructionsUncached = false
	older, err := NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	for i, instructions := range []string{"one", "one", "another set of instructions"} {
		read, err := older.Observe(key, body(instructions))
		if err != nil {
			t.Fatal(err)
		}
		if read.UncachedInstructionTokenCount != 0 || (0 < read.ReadTokenCount) != (i == 1) {
			t.Fatalf("call %d with instructions in its prefix: %+v", i+1, read)
		}
	}
	encoded, err := FakePrefixCacheUsageJson(FakePrefixCacheResponses, usage, 7, 3)
	if err != nil {
		t.Fatal(err)
	}
	reported := &fakePrefixCacheResponsesUsage{}
	if err := json.Unmarshal(encoded, reported); err != nil || reported.InputTokens != usage.InputTokenCount ||
		reported.InputTokensDetails.CachedTokens != usage.ReadTokenCount || reported.OutputTokensDetails.ReasoningTokens != 3 {
		t.Fatalf("Responses' usage %s for %+v (%v)", encoded, usage, err)
	}
	encoded, err = FakePrefixCacheUsageJson(FakePrefixCacheChatCompletions, usage, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	chat := &fakePrefixCacheChatUsage{}
	if err := json.Unmarshal(encoded, chat); err != nil || chat.PromptTokens != usage.InputTokenCount || chat.PromptTokensDetails.CachedTokens != usage.ReadTokenCount {
		t.Fatalf("Chat Completions' usage %s (%v)", encoded, err)
	}
}

// Through the provider: a call's input, reads and writes come from its cache, read from the bytes it was sent, which the
// call keeps; the second call of a run reads the first's prefix and is charged its cached tokens at the cached price.
func TestFakeProviderTakesInputFromItsCache(t *testing.T) {
	world := newTestProviderWorld(t, FakeInferenceProviderEngy)
	cache := newTestChatCache(t, world.clock)
	world.provider.cache = cache
	world.provider.Script(&FakeInferenceTurn{Deltas: []string{"one"}, Usage: &FakeInferenceUsage{OutputTokens: 10}},
		&FakeInferenceTurn{Deltas: []string{"two"}, Usage: &FakeInferenceUsage{OutputTokens: 10}})
	user := `{"role":"user","content":"hello"}`
	bodies := [][]byte{
		[]byte(strings.Replace(string(testCacheChatBody("[ur:aa]", nil, user)), `"model":"fake-glm-5"`, `"model":"fake-glm-5","max_tokens":64`, 1)),
		[]byte(strings.Replace(string(testCacheChatBody("[ur:aa]", nil, user, `{"role":"assistant","content":"one"}`, user)), `"model":"fake-glm-5"`, `"model":"fake-glm-5","max_tokens":64`, 1)),
	}
	for _, body := range bodies {
		response, answer, _ := world.send(t, &testProviderRequest{body: body})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("answered %d %q", response.StatusCode, answer)
		}
	}
	calls := world.provider.Calls()
	if len(calls) != 2 || string(calls[1].Body) != string(bodies[1]) {
		t.Fatal("the provider kept other bytes than were sent")
	}
	if calls[0].Usage.CachedInputTokens != 0 || calls[1].Usage.CachedInputTokens == 0 ||
		calls[1].Usage.InputTokens != uint64(cache.Records()[1].Usage.InputTokenCount) || calls[1].Usage.OutputTokens != 10 {
		t.Fatalf("usage %+v then %+v", calls[0].Usage, calls[1].Usage)
	}
	if calls[1].ChargeMicro >= calls[0].ChargeMicro {
		t.Fatalf("the warm call cost %d, the cold %d", calls[1].ChargeMicro, calls[0].ChargeMicro)
	}
}

// Claude Code marks the text inside its latest tool result: that writes an entry through the result, and the next
// call, which sends the same result with its marker gone, reads it back.
func TestFakePrefixCacheReadsAToolResultsInnerMarker(t *testing.T) {
	cache, err := NewFakePrefixCache(DefaultFakePrefixCacheSettings(FakePrefixCacheMessages), sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	if err != nil {
		t.Fatal(err)
	}
	key := FakePrefixCacheKey{Account: "k_p"}
	notes := strings.Repeat("a synthetic line of the notes. ", 400)
	const marker = `,"cache_control":{"type":"ephemeral"}`
	body := func(inner string, next string) []byte {
		return []byte(`{"model":"fake-frontier","system":[{"type":"text","text":"[ur:0]\nthe head"}],"messages":[{"role":"user","content":[` +
			`{"type":"tool_result","tool_use_id":"load","content":[{"type":"text","text":"` + notes + `"` + inner + `}]}` + next + `]}]}`)
	}
	first, err := cache.Observe(key, body(marker, ""))
	if err != nil {
		t.Fatal(err)
	}
	if first.ReadTokenCount != 0 || first.WriteTokenCount < int64(len(notes)/4) {
		t.Fatalf("the inner marker wrote %+v", first)
	}
	second, err := cache.Observe(key, body("", `,{"type":"text","text":"next","cache_control":{"type":"ephemeral"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if second.ReadTokenCount != first.WriteTokenCount {
		t.Fatalf("the next call read %d tokens of the %d written", second.ReadTokenCount, first.WriteTokenCount)
	}
}

// A marker is no part of what it marks wherever it stands in its block. The device writes a block's members in their
// names' order, so a marker comes before the text, and the next request sends the same block without it.
func TestFakePrefixCacheReadsABlockWhoseMarkerCameFirst(t *testing.T) {
	const marker = `"cache_control":{"type":"ephemeral"}`
	text := `"text":"` + strings.Repeat("a synthetic line of the notes. ", 400) + `","type":"text"`
	for _, marked := range []string{marker + "," + text, text + "," + marker} {
		cache, err := NewFakePrefixCache(DefaultFakePrefixCacheSettings(FakePrefixCacheMessages), sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
		if err != nil {
			t.Fatal(err)
		}
		key := FakePrefixCacheKey{Account: "k_p"}
		body := func(blocks string) []byte {
			return []byte(`{"messages":[{"content":[` + blocks + `],"role":"user"}],"model":"fake-frontier"}`)
		}
		first, err := cache.Observe(key, body("{"+marked+"}"))
		if err != nil {
			t.Fatal(err)
		}
		second, err := cache.Observe(key, body("{"+text+"},{"+marker+`,"text":"next","type":"text"}`))
		if err != nil {
			t.Fatal(err)
		}
		if first.WriteTokenCount == 0 || second.ReadTokenCount != first.WriteTokenCount {
			t.Fatalf("the next call read %d tokens of the %d written by a block sent as {%.40s", second.ReadTokenCount, first.WriteTokenCount, marked)
		}
	}
}

// With DeferredOutsidePrefix, a deferred tool costs nothing until a result refers to it, and the call that loads it reads
// everything before that result; without it the listed definition moves the whole prefix.
func TestFakePrefixCacheDeferredTools(t *testing.T) {
	const first = `{"type":"text","text":"load it"MARK}`
	const loaded = `{"type":"text","text":"load it"},{"type":"tool_result","tool_use_id":"c","content":[{"type":"tool_reference","tool_name":"report"}]MARK}`
	body := func(deferred string, content string) []byte {
		content = strings.Replace(content, "MARK", `,"cache_control":{"type":"ephemeral"}`, 1)
		return []byte(`{"model":"m","tools":[{"name":"read"}` + deferred + `],"system":[{"type":"text","text":"` + strings.Repeat("the head. ", 500) +
			`"}],"messages":[{"role":"user","content":[` + content + `]}]}`)
	}
	const report = `,{"name":"report","defer_loading":true}`
	for _, outside := range []bool{true, false} {
		settings := DefaultFakePrefixCacheSettings(FakePrefixCacheMessages)
		settings.DeferredOutsidePrefix = outside
		cache, err := NewFakePrefixCache(settings, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
		if err != nil {
			t.Fatal(err)
		}
		key := FakePrefixCacheKey{Account: "k_p"}
		wrote, err := cache.Observe(key, body("", first))
		if err != nil || wrote.WriteTokenCount == 0 {
			t.Fatalf("the first call: %+v %v", wrote, err)
		}
		listed, err := cache.Observe(key, body(report, first))
		if err != nil || outside != (listed.InputTokenCount == wrote.InputTokenCount && listed.ReadTokenCount == wrote.WriteTokenCount) {
			t.Fatalf("outside %t, a listed tool: %+v %v", outside, listed, err)
		}
		if !outside {
			continue
		}
		load, err := cache.Observe(key, body(report, loaded))
		if err != nil || load.ReadTokenCount != wrote.WriteTokenCount || load.WriteTokenCount < int64(len(report)-1)/4 {
			t.Fatalf("the load: %+v %v", load, err)
		}
	}
}
