//go:build !ios_extension && !sidecar_http

package sidecar

// The device's cache miss labels (DESIGN-SECOND-PASS.md entry 25 §50.5, D-CACHE-23; CACHE-19's labeler): a request's
// prefix read from its bytes in its API's order, and each call labeled from what it shares with the last against the
// cached tokens served.

import (
	"fmt"
	"strings"
	"testing"
)

// A Chat Completions body as a half writes it: the model and the settings, the system message first, the other
// messages, the tools after them, and the members a cache does not count (the caller value, the output bound, the
// stream), which differ call to call.
func testCacheChatBody(caller string, toolChoice string, system string, tools []string, messages ...string) []byte {
	body := `{"model":"glm-5.2","messages":[{"role":"system","content":"` + system + `"}`
	for i, message := range messages {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		body += `,{"role":"` + role + `","content":"` + message + `"}`
	}
	body += `],"tools":[`
	for i, tool := range tools {
		if 0 < i {
			body += ","
		}
		body += `{"type":"function","function":{"name":"` + tool + `","parameters":{"type":"object"}}}`
	}
	body += `]`
	if toolChoice != "" {
		body += `,"tool_choice":"` + toolChoice + `"`
	}
	return []byte(body + `,"max_tokens":` + itoaForTest(len(caller)) + `,"stream":true,"user":"` + caller + `"}`)
}

// n's decimal digits.
func itoaForTest(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for ; 0 < n; n /= 10 {
		digits = string(rune('0'+n%10)) + digits
	}
	return digits
}

// The prefix of body, failing the test where it does not read.
func testCachePrefix(t *testing.T, body []byte) *InferCachePrefix {
	t.Helper()
	prefix, err := InferCachePrefixOfBody(body)
	if err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return prefix
}

// Each API's body is read in the order its cache reads it, each block's bytes as sent: a request that appends to the
// last shares all of it, whatever the members a cache does not count say; a setting moves the whole prefix; a tool
// moves what follows it, which on Chat Completions is after the system message and on Messages is everything; a
// Messages marker is no part of what it marks; a body that is not a request's JSON does not read.
func TestCachePrefixReadsEachApiInItsOrder(t *testing.T) {
	tools := []string{"read", "write"}
	first := testCachePrefix(t, testCacheChatBody("a1", "", "[ur:00ff] the head", tools, "hello"))
	next := testCachePrefix(t, testCacheChatBody("b22", "", "[ur:00ff] the head", tools, "hello", "hi there", "go on"))
	if shared := next.SharedByteCount(first); shared != first.ByteCount() || first.ByteCount() == 0 || next.ByteCount() <= shared {
		t.Fatalf("an appended request shares %d of the last one's %d bytes", shared, first.ByteCount())
	}
	if first.SharedByteCount(first) != first.ByteCount() || first.SharedByteCount(nil) != 0 {
		t.Fatal("a prefix does not share itself whole")
	}
	// a setting the provider counts moves the whole prefix
	choice := testCachePrefix(t, testCacheChatBody("a1", "required", "[ur:00ff] the head", tools, "hello"))
	if shared := choice.SharedByteCount(first); shared != 0 {
		t.Fatalf("tool_choice kept %d bytes", shared)
	}
	// on Chat Completions the system message comes before the tools: another tool keeps the settings and the system
	tool := testCachePrefix(t, testCacheChatBody("a1", "", "[ur:00ff] the head", []string{"read", "edit"}, "hello"))
	head := tool.SharedByteCount(first)
	if head == 0 || first.ByteCount() <= head || tool.BlockCount() != first.BlockCount() {
		t.Fatalf("another tool kept %d of %d bytes", head, first.ByteCount())
	}
	// a byte of the head moves everything after the settings
	moved := testCachePrefix(t, testCacheChatBody("a1", "", "[ur:00ff] the head!", tools, "hello"))
	if shared := moved.SharedByteCount(first); shared == 0 || head <= shared {
		t.Fatalf("a moved head byte kept %d bytes, the head alone %d", shared, head)
	}

	// Messages: tools, then system blocks, then each message's blocks; a marker moving from block to block moves nothing
	messages := func(toolName string, markLast bool, turns ...string) []byte {
		body := `{"model":"claude","max_tokens":1024,"tools":[{"name":"` + toolName + `","input_schema":{"type":"object"}}],` +
			`"system":[{"type":"text","text":"[ur:00ff] the head","cache_control":{"type":"ephemeral"}}],"messages":[`
		for i, turn := range turns {
			if 0 < i {
				body += ","
			}
			role := "user"
			if i%2 == 1 {
				role = "assistant"
			}
			marker := ""
			if markLast && i == len(turns)-1 {
				marker = `,"cache_control":{"type":"ephemeral"}`
			}
			body += `{"role":"` + role + `","content":[{"type":"text","text":"` + turn + `"` + marker + `}]}`
		}
		return []byte(body + `]}`)
	}
	marked := testCachePrefix(t, messages("read", true, "hello"))
	appended := testCachePrefix(t, messages("read", true, "hello", "hi", "go on"))
	if shared := appended.SharedByteCount(marked); shared != marked.ByteCount() {
		t.Fatalf("a moved Messages marker moved %d of %d bytes", marked.ByteCount()-shared, marked.ByteCount())
	}
	// the settings alone: a body with nothing else
	settingsOnly := testCachePrefix(t, []byte(`{"model":"claude"}`)).ByteCount()
	if shared := testCachePrefix(t, messages("edit", false, "hello")).SharedByteCount(marked); shared != settingsOnly {
		t.Fatalf("on Messages another tool kept %d bytes past the settings' %d", shared, settingsOnly)
	}

	// Responses: tools, then instructions, then input items
	responses := func(instructions string, items ...string) []byte {
		body := `{"model":"gpt","tools":[{"type":"function","name":"read"}],"instructions":"` + instructions + `","input":[`
		for i, item := range items {
			if 0 < i {
				body += ","
			}
			body += `{"role":"user","content":"` + item + `"}`
		}
		return []byte(body + `],"prompt_cache_key":"k","stream":true}`)
	}
	base := testCachePrefix(t, responses("fixed", "one"))
	if shared := testCachePrefix(t, responses("fixed", "one", "two")).SharedByteCount(base); shared != base.ByteCount() {
		t.Fatalf("an appended Responses input shares %d of %d", shared, base.ByteCount())
	}
	if shared := testCachePrefix(t, responses("other", "one")).SharedByteCount(base); shared == 0 || base.ByteCount() <= shared {
		t.Fatalf("other instructions kept %d of %d", shared, base.ByteCount())
	}

	for _, body := range []string{``, `not json`, `[1,2]`, `{"system":"x","messages":[1]}`} {
		if _, err := InferCachePrefixOfBody([]byte(body)); err == nil {
			t.Errorf("%q read as a request", body)
		}
	}
}

// The labeler, call by call: a first call is no miss; a request that keeps the last one whole and is served it, or
// within one reporting step and a 32nd, is no miss; served nothing of it, a provider miss; a moved byte with no break
// noted, an unplanned change; with a break noted, a planned break, the one earliest in the prefix naming it; a moved
// request whose shared part the provider served nothing of, its miss first; a move of a last request under the
// minimum, nothing; and a call no path observed, nothing, the next one comparing with nothing.
func TestCacheMissLabelsEachCause(t *testing.T) {
	settings := DefaultInferCacheMissSettings()
	labeler := NewInferCacheMissLabeler(settings)
	tools := []string{"read", "write"}
	head := "[ur:00ff] " + strings.Repeat("the head is long and fixed. ", 200)
	turn := strings.Repeat("a turn's words. ", 100)
	body := func(system string, toolNames []string, messages ...string) *InferCachePrefix {
		return testCachePrefix(t, testCacheChatBody("caller", "", system, toolNames, messages...))
	}
	observe := func(prefix *InferCachePrefix, breaks []InferCacheBreak, input uint64, cached uint64) *InferCacheMiss {
		return labeler.Observe(prefix, breaks, &InferUsage{InputTokens: input, CachedTokens: cached})
	}
	label := func(miss *InferCacheMiss) string {
		if miss == nil {
			return "none"
		}
		return miss.Text()
	}

	if miss := observe(body(head, tools, turn), nil, 4000, 0); miss != nil {
		t.Fatalf("a first call: %s", label(miss))
	}
	if miss := observe(body(head, tools, turn, turn, turn), nil, 4300, 4000); miss != nil {
		t.Fatalf("served whole: %s", label(miss))
	}
	// the last request's 4,300 tokens, read in 128-token steps: 4,224 is within a step
	if miss := observe(body(head, tools, turn, turn, turn, turn, turn), nil, 4600, 4224); miss != nil {
		t.Fatalf("within a reporting step: %s", label(miss))
	}
	// evicted: the request kept the last one whole and was served nothing
	miss := observe(body(head, tools, turn, turn, turn, turn, turn, turn, turn), nil, 4900, 0)
	if miss == nil || miss.Kind != InferCacheMissProvider || miss.Break != "" || miss.SharedTokens != 4600 ||
		miss.CachedTokens != 0 || miss.MissedTokens != 4600 {
		t.Fatalf("an eviction: %+v", miss)
	}
	// served a quarter of a kept prefix: still the provider's
	if miss := observe(body(head, tools, turn, turn, turn, turn, turn, turn, turn, turn, turn), nil, 5200, 1225); miss == nil ||
		miss.Kind != InferCacheMissProvider || miss.MissedTokens != 4900-1225 {
		t.Fatalf("a partial eviction: %+v", miss)
	}
	// a byte of the head moved, and nothing planned it
	if miss := observe(body(head+"!", tools, turn), nil, 4000, 0); miss == nil || miss.Kind != InferCacheMissUnplannedChange ||
		miss.Break != "" || miss.MissedTokens != 5200 {
		t.Fatalf("an unplanned change: %+v", miss)
	}
	// a compaction: the head kept and served, the conversation replaced by a summary
	observe(body(head, tools, turn, turn, turn), nil, 4300, 0)
	compacted := body(head, tools, "the summary", turn)
	if miss := observe(compacted, []InferCacheBreak{InferCacheBreakCompaction}, 3200, 2900); miss == nil ||
		miss.Kind != InferCacheMissPlannedBreak || miss.Break != InferCacheBreakCompaction || miss.CachedTokens != 2900 ||
		miss.SharedTokens == 0 || 4300 <= miss.SharedTokens {
		t.Fatalf("a compaction: %+v", miss)
	}
	// several breaks: the one earliest in the prefix names it
	if miss := observe(body(head, []string{"read", "write", "edit"}, "the summary", turn),
		[]InferCacheBreak{InferCacheBreakClearing, InferCacheBreakToolLoad, InferCacheBreakCompaction}, 3300, 2800); miss == nil ||
		miss.Kind != InferCacheMissPlannedBreak || miss.Break != InferCacheBreakToolLoad {
		t.Fatalf("a tool load with a compaction and a clearing: %+v", miss)
	}
	if miss := observe(body(head, tools, turn), []InferCacheBreak{InferCacheBreakToolLoad, InferCacheBreakModelChange}, 3000, 200); miss == nil ||
		miss.Kind != InferCacheMissPlannedBreak || miss.Break != InferCacheBreakModelChange || miss.Text() != "planned break (model_change)" {
		t.Fatalf("a model change with a tool load: %+v", miss)
	}
	// a break noted, but the provider served nothing even of the head it kept: its miss comes first
	if miss := observe(body(head, []string{"read"}, turn), []InferCacheBreak{InferCacheBreakToolLoad}, 3000, 0); miss == nil ||
		miss.Kind != InferCacheMissProvider {
		t.Fatalf("a tool load served nothing of its kept head: %+v", miss)
	}
	// a last request under the minimum held nothing to lose
	small := NewInferCacheMissLabeler(settings)
	small.Observe(body("[ur:00ff] short", tools, "hi"), nil, &InferUsage{InputTokens: 900})
	if miss := small.Observe(body("[ur:00ff] other", tools, "hi"), nil, &InferUsage{InputTokens: 900}); miss != nil {
		t.Fatalf("under the minimum: %+v", miss)
	}
	if miss := small.Observe(body("[ur:00ff] other", tools, "hi", "there", "more"), nil, &InferUsage{InputTokens: 1000}); miss != nil {
		t.Fatalf("a kept prefix under the minimum: %+v", miss)
	}
	// a call no path observed labels nothing and leaves nothing to compare with
	if miss := observe(nil, nil, 3000, 0); miss != nil {
		t.Fatalf("an unobserved call: %+v", miss)
	}
	if miss := observe(body(head+"?", tools, turn), nil, 3000, 0); miss != nil {
		t.Fatalf("the call after an unobserved one: %+v", miss)
	}
	// a call with no usage labels nothing and leaves the last request as it was
	observe(body(head, tools, turn), nil, 3000, 3000)
	if labeler.Observe(body(head+"?", tools, turn), nil, nil) != nil {
		t.Fatal("a call with no usage labeled")
	}
	if miss := observe(body(head, tools, turn, turn, turn), nil, 3300, 3000); miss != nil {
		t.Fatalf("the call after one with no usage: %+v", miss)
	}
	for _, label := range []*InferCacheMiss{
		{Kind: InferCacheMissPlannedBreak},
		{Kind: InferCacheMissProvider, Break: InferCacheBreakCompaction},
		{Kind: InferCacheMissProvider, Part: InferCachePartTools},
		{Kind: InferCacheMissPlannedBreak, Break: InferCacheBreakCompaction, Part: InferCachePartMessages},
		{Kind: InferCacheMissUnplannedChange, Part: "footer"},
		{Kind: "slow"},
	} {
		if label.valid() {
			t.Errorf("%+v reads as a label", label)
		}
	}
}

// A marker that moves to the new tail moves nothing of the prefix, wherever it stands in its block: the next request
// holds the last one whole, and its call is no miss (D-CACHE-23, D-CACHE-27).
func TestCachePrefixLeavesAMovedMarkerOut(t *testing.T) {
	text := strings.Repeat("a turn's words. ", 400)
	bodies := map[string]func(marked int, count int, marker func(member string, rest string) string) string{
		"messages": func(marked int, count int, marker func(member string, rest string) string) string {
			messages := []string{}
			for i := range count {
				block := fmt.Sprintf(`"text":%q,"type":"text"`, text)
				if i == marked {
					block = marker(`"cache_control":{"type":"ephemeral"}`, block)
				}
				messages = append(messages, fmt.Sprintf(`{"content":[{%s}],"role":"user"}`, block))
			}
			return fmt.Sprintf(`{"system":[{"text":"[ur:00ff] the head","type":"text"}],"messages":[%s]}`, strings.Join(messages, ","))
		},
		"responses": func(marked int, count int, marker func(member string, rest string) string) string {
			items := []string{}
			for i := range count {
				item := fmt.Sprintf(`"content":%q,"role":"user"`, text)
				if i == marked {
					item = marker(`"prompt_cache_breakpoint":{"ttl":"30m"}`, item)
				}
				items = append(items, "{"+item+"}")
			}
			return fmt.Sprintf(`{"input":[{"content":"[ur:00ff] the head","role":"developer"},%s]}`, strings.Join(items, ","))
		},
	}
	places := map[string]func(member string, rest string) string{
		"first":  func(member string, rest string) string { return member + "," + rest },
		"spaced": func(member string, rest string) string { return " " + member + " , " + rest },
		"last":   func(member string, rest string) string { return rest + "," + member },
		"middle": func(member string, rest string) string {
			before, after, _ := strings.Cut(rest, `","`)
			return before + `",` + member + `,"` + after
		},
	}
	for api, body := range bodies {
		for place, marker := range places {
			last, next := testCachePrefix(t, []byte(body(0, 1, marker))), testCachePrefix(t, []byte(body(2, 3, marker)))
			if shared := next.SharedByteCount(last); shared != last.ByteCount() {
				t.Errorf("%s with the marker %s: %d of %d bytes kept", api, place, shared, last.ByteCount())
			}
			labeler := NewInferCacheMissLabeler(nil)
			labeler.Observe(last, nil, &InferUsage{InputTokens: 2000})
			if miss := labeler.Observe(next, nil, &InferUsage{InputTokens: 6000, CachedTokens: 2000}); miss != nil {
				t.Errorf("%s with the marker %s: %s in %s", api, place, miss.Text(), miss.Part)
			}
		}
	}
}

// An unplanned change names the first part of the prefix that moved, on each API's own order: the same two tools in
// another order move the tools and nothing before them (CACHE-6).
func TestCacheMissNamesTheMovedPart(t *testing.T) {
	head := strings.Repeat("the head is long and fixed. ", 200)
	chat := func(system string, choice string, tools []string, messages ...string) []byte {
		return testCacheChatBody("caller", choice, system, tools, messages...)
	}
	responses := func(system string, tools string, input string) []byte {
		return []byte(`{"model":"gpt","tools":[` + tools + `],"input":[{"type":"message","role":"developer","content":[{"type":"input_text","text":"` +
			system + `"}]},{"type":"message","role":"user","content":[{"type":"input_text","text":"` + input + `"}]}]}`)
	}
	messages := func(system string, tools string, input string) []byte {
		return []byte(`{"model":"claude","tools":[` + tools + `],"system":[{"type":"text","text":"` + system +
			`"}],"messages":[{"role":"user","content":[{"type":"text","text":"` + input + `"}]}]}`)
	}
	const read, write = `{"name":"read"}`, `{"name":"write"}`
	for _, moved := range []struct {
		last, next []byte
		part       InferCachePart
	}{
		{last: chat(head, "", []string{"read", "write"}, "go"), next: chat(head, "", []string{"write", "read"}, "go"), part: InferCachePartTools},
		{last: chat(head, "", []string{"read"}, "go"), next: chat(head+"!", "", []string{"read"}, "go"), part: InferCachePartSystem},
		{last: chat(head, "", []string{"read"}, "go"), next: chat(head, "required", []string{"read"}, "go"), part: InferCachePartSettings},
		{last: chat(head, "", []string{"read"}, "go"), next: chat(head, "", []string{"read"}, "stop"), part: InferCachePartMessages},
		// a last turn dropped: the part it was of
		{last: chat(head, "", []string{"read"}, "go", "done"), next: chat(head, "", []string{"read"}, "go"), part: InferCachePartMessages},
		{last: responses(head, read+","+write, "go"), next: responses(head, write+","+read, "go"), part: InferCachePartTools},
		{last: responses(head, read, "go"), next: responses(head+"!", read, "go"), part: InferCachePartSystem},
		{last: responses(head, read, "go"), next: responses(head, read, "stop"), part: InferCachePartMessages},
		{last: messages(head, read+","+write, "go"), next: messages(head, write+","+read, "go"), part: InferCachePartTools},
		{last: messages(head, read, "go"), next: messages(head+"!", read, "go"), part: InferCachePartSystem},
	} {
		labeler := NewInferCacheMissLabeler(nil)
		labeler.Observe(testCachePrefix(t, moved.last), nil, &InferUsage{InputTokens: 4000})
		miss := labeler.Observe(testCachePrefix(t, moved.next), nil, &InferUsage{InputTokens: 4000, CachedTokens: 512})
		if miss == nil || miss.Kind != InferCacheMissUnplannedChange || miss.Part != moved.part || !miss.valid() || miss.Text() != "unplanned change" {
			t.Errorf("%s after %s: %+v, want the %s", moved.next, moved.last, miss, moved.part)
		}
	}
}

// A Messages tool with defer_loading is read where a result first refers to it, so listing it moves nothing that came
// before, and a changed definition moves what follows its reference alone.
func TestCachePrefixReadsADeferredToolAtItsReference(t *testing.T) {
	const read, load = `{"name":"read"}`, `{"name":"tools_load"}`
	report := func(description string) string {
		return `{"name":"report","defer_loading":true,"description":"` + description + `"}`
	}
	body := func(tools string, messages string) *InferCachePrefix {
		return testCachePrefix(t, []byte(`{"model":"m","tools":[`+tools+`],"system":[{"type":"text","text":"the head"}],"messages":[`+messages+`]}`))
	}
	const asked = `{"role":"user","content":[{"type":"text","text":"report"}]}`
	const referred = asked + `,{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":[{"type":"tool_reference","tool_name":"report"}]}]}`
	first := body(read+","+load, asked)
	if listed := body(read+","+load+","+report("one"), asked); listed.ByteCount() != first.ByteCount() || listed.SharedByteCount(first) != first.ByteCount() {
		t.Fatalf("a deferred tool nothing refers to changed a prefix of %d bytes to %d", first.ByteCount(), listed.ByteCount())
	}
	loaded := body(read+","+load+","+report("one"), referred)
	if shared := loaded.SharedByteCount(first); shared != first.ByteCount() {
		t.Fatalf("the load kept %d of %d bytes", shared, first.ByteCount())
	}
	changed := body(read+","+load+","+report("two"), referred)
	if shared := changed.SharedByteCount(loaded); shared <= first.ByteCount() || loaded.ByteCount() <= shared {
		t.Fatalf("another definition kept %d of %d bytes, %d of them before the load", shared, loaded.ByteCount(), first.ByteCount())
	}
	plain := body(read+","+load+`,{"name":"report"}`, asked)
	if shared := plain.SharedByteCount(first); first.ByteCount() <= shared {
		t.Fatalf("a tool added to the list kept all %d bytes", shared)
	}
}
