//go:build !ios_extension && !sidecar_http

// CACHE-10, CACHE-21 and CACHE-22 exercise wire bytes before any transport
// opens. The provider cache tests also read the forms on repeated turns.
package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

// Synthetic direct model and request. The first lifetime costs 1.25 times input.
func testCacheFormArgs(request *InferRequest) *InferProviderRequestArgs {
	remote := &InferRemoteModel{InputNanoUsdPerMillion: 100, Cache: &InferRemoteCache{
		Mode:      InferCacheModeMarked,
		Lifetimes: []*InferRemoteCacheLifetime{{Seconds: 300, WriteNanoUsdPerMillion: 125}},
	}}
	return &InferProviderRequestArgs{Call: &InferCall{Request: request, Entry: &InferCatalogEntry{Remote: remote, MaxOutput: 400}},
		ProviderModelId: "synthetic-6.2", CallerValue: []byte("synthetic-caller"), CacheSaltLine: "[ur:" + strings.Repeat("a", 64) + "]"}
}

// The body the provider would receive, written twice to check determinism.
func testCacheFormBody(t *testing.T, form *InferCacheForm, args *InferProviderRequestArgs) string {
	t.Helper()
	first, err := form.BuildRequest(args)
	if err != nil {
		t.Fatal(err)
	}
	second, err := form.BuildRequest(args)
	if err != nil || !bytes.Equal(first.Body, second.Body) {
		t.Fatalf("unstable request on %s: %v", form.Api, err)
	}
	return string(first.Body)
}

// One text block.
func testCacheFormText(role InferRole, text string) *InferMessage {
	return &InferMessage{Role: role, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
}

// Only the latest of two summaries earns a mark. A turn with 25 tool results
// must also find the previous tail, and the following short turn drops it.
func TestCacheFormHarnessBoundaries(t *testing.T) {
	for _, api := range []InferApiForm{InferApiMessages, InferApiResponses} {
		form := &InferCacheForm{Api: api, Settings: DefaultInferCacheFormSettings()}
		request := &InferRequest{Messages: []*InferMessage{
			testCacheFormText(InferRoleSystem, "head"), testCacheFormText(InferRoleUser, "first")}}
		args := testCacheFormArgs(request)
		marker := inferCacheMarkerMember
		if api == InferApiResponses {
			marker = inferCacheBreakpointMember
		}
		for turn := 1; turn <= 30; turn += 1 {
			if turn == 5 || turn == 7 {
				summary := testCacheFormText(InferRoleUser, fmt.Sprintf("summary %d", turn))
				summary.cacheSummary = true
				request.Messages = append(request.Messages, summary)
			}
			assistant := testCacheFormText(InferRoleAssistant, "reply")
			request.Messages = append(request.Messages, assistant)
			if turn == 10 {
				for i := range 25 {
					id := fmt.Sprintf("call-%d", i)
					assistant.ToolCalls = append(assistant.ToolCalls, &InferToolCall{Id: id, Name: "read", Arguments: `{"z":0,"a":1}`})
					result := testCacheFormText(InferRoleTool, id)
					result.ToolCallId = id
					request.Messages = append(request.Messages, result)
				}
			}
			request.Messages = append(request.Messages, testCacheFormText(InferRoleUser, fmt.Sprintf("tail %d", turn)))
			body := testCacheFormBody(t, form, args)
			want := 2
			if turn >= 5 {
				want += 1
			}
			if turn == 10 {
				want += 1
			}
			if got := strings.Count(body, `"`+marker+`"`); got != want {
				t.Fatalf("%s turn %d: got %d markers, want %d", api, turn, got, want)
			}
			if api == InferApiResponses {
				if strings.Contains(body, `"instructions"`) || !strings.Contains(body, `"role":"developer"`) ||
					!strings.Contains(body, `"prompt_cache_options":{"mode":"explicit","ttl":"30m"}`) ||
					!strings.Contains(body, args.CacheSaltLine+`\nhead`) {
					t.Fatalf("Responses turn %d lost the salted developer head", turn)
				}
			}
		}
		form.Settings.MarkerMaxCount = 1
		if strings.Count(testCacheFormBody(t, form, args), marker) != 1 {
			t.Fatalf("%s ignored the provider's limit", api)
		}
	}
}

// CACHE-9's child (D-CACHE-5, D-CACHE-12): a program's run marks the end of its system text beside the end of its
// program head, at the head's lifetime, so an agent it launches, which shares the first and not the second, finds an
// entry there. The mark is the first to go where the provider's limit is short, and a run of no program has none to add.
func TestCacheFormProgramMarksWhatItsChildrenShare(t *testing.T) {
	const system, opening, tail = "head", "the program's text", "Monday"
	for _, test := range []struct {
		api       InferApiForm
		retention time.Duration
		plain     string
		long      string
	}{
		{api: InferApiMessages, retention: time.Hour, plain: `{"type":"ephemeral"}`, long: `{"ttl":"1h","type":"ephemeral"}`},
		{api: InferApiResponses, retention: 12 * time.Hour, plain: `{"ttl":"30m"}`, long: `{"ttl":"12h"}`},
	} {
		// each marked block's text to its marker
		marks := func(form *InferCacheForm, args *InferProviderRequestArgs) map[string]string {
			body := struct {
				Input    []map[string]json.RawMessage
				System   []map[string]json.RawMessage
				Messages []struct{ Content []map[string]json.RawMessage }
			}{}
			if err := json.Unmarshal([]byte(testCacheFormBody(t, form, args)), &body); err != nil {
				t.Fatal(err)
			}
			blocks, member := append(body.Input, body.System...), inferCacheMarkerMember
			if test.api == InferApiResponses {
				member = inferCacheBreakpointMember
			}
			for _, message := range body.Messages {
				blocks = append(blocks, message.Content...)
			}
			found := map[string]string{}
			for _, block := range blocks {
				marker, marked := block[member]
				if !marked {
					continue
				}
				canonical, err := CanonicalJson(marker)
				if err != nil {
					t.Fatal(err)
				}
				for _, text := range []string{system, opening, tail} {
					if strings.Contains(string(block["text"])+string(block["content"]), text+`"`) {
						found[text] = string(canonical)
					}
				}
			}
			return found
		}
		form := &InferCacheForm{Api: test.api, Settings: DefaultInferCacheFormSettings()}
		request := &InferRequest{cacheProgramId: NewId(), Messages: []*InferMessage{
			testCacheFormText(InferRoleSystem, system), testCacheFormText(InferRoleUser, opening), testCacheFormText(InferRoleUser, tail)}}
		request.Messages[1].cacheOpening = true
		args := testCacheFormArgs(request)
		if got := marks(form, args); !maps.Equal(got, map[string]string{system: test.plain, opening: test.plain, tail: test.plain}) {
			t.Fatalf("%s: a program's run marks %v", test.api, got)
		}
		args.Call.cacheRetention = test.retention
		if got := marks(form, args); !maps.Equal(got, map[string]string{system: test.long, opening: test.long, tail: test.plain}) {
			t.Fatalf("%s: a program's run whose head is kept longer marks %v", test.api, got)
		}
		args.Call.cacheRetention = 0
		form.Settings.MarkerMaxCount = 2
		if got := marks(form, args); !maps.Equal(got, map[string]string{opening: test.plain, tail: test.plain}) {
			t.Fatalf("%s: a program's run marks %v where the provider takes two", test.api, got)
		}
		form.Settings.MarkerMaxCount = DefaultInferCacheFormSettings().MarkerMaxCount
		request.cacheProgramId = Id{}
		if got := marks(form, args); !maps.Equal(got, map[string]string{system: test.plain, tail: test.plain}) {
			t.Fatalf("%s: a run of no program marks %v", test.api, got)
		}
	}
}

// A keep-alive ping reads and renews the entry at the head, the one the run's next call looks for, so it marks nothing
// after it (§50.9).
func TestCacheFormPingMarksOnlyItsHead(t *testing.T) {
	for _, api := range []InferApiForm{InferApiMessages, InferApiResponses} {
		form := &InferCacheForm{Api: api, Settings: DefaultInferCacheFormSettings()}
		request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleSystem, "head"), testCacheFormText(InferRoleUser, ".")}}
		args := testCacheFormArgs(request)
		marker := `"` + inferCacheMarkerMember + `"`
		if api == InferApiResponses {
			marker = `"` + inferCacheBreakpointMember + `"`
		}
		if body := testCacheFormBody(t, form, args); strings.Count(body, marker) != 2 {
			t.Fatalf("%s: an ordinary call does not mark its head and tail: %s", api, body)
		}
		request.cachePing = &harnessCacheHead{}
		blocks, head, _, _, err := form.content(map[string]any{}, args)
		if err != nil {
			t.Fatal(err)
		}
		if err := form.mark(args, blocks, head, -1, -1, form.Settings.MarkerMaxCount); err != nil {
			t.Fatal(err)
		}
		member := strings.Trim(marker, `"`)
		for index, block := range blocks {
			if _, marked := block.fields[member]; marked != (index == head) {
				t.Fatalf("%s: a ping's block %d of %d is marked %t, its head is %d", api, index, len(blocks), marked, head)
			}
		}
		if body := testCacheFormBody(t, form, args); strings.Count(body, marker) != 1 {
			t.Fatalf("%s: a ping marks more than its head: %s", api, body)
		}
	}
}

// A premium write cannot pay on a one-shot call. A Kimi-priced write always
// can. Automatic caches receive no markers and request the shortest lifetime.
func TestCacheFormOneShotAndRetention(t *testing.T) {
	request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleUser, "title")}}
	request.SetCacheOneShot(true)
	args := testCacheFormArgs(request)
	form := &InferCacheForm{Settings: DefaultInferCacheFormSettings()}
	cache := args.Call.Entry.Remote.Cache
	for _, api := range []InferApiForm{InferApiMessages, InferApiResponses} {
		form.Api = api
		cache.Lifetimes[0].WriteNanoUsdPerMillion = 125
		body := testCacheFormBody(t, form, args)
		if strings.Contains(body, inferCacheMarkerMember) || strings.Contains(body, inferCacheBreakpointMember) ||
			(api == InferApiResponses && !strings.Contains(body, `"mode":"explicit"`)) {
			t.Fatalf("premium one-shot wrote: %s", body)
		}
		cache.Lifetimes[0].WriteNanoUsdPerMillion = 100
		body = testCacheFormBody(t, form, args)
		if !strings.Contains(body, inferCacheMarkerMember) && !strings.Contains(body, inferCacheBreakpointMember) {
			t.Fatalf("no equal-price marks on %s", api)
		}
	}
	cache.Mode = InferCacheModeAutomatic
	args.ProviderModelId = "gpt-5.5"
	body := testCacheFormBody(t, form, args)
	if !strings.Contains(body, `"prompt_cache_retention":"in_memory"`) || strings.Contains(body, inferCacheBreakpointMember) {
		t.Fatal(body)
	}
	form.Api = InferApiChatCompletions
	args.ProviderModelId = "gemini-4-synthetic"
	start := time.Unix(form.Settings.GeminiWriteStartUnixSeconds, 0)
	form.Now = start.Add(-time.Nanosecond)
	if body := testCacheFormBody(t, form, args); strings.Contains(body, inferCacheMarkerMember) {
		t.Fatal(body)
	}
	form.Now = start
	if body := testCacheFormBody(t, form, args); !strings.Contains(body, `"cache_control":{"mode":"off"}`) {
		t.Fatal(body)
	}
	request.SetCacheOneShot(false)
	if body := testCacheFormBody(t, form, args); strings.Contains(body, inferCacheMarkerMember) {
		t.Fatal(body)
	}
}

// An effort change remains after the old text and before the next turn across
// retries. The callable subset does not remove an inherited tool declaration.
func TestCacheFormInBandChange(t *testing.T) {
	request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleSystem, "header"), testCacheFormText(InferRoleUser, "before")},
		Tools: []*InferTool{{Name: "read"}, {Name: "write"}}, allowedTools: []string{"read"}}
	request.noteCacheEffort("test-synth-low", "test-synth-high")
	request.Messages = append(request.Messages, testCacheFormText(InferRoleUser, "after"))
	args := testCacheFormArgs(request)
	args.EffortParameter = "high"
	form := &InferCacheForm{Settings: DefaultInferCacheFormSettings(), Efforts: map[InferEffort]string{InferEffortLow: "low", InferEffortHigh: "high"}}
	for _, api := range []InferApiForm{InferApiMessages, InferApiResponses} {
		form.Api = api
		body := testCacheFormBody(t, form, args)
		update := "Reasoning effort: high"
		if api == InferApiResponses {
			update = "configuration_update"
			request.allowedTools = nil
			parent := testCachePrefix(t, []byte(testCacheFormBody(t, form, args)))
			request.allowedTools = []string{"read"}
			child := testCachePrefix(t, []byte(body))
			if shared := child.SharedByteCount(parent); shared != parent.ByteCount() {
				t.Fatalf("narrowing the callable tools kept %d of %d bytes", shared, parent.ByteCount())
			}
			if !strings.Contains(body, `"type":"allowed_tools"`) || strings.Count(body, `"name":"write"`) != 1 || strings.Count(body, `"name":"read"`) != 2 {
				t.Fatal(body)
			}
		}
		pos := strings.Index(body, update)
		if !strings.Contains(body, `"effort":"low"`) || pos <= strings.Index(body, "before") || strings.Index(body, "after") <= pos {
			t.Fatalf("%s moved settings into its prefix: %s", api, body)
		}
	}
}

// A translated request cannot leak marker and deferral metadata through JSON.
func TestCacheFormMarkerMetadataIsPrivate(t *testing.T) {
	deferred := true
	request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleUser, "input")}, Tools: []*InferTool{{Name: "test", deferLoading: &deferred}}}
	request.Messages[0].Parts[0].cacheMarker = `{"type":"ephemeral"}`
	request.SetCacheOneShot(true)
	encoded, err := json.Marshal(request)
	if err != nil || bytes.Contains(encoded, []byte("true")) || bytes.Contains(encoded, []byte("ephemeral")) || bytes.Contains(encoded, []byte("defer")) {
		t.Fatalf("record contains transient hints: %s, %v", encoded, err)
	}
}

// A loaded tool goes to Messages with defer_loading and its result refers to it alone, the result's words after the
// turn's last result; the next turn changes none of it. Another API is sent the result whole and no reference.
func TestCacheFormDeferredLoad(t *testing.T) {
	deferred := true
	result := func(id string, text string) *InferMessage {
		message := testCacheFormText(InferRoleTool, text)
		message.ToolCallId = id
		return message
	}
	loaded := result("load", "Loaded report.")
	loaded.cacheToolReferences = []inferCacheToolReference{{afterParts: 1, name: "report"}}
	calls := testCacheFormText(InferRoleAssistant, "loading")
	calls.ToolCalls = []*InferToolCall{{Id: "load", Name: "tools_load", Arguments: `{"names":["report"]}`}, {Id: "read", Name: "read", Arguments: `{}`}}
	request := &InferRequest{
		Messages: []*InferMessage{testCacheFormText(InferRoleSystem, "head"), testCacheFormText(InferRoleUser, "first"), calls, loaded, result("read", "the page")},
		Tools:    []*InferTool{{Name: "tools_load"}, {Name: "read"}, {Name: "report", deferLoading: &deferred}},
	}
	args := testCacheFormArgs(request)
	form := &InferCacheForm{Api: InferApiMessages, Settings: DefaultInferCacheFormSettings()}
	type block struct {
		Type    string `json:"type"`
		Text    string `json:"text"`
		Content []struct {
			Type string `json:"type"`
			Name string `json:"tool_name"`
		} `json:"content"`
	}
	turn := func() []block {
		body := testCacheFormBody(t, form, args)
		read := struct {
			Tools []struct {
				Name         string `json:"name"`
				DeferLoading bool   `json:"defer_loading"`
			} `json:"tools"`
			Messages []struct {
				Content []block `json:"content"`
			} `json:"messages"`
		}{}
		if err := json.Unmarshal([]byte(body), &read); err != nil {
			t.Fatal(err)
		}
		if len(read.Tools) != 3 || read.Tools[0].DeferLoading || read.Tools[1].DeferLoading || !read.Tools[2].DeferLoading {
			t.Fatalf("the tools went as %+v", read.Tools)
		}
		return read.Messages[2].Content
	}
	content := turn()
	if len(content) != 3 || content[0].Type != "tool_result" || len(content[0].Content) != 1 || content[0].Content[0].Type != "tool_reference" ||
		content[0].Content[0].Name != "report" || content[1].Type != "tool_result" || content[2].Type != "text" || content[2].Text != "Loaded report." {
		t.Fatalf("the turn's results went as %+v", content)
	}
	before, err := InferCachePrefixOfBody([]byte(testCacheFormBody(t, form, args)))
	if err != nil {
		t.Fatal(err)
	}
	request.Messages = append(request.Messages, testCacheFormText(InferRoleAssistant, "done"), testCacheFormText(InferRoleUser, "next"))
	turn()
	after, err := InferCachePrefixOfBody([]byte(testCacheFormBody(t, form, args)))
	if err != nil || after.SharedByteCount(before) != before.ByteCount() {
		t.Fatalf("the next turn moved a byte of the load: %v", err)
	}

	form.Api = InferApiResponses
	if body := testCacheFormBody(t, form, args); strings.Contains(body, "tool_reference") || strings.Contains(body, "defer_loading") || !strings.Contains(body, "Loaded report.") {
		t.Fatalf("Responses was sent %s", body)
	}
}
