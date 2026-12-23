// The baseline's wire form (§42.18): one BaselineRequest as Anthropic's Messages API takes it, and one streamed answer
// back. Pure encoding: the transport, its account and its key stay with the bench host.
//
//	strict      a strict tool's schema may hold no length, range or count limits and closes every object. The limits
//	            the API doesn't take move into the property's description, and the Harness still checks them itself.
//	            An optional property that takes names of the caller's own choosing, search's fields and a launch's
//	            answer_schema among them, can't be said at all: it is left out, since closed it would only take {}
//	cache       every request asks for the API's automatic prompt cache, as any run of the Harness is cached: a history
//	            sent whole at each turn would cost the baseline many times over and raise every tag against it
//	betas       a feature's beta is named on each request that uses it. A compaction block sent back uses compaction's
//	versions    BaselineApiSettings names every version, and the report lists the ones a run used (Q-HSTR-14)

package harnessbench

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

// The API's version and its features' names, as Anthropic documented them on 2026-12-08.
type BaselineApiSettings struct {
	Version        string
	ToolSearchType string
	ToolSearchName string
	ClearBeta      string
	ClearEdit      string
	CompactBeta    string
	CompactEdit    string
	// The prompt's tokens from which an asked clearing or compaction happens, and how many of the last tool results a
	// clearing leaves. Zero is the API's own default, 100,000 and 150,000 tokens and three results on 2026-12-08, so a
	// bench whose working budget is lower names it here.
	ClearTriggerTokens   int
	ClearKeepToolUses    int
	CompactTriggerTokens int
	// The longest event of an answer's stream. A tool's whole input is one block of many events.
	EventMaxByteCount int
}

// What a measurement uses unless its bench names later versions.
func DefaultBaselineApiSettings() BaselineApiSettings {
	return BaselineApiSettings{Version: "2023-06-01", ToolSearchType: "tool_search_tool_bm25_20251119", ToolSearchName: "tool_search_tool_bm25",
		ClearBeta: "context-management-2025-06-27", ClearEdit: "clear_tool_uses_20250919", CompactBeta: "compact-2026-01-12", CompactEdit: "compact_20260112",
		EventMaxByteCount: 4 * 1024 * 1024}
}

// The versions a run used, by what its requests asked for.
func (self BaselineApiSettings) used(features BaselineOperations) []string {
	used := []string{"anthropic-version " + self.Version}
	if features.ToolSearch {
		used = append(used, self.ToolSearchType)
	}
	if features.ClearOldResults {
		used = append(used, self.ClearBeta+" "+self.ClearEdit)
	}
	if features.Compact {
		used = append(used, self.CompactBeta+" "+self.CompactEdit)
	}
	return used
}

// A server-side change of the context, which leaves the messages sent as they are.
type baselineEdit struct {
	Type    string          `json:"type"`
	Trigger *baselineAmount `json:"trigger,omitempty"`
	Keep    *baselineAmount `json:"keep,omitempty"`
}

// A count of the API's, in the unit Type names.
type baselineAmount struct {
	Type  string `json:"type"`
	Value int    `json:"value"`
}

// count of unit, or nothing where the API's default holds.
func baselineAmountOf(unit string, count int) *baselineAmount {
	if count == 0 {
		return nil
	}
	return &baselineAmount{Type: unit, Value: count}
}

// The body and its headers, without a credential. Equal requests encode to equal bytes, so a transcript that only grows
// is sent with the same system, tools and earlier messages every turn.
func (self BaselineRequest) Wire() ([]byte, http.Header, error) {
	api := self.Api
	type contextManagement struct {
		Edits []baselineEdit `json:"edits"`
	}
	body := struct {
		BaselineMessages
		// declared here, it takes the place of the embedded list
		Tools             []json.RawMessage  `json:"tools"`
		CacheControl      map[string]string  `json:"cache_control"`
		ContextManagement *contextManagement `json:"context_management,omitempty"`
	}{BaselineMessages: self.Messages, Tools: []json.RawMessage{}, CacheControl: map[string]string{"type": "ephemeral"}}
	if self.Operations.ToolSearch {
		search, err := json.Marshal(map[string]string{"type": api.ToolSearchType, "name": api.ToolSearchName})
		if err != nil {
			return nil, nil, err
		}
		body.Tools = append(body.Tools, search)
	}
	for _, tool := range self.Messages.Tools {
		schema, err := baselineStrictSchema(tool.InputSchema)
		if err != nil {
			return nil, nil, fmt.Errorf("the schema of %s: %w", tool.Name, err)
		}
		tool.InputSchema = schema
		encoded, err := json.Marshal(tool)
		if err != nil {
			return nil, nil, err
		}
		body.Tools = append(body.Tools, encoded)
	}
	edits, betas := []baselineEdit{}, []string{}
	if self.Operations.ClearOldResults {
		edits, betas = append(edits, baselineEdit{Type: api.ClearEdit, Trigger: baselineAmountOf("input_tokens", api.ClearTriggerTokens),
			Keep: baselineAmountOf("tool_uses", api.ClearKeepToolUses)}), append(betas, api.ClearBeta)
	}
	if self.Operations.Compact {
		edits = append(edits, baselineEdit{Type: api.CompactEdit, Trigger: baselineAmountOf("input_tokens", api.CompactTriggerTokens)})
	}
	if self.Operations.Compact || slices.ContainsFunc(self.Messages.Messages, func(message BaselineMessage) bool { return baselineHolds(message.Content, "compaction") }) {
		betas = append(betas, api.CompactBeta)
	}
	if len(edits) != 0 {
		body.ContextManagement = &contextManagement{Edits: edits}
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	header := http.Header{"Content-Type": {"application/json"}, "Anthropic-Version": {api.Version}}
	if len(betas) != 0 {
		header.Set("Anthropic-Beta", strings.Join(betas, ","))
	}
	return encoded, header, nil
}

// Whether content has a block of kind.
func baselineHolds(content json.RawMessage, kind string) bool {
	var blocks []struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(content, &blocks) == nil && slices.ContainsFunc(blocks, func(block struct {
		Type string `json:"type"`
	}) bool {
		return block.Type == kind
	})
}

// The keywords a strict schema may not hold.
var baselineLooseKeywords = []string{"minLength", "maxLength", "pattern", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
	"minItems", "maxItems", "uniqueItems", "minProperties", "maxProperties"}

// schema as a strict tool may carry it.
func baselineStrictSchema(schema json.RawMessage) (json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(schema))
	// a limit keeps the digits it was written with
	decoder.UseNumber()
	node := map[string]any{}
	if err := decoder.Decode(&node); err != nil {
		return nil, err
	}
	if err := baselineStrictNode(node); err != nil {
		return nil, err
	}
	return json.Marshal(node)
}

// Whether node is an object whose property names its caller chooses.
func baselineOpenObject(node any) bool {
	schema, held := node.(map[string]any)
	if !held {
		return false
	}
	if open, said := schema["additionalProperties"]; said {
		return open != false
	}
	return schema["type"] == "object" && schema["properties"] == nil
}

// Moves one schema's limits into its description and closes it, then does the same below it. The names under properties
// are the tool's own, so one called maximum is no keyword.
func baselineStrictNode(node map[string]any) error {
	limits := []string{}
	for _, keyword := range baselineLooseKeywords {
		if limit, held := node[keyword]; held {
			limits = append(limits, fmt.Sprintf("%s %v", keyword, limit))
			delete(node, keyword)
		}
	}
	if len(limits) != 0 {
		description, _ := node["description"].(string)
		node["description"] = strings.TrimSpace(description + " (" + strings.Join(limits, ", ") + ")")
	}
	properties, isObject := node["properties"].(map[string]any)
	if open, held := node["additionalProperties"]; held && open != false {
		return errors.New("a strict tool takes no property its schema doesn't name")
	}
	if isObject || node["type"] == "object" {
		node["additionalProperties"] = false
	}
	required, _ := node["required"].([]any)
	below := []any{node["items"]}
	for name, property := range properties {
		if baselineOpenObject(property) {
			if slices.Contains(required, any(name)) {
				return fmt.Errorf("a strict tool can't require %s, which takes any property", name)
			}
			delete(properties, name)
			continue
		}
		below = append(below, property)
	}
	for _, keyword := range []string{"anyOf", "allOf"} {
		if choices, held := node[keyword].([]any); held {
			below = append(below, choices...)
		}
	}
	for _, keyword := range []string{"$defs", "definitions"} {
		if named, held := node[keyword].(map[string]any); held {
			for _, schema := range named {
				below = append(below, schema)
			}
		}
	}
	for _, child := range below {
		if schema, held := child.(map[string]any); held {
			if err := baselineStrictNode(schema); err != nil {
				return err
			}
		}
	}
	return nil
}

// One block of an answer while its deltas come.
type baselineBlock struct {
	fields map[string]json.RawMessage
	// the text of each field its deltas extend
	grown map[string]*strings.Builder
}

// Reads a streamed answer whole. Its blocks go back on the next request, so a delta this reader does not know is an
// error rather than a block sent back short, and so is a stream that ends before its message does.
func DecodeBaselineReply(stream io.Reader, api BaselineApiSettings) (BaselineReply, error) {
	reply, blocks, ended := BaselineReply{}, []*baselineBlock{}, false
	scanner := bufio.NewScanner(stream)
	scanner.Buffer(nil, api.EventMaxByteCount)
	for !ended && scanner.Scan() {
		data, held := strings.CutPrefix(scanner.Text(), "data:")
		if !held {
			// the event's name, which its data repeats, or the line that ends it
			continue
		}
		var event struct {
			Type    string `json:"type"`
			Index   int    `json:"index"`
			Message struct {
				Model string        `json:"model"`
				Usage BaselineUsage `json:"usage"`
			} `json:"message"`
			ContentBlock map[string]json.RawMessage `json:"content_block"`
			Delta        struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				PartialJson string `json:"partial_json"`
				// null where no summary came: the block goes back as it is, and the API ignores it
				Content     *string `json:"content"`
				StopReason  string  `json:"stop_reason"`
				StopDetails struct {
					Category string `json:"category"`
				} `json:"stop_details"`
			} `json:"delta"`
			Usage             BaselineUsage `json:"usage"`
			ContextManagement struct {
				AppliedEdits []struct {
					ClearedToolUses int `json:"cleared_tool_uses"`
				} `json:"applied_edits"`
			} `json:"context_management"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			return BaselineReply{}, fmt.Errorf("an event of the baseline's answer: %w", err)
		}
		switch event.Type {
		case "message_start":
			reply.Model, reply.Usage = event.Message.Model, event.Message.Usage
		case "content_block_start":
			if event.Index != len(blocks) || event.ContentBlock == nil {
				return BaselineReply{}, errors.New("the baseline's answer starts its blocks out of order")
			}
			blocks = append(blocks, &baselineBlock{fields: event.ContentBlock, grown: map[string]*strings.Builder{}})
		case "content_block_delta":
			if event.Index < 0 || len(blocks) <= event.Index {
				return BaselineReply{}, errors.New("the baseline's answer extends a block it never started")
			}
			field, text := "", ""
			switch event.Delta.Type {
			case "text_delta":
				field, text = "text", event.Delta.Text
			case "thinking_delta":
				field, text = "thinking", event.Delta.Thinking
			case "signature_delta":
				field, text = "signature", event.Delta.Signature
			case "input_json_delta":
				field, text = "input", event.Delta.PartialJson
			case "compaction_delta":
				if event.Delta.Content == nil {
					continue
				}
				field, text = "content", *event.Delta.Content
			default:
				return BaselineReply{}, fmt.Errorf("the baseline's answer has an unknown delta %q", event.Delta.Type)
			}
			block := blocks[event.Index]
			if block.grown[field] == nil {
				block.grown[field] = &strings.Builder{}
			}
			block.grown[field].WriteString(text)
		case "message_delta":
			reply.StopReason, reply.Category = event.Delta.StopReason, event.Delta.StopDetails.Category
			reply.Usage.OutputTokens = cmp.Or(event.Usage.OutputTokens, reply.Usage.OutputTokens)
			for _, edit := range event.ContextManagement.AppliedEdits {
				reply.ClearedToolUses += edit.ClearedToolUses
			}
		case "error":
			return BaselineReply{}, fmt.Errorf("the baseline's API failed: %s: %s", event.Error.Type, event.Error.Message)
		case "message_stop":
			ended = true
		}
	}
	if err := scanner.Err(); err != nil {
		return BaselineReply{}, err
	}
	if !ended {
		return BaselineReply{}, errors.New("the baseline's answer was cut before it ended")
	}
	content := []map[string]json.RawMessage{}
	for _, block := range blocks {
		for field, text := range block.grown {
			if field == "input" {
				if text.Len() == 0 {
					// a call without arguments keeps the empty input its block started with
					continue
				}
				if !json.Valid([]byte(text.String())) {
					return BaselineReply{}, errors.New("the baseline's answer has a tool call whose input is no JSON")
				}
				block.fields[field] = json.RawMessage(text.String())
				continue
			}
			encoded, err := json.Marshal(text.String())
			if err != nil {
				return BaselineReply{}, err
			}
			block.fields[field] = encoded
		}
		content = append(content, block.fields)
	}
	if len(content) != 0 {
		encoded, err := json.Marshal(content)
		if err != nil {
			return BaselineReply{}, err
		}
		reply.Content = encoded
	}
	return reply, nil
}
