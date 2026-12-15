// Claude Code's Messages replay profile. It checks the content blocks and terminal events a Claude Code turn
// consumes, the token counter's JSON response, and the unavailable result for its WebSearch side request.
package conformance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
)

// Claude Code's transcript directory and native executable name.
const HarnessClaudeCode = "claude"

// Claude Code uses the beta query on inference requests and the separate Messages token counter.
const (
	claudeMessagesPath    = "/v1/messages?beta=true"
	claudeCountTokensPath = "/v1/messages/count_tokens"
)

func init() {
	registerHarnessProfile(HarnessClaudeCode, &claudeProfile{})
}

// Checks Messages answers from the perspective of the CLI.
type claudeProfile struct{}

// Validates the answer and reports the opened message's id when the server returns one.
func (self *claudeProfile) Check(request *TranscriptRequest, sent []byte, answer *Answer) *Checked {
	checked := &Checked{}
	fail := func(format string, args ...any) {
		checked.Failures = append(checked.Failures, fmt.Sprintf(format, args...))
	}
	expect := request.Expect
	if answer.Status != expect.Status {
		fail("answered %d, want %d: %s", answer.Status, expect.Status, firstBytes(answer.Body))
		return checked
	}
	sentObject := decodeObject(sent)
	if sentObject == nil {
		fail("the request's body is no JSON object")
		return checked
	}
	if expect.Status != http.StatusOK {
		checkClaudeError(fail, decodeObject(answer.Body), expect.ErrorCode)
		return checked
	}
	if request.Path == claudeCountTokensPath {
		count, _ := decodeObject(answer.Body)["input_tokens"].(json.Number)
		value, err := count.Int64()
		if !strings.HasPrefix(answer.Header.Get("Content-Type"), "application/json") || !json.Valid(answer.Body) || err != nil || value <= 0 {
			fail("count_tokens did not return a positive integer input_tokens: %s", firstBytes(answer.Body))
		}
		return checked
	}
	model := stringOf(sentObject, "model")
	if sentObject["stream"] == true {
		if !strings.HasPrefix(answer.Header.Get("Content-Type"), "text/event-stream") {
			fail("a Messages stream answered as %q", answer.Header.Get("Content-Type"))
			return checked
		}
		checked.ResponseId = checkClaudeStream(fail, answer.Events, model, expect)
		return checked
	}
	message := decodeObject(answer.Body)
	checked.ResponseId = checkClaudeMessage(fail, message, model, expect)
	blocks, _ := message["content"].([]any)
	checkClaudeBlocks(fail, blocks, expect)
	checkClaudeStop(fail, message, expect)
	return checked
}

// Checks the error object in both whole responses and stream events.
func checkClaudeError(fail func(string, ...any), data map[string]any, wantType string) {
	apiError := objectOf(data, "error")
	if stringOf(data, "type") != "error" || stringOf(apiError, "type") != wantType || stringOf(apiError, "message") == "" {
		fail("a Messages refusal must carry error type %q and a message: %v", wantType, data)
	}
}

// Checks message metadata before allowing the client to assemble its content.
func checkClaudeMessage(fail func(string, ...any), message map[string]any, model string, expect *TranscriptExpect) string {
	id := stringOf(message, "id")
	if !strings.HasPrefix(id, "msg_") || stringOf(message, "type") != "message" ||
		stringOf(message, "role") != "assistant" || stringOf(message, "model") != model || model == "" {
		fail("message has invalid id, type, role or model: %v", message)
	}
	for _, key := range []string{"input_tokens", "output_tokens"} {
		if value := objectOf(message, "usage")[key]; !isCount(value) {
			fail("message usage.%s is %v, want a nonnegative integer", key, value)
		}
	}
	checkClaudeSearchUsage(fail, objectOf(message, "usage"), expect)
	return id
}

// Folds ordered Messages events into whole content blocks and checks the terminal sequence.
func checkClaudeStream(fail func(string, ...any), events []*SseEvent, model string, expect *TranscriptExpect) string {
	if len(events) == 0 || events[0].Event != "message_start" {
		fail("a Messages stream must begin with message_start")
		return ""
	}
	var id string
	var blocks []any
	var block *claudeStreamBlock
	var deltaSeen, stopped, pingSeen bool
	for eventIndex, event := range events {
		data := decodeObject(event.Data)
		if !json.Valid(event.Data) || data == nil || stringOf(data, "type") != event.Event {
			fail("event %d's field %q differs from its JSON type", eventIndex, event.Event)
			continue
		}
		if stopped {
			fail("event %s follows the terminal event", event.Event)
			continue
		}
		switch event.Event {
		case "message_start":
			if eventIndex != 0 {
				fail("message_start occurs more than once")
				continue
			}
			message := objectOf(data, "message")
			id = checkClaudeMessage(fail, message, model, expect)
			if content, ok := message["content"].([]any); !ok || len(content) != 0 || message["stop_reason"] != nil {
				fail("message_start must carry an empty content array and an unset stop reason")
			}
		case "ping":
			pingSeen = pingSeen || !deltaSeen
		case "content_block_start":
			content := objectOf(data, "content_block")
			if block != nil || deltaSeen || content == nil || data["index"] != json.Number(fmt.Sprint(len(blocks))) {
				fail("content_block_start has invalid index, content or position")
				continue
			}
			block = &claudeStreamBlock{content: content, index: data["index"].(json.Number)}
		case "content_block_delta":
			if block == nil || data["index"] != block.index {
				fail("content_block_delta has no matching open block")
				continue
			}
			block.add(fail, objectOf(data, "delta"))
		case "content_block_stop":
			if block == nil || data["index"] != block.index {
				fail("content_block_stop has no matching open block")
				continue
			}
			blocks = append(blocks, block.complete(fail))
			block = nil
		case "message_delta":
			if deltaSeen || block != nil {
				fail("message_delta must follow all content block stops and occur once")
			}
			deltaSeen = true
			checkClaudeStop(fail, objectOf(data, "delta"), expect)
			usage := objectOf(data, "usage")
			if !isCount(usage["output_tokens"]) {
				fail("message_delta must carry integer usage.output_tokens")
			}
			checkClaudeSearchUsage(fail, usage, expect)
		case "message_stop":
			stopped = true
			if !deltaSeen || block != nil || expect.ErrorCode != "" {
				fail("unexpected message_stop or missing message_delta")
			}
		case "error":
			stopped = true
			checkClaudeError(fail, data, expect.ErrorCode)
			if expect.ErrorCode == "" {
				fail("a successful stream ended with an error")
			}
		default:
			fail("unexpected Messages event %q", event.Event)
		}
	}
	if !stopped {
		fail("the stream ends without message_stop or error")
	}
	if expect.Ping && !pingSeen {
		fail("the stream emitted no ping event before its terminal delta")
	}
	if expect.ErrorCode == "" {
		checkClaudeBlocks(fail, blocks, expect)
	}
	return id
}

// Gathers streamed text, opaque signatures and tool arguments for one open block.
type claudeStreamBlock struct {
	content map[string]any
	index   json.Number
	text    strings.Builder
	args    strings.Builder
}

// Checks a delta against the open block type and appends it to the block.
func (self *claudeStreamBlock) add(fail func(string, ...any), delta map[string]any) {
	blockType, deltaType := stringOf(self.content, "type"), stringOf(delta, "type")
	switch {
	case blockType == "text" && deltaType == "text_delta":
		self.text.WriteString(stringOf(delta, "text"))
	case blockType == "thinking" && deltaType == "thinking_delta":
		self.text.WriteString(stringOf(delta, "thinking"))
	case blockType == "thinking" && deltaType == "signature_delta":
		self.content["signature"] = stringOf(delta, "signature")
	case blockType == "tool_use" && deltaType == "input_json_delta":
		self.args.WriteString(stringOf(delta, "partial_json"))
	default:
		fail("delta %q cannot update a %q block", deltaType, blockType)
	}
}

// Applies the accumulated deltas so streamed and whole answers share the same block checks.
func (self *claudeStreamBlock) complete(fail func(string, ...any)) map[string]any {
	switch stringOf(self.content, "type") {
	case "text":
		self.content["text"] = stringOf(self.content, "text") + self.text.String()
	case "thinking":
		self.content["thinking"] = stringOf(self.content, "thinking") + self.text.String()
	case "tool_use":
		if self.args.Len() != 0 {
			args := []byte(self.args.String())
			input := decodeObject(args)
			if !json.Valid(args) || input == nil {
				fail("tool_use's input_json_delta events did not form a JSON object")
			}
			self.content["input"] = input
		}
	}
	return self.content
}

// Checks the blocks Claude Code acts on, including the linked id of an unavailable search result.
func checkClaudeBlocks(fail func(string, ...any), blocks []any, expect *TranscriptExpect) {
	var blockTypes []string
	var toolCalls []map[string]any
	var serverToolId string
	for index, rawBlock := range blocks {
		block, _ := rawBlock.(map[string]any)
		blockType := stringOf(block, "type")
		blockTypes = append(blockTypes, blockType)
		switch blockType {
		case "text":
			if stringOf(block, "text") == "" {
				fail("content block %d has no text", index)
			}
		case "thinking":
			if stringOf(block, "thinking") == "" || stringOf(block, "signature") == "" {
				fail("content block %d has empty thinking or no signature", index)
			}
		case "tool_use":
			if stringOf(block, "id") == "" || stringOf(block, "name") == "" || objectOf(block, "input") == nil {
				fail("content block %d has no tool id, name or input object", index)
			}
			toolCalls = append(toolCalls, block)
		case "server_tool_use":
			serverToolId = stringOf(block, "id")
			if !strings.HasPrefix(serverToolId, "srvtoolu_") || stringOf(block, "name") != "web_search" || objectOf(block, "input") == nil {
				fail("content block %d has invalid hosted search metadata", index)
			}
		case "web_search_tool_result":
			result := objectOf(block, "content")
			if serverToolId == "" || stringOf(block, "tool_use_id") != serverToolId ||
				stringOf(result, "type") != "web_search_tool_result_error" || stringOf(result, "error_code") != expect.HostedSearchError {
				fail("content block %d must answer the hosted search with %q", index, expect.HostedSearchError)
			}
		default:
			fail("content block %d has unexpected type %q", index, blockType)
		}
	}
	if !slices.Equal(blockTypes, expect.Output) {
		fail("content block types %v, want %v", blockTypes, expect.Output)
	}
	if len(toolCalls) != len(expect.FunctionCalls) {
		fail("got %d tool uses, want %d", len(toolCalls), len(expect.FunctionCalls))
		return
	}
	for index, call := range expect.FunctionCalls {
		got := toolCalls[index]
		if stringOf(got, "id") != call.Id || stringOf(got, "name") != call.Name {
			fail("tool use %d names %q (%q), want %q (%q)", index, stringOf(got, "name"), stringOf(got, "id"), call.Name, call.Id)
		}
		if call.Arguments != "" && !reflect.DeepEqual(got["input"], decodeObject([]byte(call.Arguments))) {
			fail("tool use %d has input %v, want %s", index, got["input"], call.Arguments)
		}
	}
}

// Checks the stop reason of a completed Messages response.
func checkClaudeStop(fail func(string, ...any), delta map[string]any, expect *TranscriptExpect) {
	if reason := stringOf(delta, "stop_reason"); reason == "" || (expect.StopReason != "" && reason != expect.StopReason) {
		fail("stop_reason %q, want %q", reason, expect.StopReason)
	}
}

// A local WebSearch refusal must report zero model tokens and zero hosted searches.
func checkClaudeSearchUsage(fail func(string, ...any), usage map[string]any, expect *TranscriptExpect) {
	if expect.HostedSearchError == "" {
		return
	}
	for _, value := range []any{usage["input_tokens"], usage["output_tokens"], objectOf(usage, "server_tool_use")["web_search_requests"]} {
		if value != json.Number("0") {
			fail("unavailable hosted search reported invalid or nonzero usage: %v", usage)
			return
		}
	}
}
