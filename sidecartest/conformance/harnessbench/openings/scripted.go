//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A provider with no model behind it, for the tests, the dry run and a rehearsal: a script decides each turn from the
// request alone, and the answer is written in the form of the API that was asked. It costs nothing and needs no key.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// One tool call of a scripted turn.
type scriptedCall struct {
	Name string
	// The Responses API's name of the group a tool is in.
	Namespace string
	Args      any
	// The script of a call to Codex's exec tool, which has no other arguments.
	Script string
}

// What the script answers: text, calls, or both.
type scriptedTurn struct {
	Text  string
	Calls []*scriptedCall
	// Answers this HTTP status instead, as a provider that fails does.
	Fail int
	// Leaves the usage out of the answer.
	NoUsage bool
}

// What a script is told of a request.
type scriptedRequest struct {
	Path string
	// How many turns the model has had in this conversation.
	Turn int
	// What the person asked, without what a harness adds around it.
	Asked string
	// Each skill the request lists, with its description, which is empty where the harness left it out.
	Listed map[string]string
	Body   []byte
}

// Decides a turn. It is called at once by runs in parallel, so it keeps nothing.
type script func(request *scriptedRequest) *scriptedTurn

// The provider's server on this machine's loopback.
type scriptedProvider struct {
	server *http.Server
	base   string
}

func newScriptedProvider(decide script) (*scriptedProvider, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		request := &meteredRequest{}
		if err != nil || json.Unmarshal(body, request) != nil {
			refuseRequest(w, "the request can't be read")
			return
		}
		if r.URL.Path == pathCount {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"input_tokens":%d}`, scriptedTokenCount(body))
			return
		}
		turn := &scriptedTurn{Text: "ok"}
		if request.hasTools() {
			turn = decide(readScriptedRequest(r.URL.Path, body))
		}
		if 0 < turn.Fail {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(turn.Fail)
			fmt.Fprint(w, `{"type":"error","error":{"type":"api_error","message":"scripted failure"}}`)
			return
		}
		switch r.URL.Path {
		case pathMessages:
			writeMessagesAnswer(w, request.Model, turn, request.Stream, scriptedTokenCount(body))
		case pathResponses:
			writeResponsesAnswer(w, turn, scriptedTokenCount(body))
		case pathChat:
			writeChatAnswer(w, request.Model, turn, scriptedTokenCount(body))
		default:
			http.NotFound(w, r)
		}
	})}
	go server.Serve(listener)
	return &scriptedProvider{server: server, base: "http://" + listener.Addr().String()}, nil
}

func (self *scriptedProvider) close() {
	_ = self.server.Close()
}

// About how many tokens a request is.
func scriptedTokenCount(body []byte) int64 {
	return int64(float64(len(body)) / defaultOpeningSettings().BytesPerToken)
}

// A skill in a harness's list: its name, then its description, then in Codex's list where its file is.
var listedSkill = regexp.MustCompile(`(?m)^\s*- (sidecar(?:-[a-z]+)?)(?:: (.*?))?(?: \(file: [^)]*\))?$`)

// What a harness puts around the person's words.
var harnessWords = regexp.MustCompile(`^\s*(<|Base directory for this skill:|# AGENTS\.md|\[harness)`)

// Reads a request of any of the three APIs.
func readScriptedRequest(path string, body []byte) *scriptedRequest {
	request := &scriptedRequest{Path: path, Body: body, Listed: map[string]string{}}
	for _, match := range listedSkill.FindAllStringSubmatch(requestText(body), -1) {
		if request.Listed[match[1]] == "" {
			request.Listed[match[1]] = match[2]
		}
	}
	type message struct {
		Type    string          `json:"type"`
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	var fields struct {
		Messages []*message      `json:"messages"`
		Input    json.RawMessage `json:"input"`
	}
	if json.Unmarshal(body, &fields) != nil {
		return request
	}
	messages := fields.Messages
	var items []*message
	if json.Unmarshal(fields.Input, &items) == nil {
		messages = append(messages, items...)
	}
	calling := false
	for _, message := range messages {
		called := message.Role == "assistant" || message.Type == "function_call" || message.Type == "custom_tool_call"
		if called && !calling {
			request.Turn++
		}
		calling = called
		if message.Role != "user" {
			continue
		}
		var text string
		if json.Unmarshal(message.Content, &text) == nil {
			request.addAsked(text)
			continue
		}
		var blocks []struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(message.Content, &blocks)
		for _, block := range blocks {
			request.addAsked(block.Text)
		}
	}
	return request
}

func (self *scriptedRequest) addAsked(text string) {
	if strings.TrimSpace(text) == "" || harnessWords.MatchString(text) {
		return
	}
	self.Asked = strings.TrimSpace(self.Asked + "\n" + text)
}

// The call that opens a skill in the harness that speaks this API.
func openSkillCall(path string, name string) *scriptedCall {
	switch path {
	case pathMessages:
		return &scriptedCall{Name: "Skill", Args: map[string]any{"skill": name}}
	case pathResponses:
		return readFileCall(path, "~/.agents/skills/"+name+"/SKILL.md")
	}
	return &scriptedCall{Name: "skill_read", Args: map[string]any{"name": name}}
}

// The call that reads a file in the harness that speaks this API.
func readFileCall(path string, file string) *scriptedCall {
	switch path {
	case pathMessages:
		return &scriptedCall{Name: "Read", Args: map[string]any{"file_path": strings.Replace(file, "~", sandboxHome, 1)}}
	case pathResponses:
		return execCall("cat "+file, "r.output")
	}
	// its paths start at the workspace
	return &scriptedCall{Name: "read", Args: map[string]any{"path": strings.TrimPrefix(file, sandboxProject+"/")}}
}

// A call of Codex's exec tool, whose script runs a command and prints this expression of its result r.
func execCall(command string, printed string) *scriptedCall {
	data, _ := json.Marshal(command)
	return &scriptedCall{Name: "exec", Script: fmt.Sprintf("const r = await tools.exec_command({cmd: %s});\ntext(%s);", data, printed)}
}

// The arguments of a call as the JSON text a model writes.
func (self *scriptedCall) arguments() string {
	data, err := json.Marshal(self.Args)
	if err != nil {
		return "{}"
	}
	return string(data)
}

// An id that no other answer uses.
func scriptedId(prefix string) string {
	return fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
}

// A writer of server-sent events.
type eventWriter struct {
	w http.ResponseWriter
}

func newEventWriter(w http.ResponseWriter) *eventWriter {
	w.Header().Set("Content-Type", "text/event-stream")
	return &eventWriter{w: w}
}

func (self *eventWriter) send(event string, value map[string]any) {
	if event != "" {
		value["type"] = event
		fmt.Fprintf(self.w, "event: %s\n", event)
	}
	data, _ := json.Marshal(value)
	fmt.Fprintf(self.w, "data: %s\n\n", data)
}

// The tokens a scripted answer says it wrote.
const scriptedOutputTokenCount = 50

// An answer of the Messages API.
func writeMessagesAnswer(w http.ResponseWriter, model string, turn *scriptedTurn, stream bool, inputTokenCount int64) {
	id := scriptedId("msg")
	blocks := []any{}
	if turn.Text != "" {
		blocks = append(blocks, map[string]any{"type": "text", "text": turn.Text})
	}
	stop := "end_turn"
	for i, call := range turn.Calls {
		stop = "tool_use"
		blocks = append(blocks, map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_%s_%d", id, i), "name": call.Name, "input": call.Args})
	}
	message := map[string]any{"id": id, "type": "message", "role": "assistant", "model": model, "content": blocks, "stop_reason": stop, "stop_sequence": nil}
	usage := map[string]any{"input_tokens": inputTokenCount, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "output_tokens": scriptedOutputTokenCount}
	if !stream {
		if !turn.NoUsage {
			message["usage"] = usage
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(message)
		return
	}
	message["content"], message["stop_reason"] = []any{}, nil
	message["usage"] = map[string]any{"input_tokens": inputTokenCount, "output_tokens": 1}
	events := newEventWriter(w)
	events.send("message_start", map[string]any{"message": message})
	for i, block := range blocks {
		fields := block.(map[string]any)
		if text, ok := fields["text"]; ok {
			events.send("content_block_start", map[string]any{"index": i, "content_block": map[string]any{"type": "text", "text": ""}})
			events.send("content_block_delta", map[string]any{"index": i, "delta": map[string]any{"type": "text_delta", "text": text}})
		} else {
			input, _ := json.Marshal(fields["input"])
			events.send("content_block_start", map[string]any{"index": i, "content_block": map[string]any{"type": "tool_use", "id": fields["id"], "name": fields["name"], "input": map[string]any{}}})
			events.send("content_block_delta", map[string]any{"index": i, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(input)}})
		}
		events.send("content_block_stop", map[string]any{"index": i})
	}
	last := map[string]any{"delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": usage}
	if turn.NoUsage {
		last["usage"] = map[string]any{}
	}
	events.send("message_delta", last)
	events.send("message_stop", map[string]any{})
}

// An answer of the Responses API.
func writeResponsesAnswer(w http.ResponseWriter, turn *scriptedTurn, inputTokenCount int64) {
	id := scriptedId("resp")
	events := newEventWriter(w)
	events.send("response.created", map[string]any{"response": map[string]any{"id": id, "object": "response", "status": "in_progress", "output": []any{}}})
	items := []any{}
	if turn.Text != "" {
		items = append(items, map[string]any{"type": "message", "id": "msg_" + id, "role": "assistant", "status": "completed",
			"content": []any{map[string]any{"type": "output_text", "text": turn.Text, "annotations": []any{}}}})
	}
	for i, call := range turn.Calls {
		item := map[string]any{"type": "function_call", "id": fmt.Sprintf("fc_%s_%d", id, i), "call_id": fmt.Sprintf("call_%s_%d", id, i),
			"name": call.Name, "arguments": call.arguments(), "status": "completed"}
		if call.Namespace != "" {
			item["namespace"] = call.Namespace
		}
		if call.Script != "" {
			item = map[string]any{"type": "custom_tool_call", "id": fmt.Sprintf("ctc_%s_%d", id, i), "call_id": item["call_id"],
				"name": call.Name, "input": call.Script, "status": "completed"}
		}
		items = append(items, item)
	}
	for i, item := range items {
		events.send("response.output_item.added", map[string]any{"output_index": i, "item": item})
		events.send("response.output_item.done", map[string]any{"output_index": i, "item": item})
	}
	response := map[string]any{"id": id, "object": "response", "status": "completed", "output": items}
	if !turn.NoUsage {
		response["usage"] = map[string]any{"input_tokens": inputTokenCount, "input_tokens_details": map[string]any{"cached_tokens": 0},
			"output_tokens": scriptedOutputTokenCount, "output_tokens_details": map[string]any{"reasoning_tokens": 0}, "total_tokens": inputTokenCount + scriptedOutputTokenCount}
	}
	events.send("response.completed", map[string]any{"response": response})
}

// An answer of the chat completions API.
func writeChatAnswer(w http.ResponseWriter, model string, turn *scriptedTurn, inputTokenCount int64) {
	id := scriptedId("chatcmpl")
	events := newEventWriter(w)
	chunk := func(delta map[string]any, finish any) map[string]any {
		return map[string]any{"id": id, "object": "chat.completion.chunk", "model": model,
			"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}}
	}
	if turn.Text != "" {
		events.send("", chunk(map[string]any{"role": "assistant", "content": turn.Text}, nil))
	}
	finish := "stop"
	for i, call := range turn.Calls {
		finish = "tool_calls"
		events.send("", chunk(map[string]any{"tool_calls": []any{map[string]any{"index": i, "id": fmt.Sprintf("call_%s_%d", id, i), "type": "function",
			"function": map[string]any{"name": call.Name, "arguments": call.arguments()}}}}, nil))
	}
	events.send("", chunk(map[string]any{}, finish))
	if !turn.NoUsage {
		last := map[string]any{"id": id, "object": "chat.completion.chunk", "model": model, "choices": []any{},
			"usage": map[string]any{"prompt_tokens": inputTokenCount, "completion_tokens": scriptedOutputTokenCount, "total_tokens": inputTokenCount + scriptedOutputTokenCount}}
		events.send("", last)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}
