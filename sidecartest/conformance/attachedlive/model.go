//go:build linux

// A provider with no model behind it. It answers the Messages and the Responses API over plain HTTP on this
// container's own loopback, needs no key, and repeats what it was asked to the controller, which is how the
// controller sees what arrived in a session without asking the harness or ur.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// One request of a harness's own conversation: the session it names itself, and the words that came last from the
// person's side, a hook's among them.
type modelTurn struct {
	Session string
	Model   string
	// The names of the tools that the harness offers.
	Tools []string
	// Every text of the conversation, in order, the newest last.
	Texts []string
	// The texts of the last message or items that no answer of the model's follows.
	Last []string
	At   time.Time
}

// What the pretend model says: words, or a shell command that it wants to run.
type modelSays struct {
	Text    string
	Command string
}

// Answers a turn. It may take its time, as a model that works does.
type modelAnswer func(turn *modelTurn) *modelSays

type pretendModel struct {
	server *http.Server
	base   string

	stateLock sync.Mutex
	turns     []*modelTurn
	answer    modelAnswer
	log       *os.File
}

func newPretendModel(address string, log *os.File, answer modelAnswer) (*pretendModel, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	model := &pretendModel{base: "http://" + listener.Addr().String(), answer: answer, log: log}
	model.server = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: model}
	go model.server.Serve(listener)
	return model, nil
}

func (self *pretendModel) close() {
	self.server.Close()
}

// The turns of one session so far.
func (self *pretendModel) of(session string) []*modelTurn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	turns := []*modelTurn{}
	for _, turn := range self.turns {
		if turn.Session == session {
			turns = append(turns, turn)
		}
	}
	return turns
}

func (self *pretendModel) all() []*modelTurn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*modelTurn{}, self.turns...)
}

func (self *pretendModel) note(format string, args ...any) {
	if self.log != nil {
		fmt.Fprintf(self.log, time.Now().UTC().Format("15:04:05.000 ")+format+"\n", args...)
	}
}

func (self *pretendModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1")
	self.note("%s %s %d bytes", r.Method, r.URL.Path, len(body))
	switch {
	case r.Method == http.MethodPost && path == "/messages/count_tokens":
		writeJson(w, map[string]any{"input_tokens": 1 + len(body)/4})
	case r.Method == http.MethodPost && path == "/messages":
		self.messages(w, r, body)
	case r.Method == http.MethodPost && path == "/responses":
		self.responses(w, r, body)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"type":"error","error":{"type":"not_found_error","message":"no such thing here"}}`)
	}
}

func writeJson(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(value)
}

// The texts of a message's content, which is a string or a list of blocks.
func contentTexts(content json.RawMessage) []string {
	text := ""
	if json.Unmarshal(content, &text) == nil {
		return []string{text}
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	json.Unmarshal(content, &blocks)
	texts := []string{}
	for _, block := range blocks {
		if block.Text != "" {
			texts = append(texts, block.Text)
		}
	}
	return texts
}

type modelMessage struct {
	Type    string          `json:"type"`
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// The conversation's texts, and those after the model's last answer.
func conversation(messages []*modelMessage) (texts []string, last []string) {
	for _, message := range messages {
		if message.Role == "assistant" {
			last = nil
			continue
		}
		found := contentTexts(message.Content)
		texts = append(texts, found...)
		last = append(last, found...)
	}
	return texts, last
}

// Keeps a turn and asks for its answer.
func (self *pretendModel) take(turn *modelTurn) *modelSays {
	turn.At = time.Now()
	self.stateLock.Lock()
	self.turns = append(self.turns, turn)
	self.stateLock.Unlock()
	return self.answer(turn)
}

// A tool as each API lists it.
type modelTool struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

func toolNames(tools []*modelTool) []string {
	names := []string{}
	for _, tool := range tools {
		if tool.Name != "" {
			names = append(names, tool.Name)
		} else {
			names = append(names, tool.Type)
		}
	}
	return names
}

// The Messages API. A request without tools is one of the harness's own, such as for a title, and no turn.
func (self *pretendModel) messages(w http.ResponseWriter, r *http.Request, body []byte) {
	request := struct {
		Model    string          `json:"model"`
		Stream   bool            `json:"stream"`
		Tools    []*modelTool    `json:"tools"`
		Messages []*modelMessage `json:"messages"`
		Metadata struct {
			UserId string `json:"user_id"`
		} `json:"metadata"`
	}{}
	if err := json.Unmarshal(body, &request); err != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	says := &modelSays{Text: "ok"}
	if 0 < len(request.Tools) {
		session := r.Header.Get("X-Claude-Code-Session-Id")
		if session == "" {
			user := struct {
				SessionId string `json:"session_id"`
			}{}
			json.Unmarshal([]byte(request.Metadata.UserId), &user)
			session = user.SessionId
		}
		turn := &modelTurn{Session: session, Model: request.Model, Tools: toolNames(request.Tools)}
		turn.Texts, turn.Last = conversation(request.Messages)
		says = self.take(turn)
	}
	block, begun, delta, reason := map[string]any{"type": "text", "text": says.Text}, map[string]any{"type": "text", "text": ""},
		map[string]any{"type": "text_delta", "text": says.Text}, "end_turn"
	if says.Command != "" {
		input := map[string]any{"command": says.Command, "description": "Run it"}
		encoded, _ := json.Marshal(input)
		id := "toolu_" + randomText(24)
		block, begun, delta, reason = map[string]any{"type": "tool_use", "id": id, "name": "Bash", "input": input},
			map[string]any{"type": "tool_use", "id": id, "name": "Bash", "input": map[string]any{}},
			map[string]any{"type": "input_json_delta", "partial_json": string(encoded)}, "tool_use"
	}
	usage := map[string]any{"input_tokens": 1 + len(body)/4, "output_tokens": 1 + len(says.Text)/4, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
	message := map[string]any{"id": "msg_" + randomText(24), "type": "message", "role": "assistant", "model": request.Model,
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": usage}
	if !request.Stream {
		message["content"], message["stop_reason"] = []any{block}, reason
		writeJson(w, message)
		return
	}
	events := newEventWriter(w)
	events.send("message_start", map[string]any{"message": message})
	events.send("content_block_start", map[string]any{"index": 0, "content_block": begun})
	events.send("content_block_delta", map[string]any{"index": 0, "delta": delta})
	events.send("content_block_stop", map[string]any{"index": 0})
	events.send("message_delta", map[string]any{"delta": map[string]any{"stop_reason": reason, "stop_sequence": nil}, "usage": usage})
	events.send("message_stop", map[string]any{})
}

// The Responses API, as Codex asks it.
func (self *pretendModel) responses(w http.ResponseWriter, r *http.Request, body []byte) {
	request := struct {
		Model string          `json:"model"`
		Tools []*modelTool    `json:"tools"`
		Input []*modelMessage `json:"input"`
	}{}
	if err := json.Unmarshal(body, &request); err != nil {
		self.note("unreadable: %v, encoding %q", err, r.Header.Get("Content-Encoding"))
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	session := ""
	for _, name := range []string{"session_id", "session-id", "thread_id", "thread-id", "conversation_id"} {
		if session = r.Header.Get(name); session != "" {
			break
		}
	}
	says := &modelSays{Text: "ok"}
	if 0 < len(request.Tools) {
		turn := &modelTurn{Session: session, Model: request.Model, Tools: toolNames(request.Tools)}
		turn.Texts, turn.Last = conversation(request.Input)
		says = self.take(turn)
	}
	id := "resp_" + randomText(24)
	part := map[string]any{"type": "output_text", "text": says.Text, "annotations": []any{}}
	item := map[string]any{"id": "msg_" + randomText(24), "type": "message", "role": "assistant", "status": "completed", "content": []any{part}}
	begun := map[string]any{"id": item["id"], "type": "message", "role": "assistant", "status": "in_progress", "content": []any{}}
	if says.Command != "" {
		arguments, _ := json.Marshal(map[string]any{"cmd": says.Command})
		item = map[string]any{"id": "fc_" + randomText(24), "type": "function_call", "call_id": "call_" + randomText(24), "name": "exec_command", "arguments": string(arguments), "status": "completed"}
		begun = map[string]any{"id": item["id"], "type": "function_call", "call_id": item["call_id"], "name": "exec_command", "arguments": "", "status": "in_progress"}
	}
	response := map[string]any{"id": id, "object": "response", "status": "in_progress", "model": request.Model, "output": []any{}}
	events := newEventWriter(w)
	events.send("response.created", map[string]any{"response": response})
	events.send("response.output_item.added", map[string]any{"output_index": 0, "item": begun})
	if says.Command == "" {
		events.send("response.output_text.delta", map[string]any{"item_id": item["id"], "output_index": 0, "content_index": 0, "delta": says.Text})
	}
	events.send("response.output_item.done", map[string]any{"output_index": 0, "item": item})
	response["status"], response["output"] = "completed", []any{item}
	response["usage"] = map[string]any{"input_tokens": 1 + len(body)/4, "output_tokens": 1 + len(says.Text)/4, "total_tokens": 2 + len(body)/4 + len(says.Text)/4,
		"input_tokens_details": map[string]any{"cached_tokens": 0}, "output_tokens_details": map[string]any{"reasoning_tokens": 0}}
	events.send("response.completed", map[string]any{"response": response})
}

// Server-sent events, each with its own name as its type.
type eventWriter struct {
	w        http.ResponseWriter
	sequence int
}

func newEventWriter(w http.ResponseWriter) *eventWriter {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	return &eventWriter{w: w}
}

func (self *eventWriter) send(name string, event map[string]any) {
	event["type"], event["sequence_number"] = name, self.sequence
	self.sequence++
	encoded, err := json.Marshal(event)
	if err != nil {
		return
	}
	fmt.Fprintf(self.w, "event: %s\ndata: %s\n\n", name, encoded)
	if flusher, ok := self.w.(http.Flusher); ok {
		flusher.Flush()
	}
}
