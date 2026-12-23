//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A single managed Antigravity stdio process (§46.7–9). The two session
// streams are demultiplexed by their returned ACP ids. Only an opaque
// session id and the originating device's one permission decision can
// cross between those sessions and the permission handler.
package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
)

// A JSON-RPC envelope. No untrusted diagnostic is copied into an error.
type googleAcpFrame struct {
	Version string `json:"jsonrpc"`
	// Nil for a notification. The agent numbers its own requests, and 0 is a number like any other.
	Id     *uint64         `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

// One message delivered to an active session, with only the task-facing
// fields retained. Unknown content cannot become a tool or authorization.
type googleAcpNotification struct {
	SessionId string `json:"sessionId"`
	Update    struct {
		Kind string `json:"sessionUpdate"`
		// One block in a message chunk, a list of them in a report of a tool call.
		Content json.RawMessage `json:"content"`
	} `json:"update"`
	ToolCall struct {
		Title string `json:"title"`
	} `json:"toolCall"`
	Options []struct {
		Id   string `json:"optionId"`
		Kind string `json:"kind"`
	} `json:"options"`
}

// The reader runs separately from the one writer so a cancelled run can
// interrupt its own prompt without consuming the other session's reply.
type googleAcp struct {
	stream   io.ReadWriteCloser
	maxBytes int
	ended    chan struct{}
	out      chan []byte
	endOnce  sync.Once

	stateLock sync.Mutex
	next      uint64
	calls     map[uint64]chan *googleAcpFrame
	sessions  map[string]*googlePlanTurn
}

// Start a bounded reader and writer. ACP protocol version 1 only.
func newGoogleAcp(ctx context.Context, stream io.ReadWriteCloser, maxBytes int) (*googleAcp, error) {
	if stream == nil || maxBytes <= 0 {
		return nil, ErrGooglePlanProtocol
	}
	client := &googleAcp{stream: stream, maxBytes: maxBytes, ended: make(chan struct{}), out: make(chan []byte),
		calls: map[uint64]chan *googleAcpFrame{}, sessions: map[string]*googlePlanTurn{}}
	go client.read()
	go client.write()
	var init struct {
		Version int `json:"protocolVersion"`
	}
	if err := client.call(ctx, "initialize", map[string]any{"protocolVersion": 1, "clientCapabilities": map[string]any{}}, &init); err != nil || init.Version != 1 {
		client.close()
		return nil, ErrGooglePlanProtocol
	}
	return client, nil
}

// A terminated process immediately releases every outstanding request.
func (self *googleAcp) close() {
	self.endOnce.Do(func() {
		close(self.ended)
		self.stream.Close()
	})
}

// No lock spans a stream write. A failed write ends the entire process.
func (self *googleAcp) write() {
	defer self.close()
	for {
		select {
		case <-self.ended:
			return
		case data := <-self.out:
			n, err := self.stream.Write(data)
			if err != nil || n != len(data) {
				return
			}
		}
	}
}

// Decode one JSON value per line, routing replies only to their caller.
func (self *googleAcp) read() {
	defer self.close()
	reader := bufio.NewScanner(self.stream)
	reader.Buffer(nil, self.maxBytes)
	for reader.Scan() {
		frame := &googleAcpFrame{}
		if err := json.Unmarshal(reader.Bytes(), frame); err != nil || frame.Version != "2.0" {
			return
		}
		if frame.Method == "" {
			if frame.Id == nil {
				return
			}
			self.stateLock.Lock()
			reply := self.calls[*frame.Id]
			delete(self.calls, *frame.Id)
			self.stateLock.Unlock()
			if reply != nil {
				reply <- frame
			}
			continue
		}
		var notice googleAcpNotification
		if json.Unmarshal(frame.Params, &notice) != nil || notice.SessionId == "" {
			return
		}
		self.stateLock.Lock()
		turn := self.sessions[notice.SessionId]
		self.stateLock.Unlock()
		switch frame.Method {
		case "session/update":
			if turn != nil && !turn.update(notice.Update.Kind, notice.Update.Content) {
				return
			}
		case "session/request_permission":
			if frame.Id == nil {
				return
			}
			if turn == nil {
				// Its run was stopped while the request was on its way. The other run goes on.
				go self.answer(*frame.Id, map[string]string{"outcome": "cancelled"})
				continue
			}
			if !turn.beginPermission(*frame.Id) {
				return
			}
			go self.permission(*frame.Id, turn, &notice)
		default:
			// No file, shell, terminal or client initiated extension.
			if frame.Id != nil {
				return
			}
		}
	}
}

// Only options with a once kind can reach the permission answer. An
// offline or stopped person cannot be represented by a standing choice.
func (self *googleAcp) permission(id uint64, turn *googlePlanTurn, notice *googleAcpNotification) {
	once := map[string]string{}
	seen := map[string]bool{}
	for _, option := range notice.Options {
		if option.Id == "" || seen[option.Id] {
			self.close()
			return
		}
		seen[option.Id] = true
		if option.Kind == "allow_once" || option.Kind == "reject_once" {
			once[option.Kind] = option.Id
		}
	}
	outcome := map[string]string{"outcome": "cancelled"}
	if once["allow_once"] != "" && once["reject_once"] != "" {
		answer, err := turn.permission(notice.ToolCall.Title)
		if err == nil {
			kind := "reject_once"
			if answer {
				kind = "allow_once"
			}
			outcome = map[string]string{"outcome": "selected", "optionId": once[kind]}
		}
	}
	// The agent may ask for its next step as soon as it reads this answer.
	turn.endPermission()
	self.answer(id, outcome)
}

// Every request gets its answer, a stopped run's too, for as long as the process stands.
func (self *googleAcp) answer(id uint64, outcome map[string]string) {
	result, _ := json.Marshal(map[string]any{"outcome": outcome})
	if self.send(context.Background(), &googleAcpFrame{Version: "2.0", Id: &id, Result: result}) != nil {
		self.close()
	}
}

// Queue one complete frame while its caller and process both stand.
func (self *googleAcp) send(ctx context.Context, frame *googleAcpFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) >= self.maxBytes {
		return ErrGooglePlanProtocol
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.ended:
		return ErrGooglePlanProtocol
	case self.out <- append(raw, '\n'):
		return nil
	}
}

// A request and its response are linked before the first byte leaves.
func (self *googleAcp) call(ctx context.Context, method string, params any, result any) error {
	data, err := json.Marshal(params)
	if err != nil {
		return ErrGooglePlanProtocol
	}
	reply := make(chan *googleAcpFrame, 1)
	self.stateLock.Lock()
	self.next++
	id := self.next
	self.calls[id] = reply
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		delete(self.calls, id)
		self.stateLock.Unlock()
	}()
	if err := self.send(ctx, &googleAcpFrame{Version: "2.0", Id: &id, Method: method, Params: data}); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.ended:
		return ErrGooglePlanProtocol
	case response := <-reply:
		if len(response.Error) != 0 || len(response.Result) == 0 {
			return ErrGooglePlanProtocol
		}
		if result != nil && json.Unmarshal(response.Result, result) != nil {
			return ErrGooglePlanProtocol
		}
		return nil
	}
}

// Stop the session without waiting for the prompt to finish.
func (self *googleAcp) cancel(ctx context.Context, session string) error {
	data, _ := json.Marshal(map[string]string{"sessionId": session})
	return self.send(ctx, &googleAcpFrame{Version: "2.0", Method: "session/cancel", Params: data})
}

// The sole prompt shape. The task and the trusted origin are plain text.
func (self *googleAcp) prompt(ctx context.Context, session, text string) (*googleAcpResult, error) {
	result := &googleAcpResult{}
	err := self.call(ctx, "session/prompt", map[string]any{"sessionId": session,
		"prompt": []map[string]string{{"type": "text", "text": text}}}, result)
	return result, err
}

// Antigravity's own stop reason and actual token counts, with no price.
type googleAcpResult struct {
	Reason string `json:"stopReason"`
	Usage  struct {
		Input  int64 `json:"inputTokens"`
		Output int64 `json:"outputTokens"`
	} `json:"usage"`
}

// Open or load a thread in its isolated directory and bind exactly one
// MCP server to its run id. No client option can select auto or a shell.
func (self *googleAcp) attach(turn *googlePlanTurn, previous string) (string, error) {
	task := turn.task
	params := map[string]any{"cwd": turn.folder, "mcpServers": []map[string]any{{
		"name": "sidecar", "command": "ur", "args": []string{"mcp", "--harness", "agy", "--run", task.RunId.String()}, "env": []any{},
	}}}
	session := previous
	if session == "" {
		var created struct {
			SessionId string `json:"sessionId"`
		}
		if err := self.call(turn.ctx, "session/new", params, &created); err != nil || created.SessionId == "" {
			return "", ErrGooglePlanProtocol
		}
		session = created.SessionId
	} else {
		params["sessionId"] = previous
		if err := self.call(turn.ctx, "session/load", params, nil); err != nil {
			return "", err
		}
	}
	self.stateLock.Lock()
	if self.sessions[session] != nil {
		self.stateLock.Unlock()
		return "", ErrGooglePlanProtocol
	}
	self.sessions[session] = turn
	self.stateLock.Unlock()
	mode := "default"
	if task.AcceptEdits {
		mode = "accept-edits"
	}
	if err := self.call(turn.ctx, "session/set_mode", map[string]string{"sessionId": session, "modeId": mode}, nil); err != nil {
		self.detach(session)
		return "", err
	}
	for _, setting := range [][2]string{{"model", task.Model}, {"thinking", string(task.Effort)}} {
		if err := self.call(turn.ctx, "session/set_config_option", map[string]string{"sessionId": session, "configId": setting[0], "value": setting[1]}, nil); err != nil {
			self.detach(session)
			return "", err
		}
	}
	return session, nil
}

// An idle session accepts no further requests until loaded by its thread.
func (self *googleAcp) detach(session string) {
	self.stateLock.Lock()
	delete(self.sessions, session)
	self.stateLock.Unlock()
}
