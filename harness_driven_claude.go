//go:build !ios_extension && !sidecar_http && !js

// Claude Code as a driven harness (DESIGN-COMPUTE §43.11): `claude -p` with stream-json in and out, checked against
// 2.1.355.
//
//	in    {"type":"user","message":{"role":"user","content":<text>}}, one for each message; control requests: initialize,
//	      which answers the commands, and interrupt; and an answer to each of its own control requests
//	out   stream_event, the model's stream; assistant, one content block whole, before its content_block_stop; user, the
//	      results of its tools; control_request, can_use_tool, for each call that needs a permission and for its own
//	      questions, answered by the changed input; control_cancel_request, which takes one back; and result, the
//	      turn's end
//	mode  manual, so each call that needs approval is asked. A session in a mode that would decide by itself is ended
//	none  what a subagent says stays inside the call that started it, though its prompts reach the person all the same
//	own   nothing on its lines names the message a turn is for. Its turns come one after another, and a result lists the
//	      model's messages its turn began, so a turn of its own whose first began before the person's message went out is
//	      told apart to its end. One that begins after that is not
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The permission modes in which Claude Code asks about each call its settings do not already allow.
var harnessClaudeAskModes = []string{"", "default", "manual", "plan"}

// See harnessDrivenLink.
type harnessClaudeLink struct {
	driven *HarnessDriven

	stateLock sync.Mutex
	requests  uint64
	// the control requests with no answer yet
	waiting map[string]chan *harnessClaudeResponse
	turn    *harnessDrivenTurn
	ended   chan error
	// the messages whose text came as a stream, and whether the turn has shown any
	streamed map[string]bool
	source   string
	shown    bool
	// the model's message that began while no message of the person's was being worked on, "" once its turn ended
	strayId string
}

// A link to driven with no request waiting.
func newHarnessClaudeLink(driven *HarnessDriven) *harnessClaudeLink {
	return &harnessClaudeLink{driven: driven, waiting: map[string]chan *harnessClaudeResponse{}, streamed: map[string]bool{}}
}

// One line of its output, the members read here.
type harnessClaudeEvent struct {
	Type      string                 `json:"type"`
	Subtype   string                 `json:"subtype"`
	RequestId string                 `json:"request_id"`
	Request   *harnessClaudeRequest  `json:"request"`
	Response  *harnessClaudeResponse `json:"response"`
	// Set on what a subagent does inside a call.
	ParentToolUseId *string               `json:"parent_tool_use_id"`
	Event           *harnessClaudeStream  `json:"event"`
	Message         *harnessClaudeMessage `json:"message"`
	PermissionMode  string                `json:"permissionMode"`
	IsError         bool                  `json:"is_error"`
	Result          string                `json:"result"`
	Errors          []string              `json:"errors"`
	// Of a result: the model's messages its turn began.
	BegunMessageIds []string `json:"begun_message_ids"`
}

// A control request of its own.
type harnessClaudeRequest struct {
	Subtype   string          `json:"subtype"`
	ToolName  string          `json:"tool_name"`
	Input     json.RawMessage `json:"input"`
	ToolUseId string          `json:"tool_use_id"`
}

// Its answer to a control request.
type harnessClaudeResponse struct {
	Subtype   string `json:"subtype"`
	RequestId string `json:"request_id"`
	Error     string `json:"error"`
	Response  struct {
		Commands []*harnessClaudeCommand `json:"commands"`
	} `json:"response"`
}

// One command it lists: its own, sidecar's or the pack's.
type harnessClaudeCommand struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// where the command comes from, as the description ends with it
	DescriptionEnding string `json:"descriptionEnding"`
	Builtin           bool   `json:"builtin"`
}

// One event of the model's stream.
type harnessClaudeStream struct {
	Type    string `json:"type"`
	Message struct {
		Id string `json:"id"`
	} `json:"message"`
	Delta struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		Thinking string `json:"thinking"`
	} `json:"delta"`
}

// An assistant's or a user's message, its content text or blocks.
type harnessClaudeMessage struct {
	Id      string          `json:"id"`
	Content json.RawMessage `json:"content"`
}

// One content block.
type harnessClaudeBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	Id        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseId string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

// The content's blocks, a text as one of them.
func harnessClaudeBlocks(content json.RawMessage) []*harnessClaudeBlock {
	var text string
	if json.Unmarshal(content, &text) == nil {
		return []*harnessClaudeBlock{{Type: "text", Text: text}}
	}
	blocks := []*harnessClaudeBlock{}
	if json.Unmarshal(content, &blocks) != nil {
		return nil
	}
	return slices.DeleteFunc(blocks, func(block *harnessClaudeBlock) bool { return block == nil })
}

// The text of a result's content, anything else named by its kind.
func harnessClaudeText(content json.RawMessage) string {
	texts := []string{}
	for _, block := range harnessClaudeBlocks(content) {
		if block.Type == "text" {
			texts = append(texts, block.Text)
		} else {
			texts = append(texts, "["+block.Type+"]")
		}
	}
	return strings.Join(texts, "\n")
}

// See harnessDrivenLink. Only the user's own settings load, with the ones `ur install claude --gateway` wrote; only the
// servers its list names start.
func (self *harnessClaudeLink) command() []string {
	home := strings.TrimSuffix(self.driven.start.Home, "/")
	return []string{"claude", "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
		"--include-partial-messages", "--setting-sources", "user", "--settings", home + "/.claude/ur-settings.json",
		"--strict-mcp-config", "--mcp-config", home + "/.claude.json", "--permission-mode", "manual",
		"--permission-prompt-tool", "stdio", "--model", self.driven.start.Model}
}

// See harnessDrivenLink: none that names another account, address, model or settings folder.
func (self *harnessClaudeLink) takes(name string) bool {
	return !strings.HasPrefix(name, "ANTHROPIC_") && !strings.HasPrefix(name, "CLAUDE")
}

// See harnessDrivenLink: nothing starts a turn, or an update, by itself.
func (self *harnessClaudeLink) environment() map[string]string {
	return map[string]string{
		"CLAUDE_CODE_DISABLE_BACKGROUND_TASKS":     "1",
		"CLAUDE_CODE_DISABLE_CRON":                 "1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"DISABLE_AUTOUPDATER":                      "1",
	}
}

// Sends a control request and answers where its answer comes.
func (self *harnessClaudeLink) request(subtype string) (<-chan *harnessClaudeResponse, error) {
	answered := make(chan *harnessClaudeResponse, 1)
	self.stateLock.Lock()
	self.requests += 1
	id := "sidecar-" + strconv.FormatUint(self.requests, 10)
	self.waiting[id] = answered
	self.stateLock.Unlock()
	return answered, self.driven.write(map[string]any{"type": "control_request", "request_id": id, "request": map[string]any{"subtype": subtype}})
}

// See harnessDrivenLink.
func (self *harnessClaudeLink) open(ctx context.Context) ([]*harnessDrivenCommand, error) {
	answered, err := self.request("initialize")
	if err != nil {
		return nil, err
	}
	select {
	case response := <-answered:
		if response.Subtype != "success" {
			return nil, fmt.Errorf("%w: %s", ErrHarnessDrivenRefused, harnessDrivenLine(response.Error))
		}
		listed := []*harnessDrivenCommand{}
		for _, command := range response.Response.Commands {
			if command == nil || command.Builtin {
				continue
			}
			about := strings.TrimSuffix(command.Description, command.DescriptionEnding)
			// a plugin's command names its plugin before its line, and in its own name
			if plugin, _, ok := strings.Cut(command.Name, ":"); ok {
				about = strings.TrimPrefix(about, "("+plugin+") ")
			}
			listed = append(listed, &harnessDrivenCommand{full: command.Name, about: about})
		}
		return harnessDrivenCommands(listed, self.driven.settings.CommandAboutCharCount), nil
	case <-self.driven.done:
		return nil, self.driven.ended()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// See harnessDrivenLink.
func (self *harnessClaudeLink) begin(text string, turn *harnessDrivenTurn) (<-chan error, error) {
	if command, rest := self.driven.command(text); command != nil {
		text = "/" + command.full + rest
	}
	ended := make(chan error, 1)
	self.stateLock.Lock()
	self.turn, self.ended, self.shown = turn, ended, false
	self.stateLock.Unlock()
	return ended, self.driven.write(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": text}})
}

// See harnessDrivenLink.
func (self *harnessClaudeLink) stop() {
	if _, err := self.request("interrupt"); err != nil {
		self.driven.harness.log.Infof("[harness]claude was not asked to stop: %v", err)
	}
}

// The turn under way, nil for none.
func (self *harnessClaudeLink) current() *harnessDrivenTurn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.turn
}

// See harnessDrivenLink.
func (self *harnessClaudeLink) receive(line []byte) error {
	event := &harnessClaudeEvent{}
	if err := json.Unmarshal(line, event); err != nil {
		return errors.New("a line that is no event")
	}
	switch event.Type {
	case "control_response":
		self.answered(event.Response)
		return nil
	case "control_request":
		self.asked(event)
		return nil
	case "control_cancel_request":
		if turn := self.current(); turn != nil {
			turn.withdraw(event.RequestId)
		}
		return nil
	case "system":
		if !slices.Contains(harnessClaudeAskModes, event.PermissionMode) {
			return fmt.Errorf("it runs in the mode %q, in which it decides by itself what it may do", harnessDrivenLine(event.PermissionMode))
		}
		return nil
	case "result":
		stray := self.strayId != "" && slices.Contains(event.BegunMessageIds, self.strayId)
		self.strayId = ""
		if !stray {
			self.finished(event)
		}
		return nil
	}
	turn := self.current()
	if event.ParentToolUseId != nil {
		return nil
	}
	if turn == nil {
		if event.Type == "stream_event" && event.Event != nil && event.Event.Type == "message_start" {
			// a turn nobody's message started spends without the person knowing, and has nobody to answer to
			self.strayId = event.Event.Message.Id
			self.answer(func() error {
				self.stop()
				return nil
			})
		}
		return nil
	}
	if self.strayId != "" {
		// it goes on until it is stopped, and the person's message waits for that
		return nil
	}
	switch {
	case event.Type == "stream_event" && event.Event != nil:
		self.stream(turn, event.Event)
	case event.Type == "assistant" && event.Message != nil:
		self.message(turn, event.Message)
	case event.Type == "user" && event.Message != nil:
		for _, block := range harnessClaudeBlocks(event.Message.Content) {
			if block.Type == "tool_result" {
				turn.result(block.ToolUseId, harnessClaudeText(block.Content), block.IsError)
			}
		}
	}
	return nil
}

// Hands a control response to the request that waits for it. One nobody waits for is dropped.
func (self *harnessClaudeLink) answered(response *harnessClaudeResponse) {
	if response == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if answered := self.waiting[response.RequestId]; answered != nil {
		delete(self.waiting, response.RequestId)
		answered <- response
	}
}

// The model's text as it comes. Only the reader's goroutine uses source, streamed and strayId.
func (self *harnessClaudeLink) stream(turn *harnessDrivenTurn, event *harnessClaudeStream) {
	switch event.Type {
	case "message_start":
		self.source = event.Message.Id
		self.streamed = map[string]bool{self.source: true}
	case "content_block_delta":
		switch event.Delta.Type {
		case "text_delta":
			turn.delta(self.source, HarnessPiBlockText, event.Delta.Text)
		case "thinking_delta":
			turn.delta(self.source, HarnessPiBlockThinking, event.Delta.Thinking)
		}
		self.shown = true
	}
}

// One whole block of the model's: a call, or text that never came as a stream, such as a failure's.
func (self *harnessClaudeLink) message(turn *harnessDrivenTurn, message *harnessClaudeMessage) {
	for _, block := range harnessClaudeBlocks(message.Content) {
		switch block.Type {
		case "tool_use":
			turn.call(message.Id, &HarnessPiToolCall{Id: block.Id, Name: block.Name, Arguments: block.Input})
		case "text":
			if !self.streamed[message.Id] {
				turn.delta(message.Id, HarnessPiBlockText, block.Text)
				self.shown = true
			}
		}
	}
}

// The turn's end. A command that answers without the model says what it did in the result alone.
func (self *harnessClaudeLink) finished(event *harnessClaudeEvent) {
	self.stateLock.Lock()
	turn, ended := self.turn, self.ended
	self.turn, self.ended = nil, nil
	self.stateLock.Unlock()
	if turn == nil {
		return
	}
	// a failed turn's message stays in the conversation, too
	turn.took()
	if event.IsError || event.Subtype != "success" {
		said := event.Result
		if said == "" {
			said = strings.Join(event.Errors, "; ")
		}
		if said == "" {
			said = event.Subtype
		}
		ended <- fmt.Errorf("the harness's turn failed: %s", harnessDrivenCut(harnessDrivenLine(turn.agent.run.checkedText(said)), harnessDrivenQuestionCharCount))
		return
	}
	if !self.shown {
		turn.delta("result", HarnessPiBlockText, event.Result)
	}
	ended <- nil
}

// Answers one of its control requests: a permission or its own questions.
func (self *harnessClaudeLink) asked(event *harnessClaudeEvent) {
	id, request := event.RequestId, event.Request
	if request == nil || request.Subtype != "can_use_tool" {
		self.answer(func() error {
			return self.driven.write(map[string]any{"type": "control_response", "response": map[string]any{
				"subtype": "error", "request_id": id, "error": "sidecar answers permission prompts alone",
			}})
		})
		return
	}
	decide := func(allowed bool, input any, why string) error {
		decision := map[string]any{"behavior": "deny", "message": why}
		if allowed {
			decision = map[string]any{"behavior": "allow", "updatedInput": input}
		}
		return self.driven.write(map[string]any{"type": "control_response", "response": map[string]any{
			"subtype": "success", "request_id": id, "response": decision,
		}})
	}
	turn := self.current()
	switch {
	case turn == nil || self.strayId != "":
		self.answer(func() error {
			return decide(false, nil, "No message is being worked on, so nobody was asked and it was denied.")
		})
	case harnessClaudeOwnTool(request.ToolName):
		// sidecar's own tools ask the person themselves, at the socket they act through
		self.answer(func() error { return decide(true, request.Input, "") })
	case request.ToolName == "AskUserQuestion":
		turn.ask(self.questions(id, request.Input, turn.agent.run.checkedText, decide))
	default:
		turn.ask(newHarnessDrivenPermission(id, harnessClaudeAct(request, self.driven.settings.ToolNameCharCount), turn.agent.run.checkedText, func(allowed bool, why string) error {
			return decide(allowed, request.Input, why)
		}))
	}
}

// Answers a request nobody is asked about, beside receive (HarnessDriven.answer).
func (self *harnessClaudeLink) answer(write func() error) {
	self.driven.answer(write, self.log)
}

// Notes an answer that did not reach the harness, whose end says so to the person.
func (self *harnessClaudeLink) log(err error) {
	if err != nil {
		self.driven.harness.log.Infof("[harness]claude did not get an answer: %v", err)
	}
}

// Whether a call is of a tool of sidecar's own server, named "ur". Claude Code writes a server and its tool as one name, so
// a pack's server "ur_" or "ur__x" would read as a tool of ours; none of ours starts with an underscore or holds two.
func harnessClaudeOwnTool(name string) bool {
	tool, own := strings.CutPrefix(name, "mcp__ur__")
	return own && tool != "" && !strings.HasPrefix(tool, "_") && !strings.Contains(tool, "__")
}

// What a call would do, by its tool, whose name shows with toolNameCharCount characters at most.
func harnessClaudeAct(request *harnessClaudeRequest, toolNameCharCount int) *harnessDrivenAct {
	act := &harnessDrivenAct{}
	switch request.ToolName {
	case "Bash":
		act.wants = "Claude Code wants to run a command."
		members := map[string]json.RawMessage{}
		var command string
		if json.Unmarshal(request.Input, &members) == nil && json.Unmarshal(members["command"], &command) == nil {
			// the model's own words about the command are no part of what runs
			delete(members, "command")
			delete(members, "description")
			act.shown = command
			if 0 < len(members) {
				rest, _ := json.Marshal(members)
				more, _ := harnessDrivenArguments(rest)
				act.shown += "\n" + more
			}
			return act
		}
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		act.wants = "Claude Code wants to change a file."
		act.shown, act.contents = harnessDrivenArguments(request.Input, "content", "old_string", "new_string", "edits", "new_source")
		return act
	case "ExitPlanMode":
		// what it does after is asked for step by step all the same
		act.wants, act.shown = "Claude Code wants to start on its plan.", "The plan, whole in the conversation:"
		_, act.contents = harnessDrivenArguments(request.Input, "plan")
		return act
	case "WebFetch", "WebSearch":
		act.wants = "Claude Code wants to use the web."
	default:
		act.wants = "Claude Code wants to use " + harnessDrivenCut(harnessDrivenLine(request.ToolName), toolNameCharCount) + "."
	}
	act.shown, _ = harnessDrivenArguments(request.Input)
	if act.shown == "" {
		act.shown = request.ToolName
	}
	return act
}

// The prompt for its AskUserQuestion, answered by the call's own input with the answers in it.
func (self *harnessClaudeLink) questions(id string, input json.RawMessage, check func(text string) string, decide func(allowed bool, input any, why string) error) *harnessDrivenAsk {
	call := struct {
		Questions []struct {
			Question    string `json:"question"`
			Header      string `json:"header"`
			MultiSelect bool   `json:"multiSelect"`
			Options     []struct {
				Label       string `json:"label"`
				Description string `json:"description"`
				Preview     string `json:"preview"`
			} `json:"options"`
		} `json:"questions"`
	}{}
	members := map[string]json.RawMessage{}
	asked, texts := []harnessDrivenQuestion{}, []string{}
	if json.Unmarshal(input, &call) == nil && json.Unmarshal(input, &members) == nil {
		for _, one := range call.Questions {
			question := harnessDrivenQuestion{question: one.Question, header: one.Header, multi: one.MultiSelect}
			for _, option := range one.Options {
				question.options = append(question.options, harnessDrivenOption{label: option.Label, description: option.Description, preview: option.Preview})
			}
			asked = append(asked, question)
			texts = append(texts, one.Question)
		}
	}
	slices.Sort(texts)
	if len(slices.Compact(texts)) != len(asked) {
		// its answers go by their questions' words, so two of the same can't both be answered
		asked = nil
	}
	return newHarnessDrivenQuestions(id, asked, check, func(answers [][]string, why string) error {
		if answers == nil {
			return decide(false, nil, why)
		}
		given := map[string]string{}
		for i, answer := range answers {
			given[asked[i].question] = strings.Join(answer, ", ")
		}
		// nothing the call itself says of the answers is kept
		delete(members, "annotations")
		answered := map[string]any{}
		for name, value := range members {
			answered[name] = value
		}
		answered["answers"] = given
		return decide(true, answered, "")
	})
}
