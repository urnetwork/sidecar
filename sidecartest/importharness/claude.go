package importharness

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
)

// Claude Code's side of stream-json.
type claude struct {
	program   *Program
	wire      *wire
	responses int
	requests  int
	begun     bool
}

// Whether argv has Claude Code speak stream-json and ask on its own output.
func claudeServes(argv []string) bool {
	return hasFlag(argv, "--input-format", "stream-json") && hasFlag(argv, "--output-format", "stream-json") &&
		hasFlag(argv, "--permission-prompt-tool", "stdio") && hasFlag(argv, "--permission-mode", "manual")
}

// Keeps the answers to its own requests and an interrupt from the lines.
func (self *wire) claude(line map[string]json.RawMessage) bool {
	switch member[string](line, "type") {
	case "control_response":
		response := member[map[string]json.RawMessage](line, "response")
		self.answered(member[string](response, "request_id"), response["response"])
		return true
	case "control_request":
		if member[string](member[map[string]json.RawMessage](line, "request"), "subtype") == "interrupt" {
			self.stopAsked(member[string](line, "request_id"))
			return true
		}
	}
	return false
}

func (self *claude) run() error {
	for {
		select {
		case <-self.wire.ctx.Done():
			return nil
		case id := <-self.wire.stop:
			// nothing runs
			self.success(id, map[string]any{"still_queued": []string{}})
		case line, ok := <-self.wire.lines:
			if !ok {
				return nil
			}
			switch member[string](line, "type") {
			case "control_request":
				self.initialize(member[string](line, "request_id"))
			case "user":
				message := member[string](member[map[string]json.RawMessage](line, "message"), "content")
				self.program.got(message)
				if err := self.turn(message); err != nil {
					return err
				}
			}
		}
	}
}

func (self *claude) success(id string, response any) {
	self.wire.write(map[string]any{"type": "control_response", "response": map[string]any{"subtype": "success", "request_id": id, "response": response}})
}

func (self *claude) initialize(id string) {
	commands := []any{map[string]any{"name": "compact", "description": "Clears the conversation but keeps a summary", "argumentHint": "", "builtin": true}}
	for _, command := range self.program.Commands {
		row := map[string]any{"name": command.Name, "description": command.About, "argumentHint": ""}
		if plugin, _, ok := strings.Cut(command.Name, ":"); ok {
			row["description"] = "(" + plugin + ") " + command.About
		} else {
			row["description"], row["source"], row["descriptionEnding"] = command.About+" (user)", "user", " (user)"
		}
		if command.Builtin {
			row["builtin"] = true
		}
		commands = append(commands, row)
	}
	self.success(id, map[string]any{"commands": commands, "output_style": "default", "claude_code_version": "2.1.355", "current_permission_mode": "default"})
}

func (self *claude) stream(event map[string]any) {
	self.wire.write(map[string]any{"type": "stream_event", "event": event, "parent_tool_use_id": nil, "session_id": "standin"})
}

func (self *claude) user(content any) {
	self.wire.write(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": content}, "parent_tool_use_id": nil, "session_id": "standin"})
}

func (self *claude) toolResult(id string, text string, isError bool) {
	self.user([]any{map[string]any{"type": "tool_result", "tool_use_id": id, "content": text, "is_error": isError}})
}

// Runs one message to its result.
func (self *claude) turn(message string) error {
	if !self.begun {
		self.begun = true
		self.wire.write(map[string]any{"type": "system", "subtype": "init", "permissionMode": cmp.Or(self.program.Mode, "default"), "session_id": "standin", "claude_code_version": "2.1.355"})
	}
	said, failed := "", ""
	for _, step := range self.program.Script(message) {
		if 0 < step.Exit {
			return exitError(step.Exit - 1)
		}
		if step.Fail != "" {
			failed = step.Fail
			break
		}
		self.wire.write(map[string]any{"type": "system", "subtype": "status", "status": "requesting", "session_id": "standin"})
		if err := self.step(step); err == errStopped {
			self.user([]any{map[string]any{"type": "text", "text": "[Request interrupted by user]"}})
			self.result(map[string]any{"subtype": "error_during_execution", "is_error": true, "errors": []string{"[ede_diagnostic] stop_reason=tool_use"}, "terminal_reason": "aborted_tools"})
			return nil
		} else if err != nil {
			return nil
		}
		said = cmp.Or(step.Say, said)
	}
	if failed != "" {
		self.result(map[string]any{"subtype": "success", "is_error": true, "result": failed, "terminal_reason": "completed"})
		return nil
	}
	self.result(map[string]any{"subtype": "success", "is_error": false, "result": said, "terminal_reason": "completed"})
	return nil
}

func (self *claude) result(event map[string]any) {
	event["type"], event["session_id"] = "result", "standin"
	self.wire.write(event)
}

// One response of the model's: its blocks, each whole before its stop, then its calls in order. A lone call's prompt
// comes before the message's own stop.
func (self *claude) step(step *Step) error {
	self.responses += 1
	id := fmt.Sprintf("msg_%d", self.responses)
	message := func(block map[string]any) map[string]any {
		return map[string]any{"type": "assistant", "message": map[string]any{"id": id, "type": "message", "role": "assistant", "content": []any{block}, "stop_reason": nil},
			"parent_tool_use_id": nil, "session_id": "standin"}
	}
	self.stream(map[string]any{"type": "message_start", "message": map[string]any{"id": id, "type": "message", "role": "assistant", "content": []any{}}})
	index := 0
	block := func(whole map[string]any, empty map[string]any, deltas ...map[string]any) {
		self.stream(map[string]any{"type": "content_block_start", "index": index, "content_block": empty})
		for _, delta := range deltas {
			self.stream(map[string]any{"type": "content_block_delta", "index": index, "delta": delta})
		}
		self.wire.write(message(whole))
		self.stream(map[string]any{"type": "content_block_stop", "index": index})
		index += 1
	}
	if step.Think != "" {
		block(map[string]any{"type": "thinking", "thinking": step.Think}, map[string]any{"type": "thinking", "thinking": ""},
			map[string]any{"type": "thinking_delta", "thinking": step.Think})
	}
	if step.Say != "" {
		half := len([]rune(step.Say)) / 2
		block(map[string]any{"type": "text", "text": step.Say}, map[string]any{"type": "text", "text": ""},
			map[string]any{"type": "text_delta", "text": string([]rune(step.Say)[:half])}, map[string]any{"type": "text_delta", "text": string([]rune(step.Say)[half:])})
	}
	calls := step.Calls
	if 0 < len(step.Ask) {
		calls = append(calls, &Call{Tool: "AskUserQuestion", Input: claudeQuestions(step.Ask), Permission: true})
	}
	ids := []string{}
	for i, call := range calls {
		ids = append(ids, fmt.Sprintf("toolu_%d_%d", self.responses, i))
		block(map[string]any{"type": "tool_use", "id": ids[i], "name": call.Tool, "input": call.Input},
			map[string]any{"type": "tool_use", "id": ids[i], "name": call.Tool, "input": map[string]any{}},
			map[string]any{"type": "input_json_delta", "partial_json": string(call.Input)})
	}
	end := func() {
		self.stream(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": map[bool]string{true: "tool_use", false: "end_turn"}[0 < len(calls)]}, "usage": map[string]any{"output_tokens": 5}})
		self.stream(map[string]any{"type": "message_stop"})
	}
	if len(calls) != 1 {
		end()
	}
	for i, call := range calls {
		var before func()
		if len(calls) == 1 {
			before = end
		}
		if err := self.call(ids[i], call, before); err != nil {
			return err
		}
	}
	if step.Wait {
		select {
		case id := <-self.wire.stop:
			self.program.stopped()
			self.success(id, map[string]any{"still_queued": []string{}})
			return errStopped
		case <-self.wire.ctx.Done():
			return self.wire.ctx.Err()
		}
	}
	return nil
}

// One call: its prompt where it needs one, then its result. asked runs once the prompt is out.
func (self *claude) call(id string, call *Call, asked func()) error {
	if !call.Permission {
		if asked != nil {
			asked()
		}
		self.toolResult(id, call.Output, call.Failed)
		return nil
	}
	self.requests += 1
	request := fmt.Sprintf("standin-%d", self.requests)
	answered := self.wire.await(request)
	self.wire.write(map[string]any{"type": "control_request", "request_id": request, "request": map[string]any{
		"subtype": "can_use_tool", "tool_name": call.Tool, "display_name": call.Tool, "input": call.Input, "tool_use_id": id,
		"permission_suggestions": []any{map[string]any{"type": "addRules", "behavior": "allow", "destination": "localSettings"}},
	}})
	if asked != nil {
		asked()
	}
	select {
	case answer := <-answered:
		decision := struct {
			Behavior     string          `json:"behavior"`
			Message      string          `json:"message"`
			UpdatedInput json.RawMessage `json:"updatedInput"`
		}{}
		_ = json.Unmarshal(answer, &decision)
		allowed := decision.Behavior == "allow"
		if call.Tool == "AskUserQuestion" {
			answers := member[map[string]string](member[map[string]json.RawMessage](map[string]json.RawMessage{"input": decision.UpdatedInput}, "input"), "answers")
			self.program.decided(&Decision{Tool: "question", Allowed: allowed, Why: decision.Message, Answers: answers})
			if allowed {
				said, _ := json.Marshal(answers)
				self.toolResult(id, "Your questions have been answered: "+string(said), false)
				return nil
			}
		} else {
			self.program.decided(&Decision{Tool: call.Tool, Allowed: allowed, Why: decision.Message})
		}
		if !allowed {
			self.toolResult(id, decision.Message, true)
			return nil
		}
		self.toolResult(id, call.Output, call.Failed)
		return nil
	case stop := <-self.wire.stop:
		self.program.stopped()
		self.wire.write(map[string]any{"type": "control_cancel_request", "request_id": request})
		self.success(stop, map[string]any{"still_queued": []string{}})
		self.toolResult(id, "The user doesn't want to proceed with this tool use. The tool use was rejected.", true)
		return errStopped
	case <-self.wire.ctx.Done():
		return self.wire.ctx.Err()
	}
}

// The input of an AskUserQuestion call.
func claudeQuestions(questions []*Question) json.RawMessage {
	rows := []any{}
	for _, question := range questions {
		rows = append(rows, map[string]any{"question": question.Question, "header": question.Header, "multiSelect": question.Multi, "options": question.Options})
	}
	input, _ := json.Marshal(map[string]any{"questions": rows})
	return input
}
