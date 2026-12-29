package importharness

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Codex's side of app-server.
type codex struct {
	program   *Program
	wire      *wire
	workspace string
	turnId    string
	turns     int
	items     int
	requests  int
}

const codexThread = "standin-thread"

// Keeps the answers to its own requests and an interrupt from the lines.
func (self *wire) codex(line map[string]json.RawMessage) bool {
	method := member[string](line, "method")
	if method == "" {
		answer := line["result"]
		if len(answer) == 0 {
			answer = line["error"]
		}
		self.answered(string(line["id"]), answer)
		return true
	}
	if method == "turn/interrupt" {
		self.stopAsked(string(line["id"]))
		return true
	}
	return false
}

func (self *codex) result(id json.RawMessage, result any) {
	self.wire.write(map[string]any{"id": id, "result": result})
}

func (self *codex) notify(method string, params map[string]any) {
	params["threadId"], params["turnId"] = codexThread, self.turnId
	self.wire.write(map[string]any{"method": method, "params": params})
}

func (self *codex) run() error {
	for {
		select {
		case <-self.wire.ctx.Done():
			return nil
		case id := <-self.wire.stop:
			self.wire.write(map[string]any{"id": json.RawMessage(id), "error": map[string]any{"code": -32600, "message": "no active turn to interrupt"}})
		case line, ok := <-self.wire.lines:
			if !ok {
				return nil
			}
			params := member[map[string]json.RawMessage](line, "params")
			switch member[string](line, "method") {
			case "initialize":
				self.result(line["id"], map[string]any{"userAgent": "sidecar/0.179.0", "platformFamily": "unix", "platformOs": "linux"})
			case "skills/list":
				self.result(line["id"], map[string]any{"data": []any{map[string]any{"cwd": self.workspace, "skills": self.skills()}}})
			case "thread/start":
				self.workspace = member[string](params, "cwd")
				self.result(line["id"], map[string]any{"thread": map[string]any{"id": codexThread}, "model": params["model"], "modelProvider": params["modelProvider"],
					"cwd": params["cwd"], "approvalPolicy": params["approvalPolicy"], "approvalsReviewer": params["approvalsReviewer"],
					"sandbox": map[string]any{"type": "workspaceWrite", "writableRoots": []any{}, "networkAccess": false}})
			case "turn/start":
				if err := self.turn(line["id"], params); err != nil {
					return err
				}
				if self.program.Own && self.turns == 1 {
					if err := self.own(); err != nil {
						return nil
					}
				}
			}
		}
	}
}

func (self *codex) skills() []any {
	rows := []any{}
	for _, command := range self.program.Commands {
		scope, path := "user", command.Path
		if command.Builtin {
			scope = "system"
		}
		if path == "" {
			path = "/home/agent/.agents/skills/" + command.Name + "/SKILL.md"
		}
		rows = append(rows, map[string]any{"name": command.Name, "description": command.About, "path": path, "scope": scope, "enabled": true})
	}
	return rows
}

// Runs one message to its turn/completed.
func (self *codex) turn(id json.RawMessage, params map[string]json.RawMessage) error {
	self.turns += 1
	self.turnId = fmt.Sprintf("standin-turn-%d", self.turns)
	message := ""
	for _, input := range member[[]map[string]json.RawMessage](params, "input") {
		switch member[string](input, "type") {
		case "text":
			message = member[string](input, "text")
		case "skill":
			// the skill a message names comes beside its text
			message += " [skill " + member[string](input, "name") + " " + member[string](input, "path") + "]"
		}
	}
	self.program.got(message)
	text, _, _ := strings.Cut(message, " [skill ")
	steps := self.program.Script(text)
	if 0 < len(steps) && steps[0].Refuse != "" {
		self.wire.write(map[string]any{"id": id, "error": map[string]any{"code": -32000, "message": steps[0].Refuse}})
		return nil
	}
	self.result(id, map[string]any{"turn": map[string]any{"id": self.turnId, "items": []any{}, "status": "inProgress", "error": nil}})
	self.wire.write(map[string]any{"method": "turn/started", "params": map[string]any{"threadId": codexThread, "turn": map[string]any{"id": self.turnId, "status": "inProgress"}}})
	for _, step := range steps {
		if 0 < step.Exit {
			return exitError(step.Exit - 1)
		}
		if step.Fail != "" {
			self.completed("failed", map[string]any{"message": step.Fail})
			return nil
		}
		if err := self.step(step); err == errStopped {
			self.completed("interrupted", nil)
			return nil
		} else if err != nil {
			return nil
		}
	}
	self.completed("completed", nil)
	return nil
}

// A turn no message started, as a schedule of its own would: it speaks, asks for a command and works until it is stopped.
func (self *codex) own() error {
	self.turnId = "standin-own"
	self.wire.write(map[string]any{"method": "turn/started", "params": map[string]any{"threadId": codexThread, "turn": map[string]any{"id": self.turnId, "status": "inProgress"}}})
	err := self.step(&Step{Say: "Nobody asked.", Wait: true})
	if err != errStopped {
		return err
	}
	self.completed("interrupted", nil)
	return nil
}

func (self *codex) completed(status string, failure any) {
	self.wire.write(map[string]any{"method": "turn/completed", "params": map[string]any{"threadId": codexThread,
		"turn": map[string]any{"id": self.turnId, "items": []any{}, "status": status, "error": failure}}})
}

func (self *codex) item(phase string, item map[string]any) {
	self.notify("item/"+phase, map[string]any{"item": item})
}

func (self *codex) step(step *Step) error {
	if step.Think != "" {
		self.items += 1
		id := fmt.Sprintf("rs_%d", self.items)
		self.item("started", map[string]any{"type": "reasoning", "id": id, "summary": []any{}, "content": []any{}})
		self.notify("item/reasoning/summaryTextDelta", map[string]any{"itemId": id, "delta": step.Think, "summaryIndex": 0})
		self.item("completed", map[string]any{"type": "reasoning", "id": id, "summary": []any{step.Think}, "content": []any{}})
	}
	if step.Say != "" {
		self.items += 1
		id := fmt.Sprintf("m_%d", self.items)
		self.item("started", map[string]any{"type": "agentMessage", "id": id, "text": ""})
		half := len([]rune(step.Say)) / 2
		self.notify("item/agentMessage/delta", map[string]any{"itemId": id, "delta": string([]rune(step.Say)[:half])})
		self.notify("item/agentMessage/delta", map[string]any{"itemId": id, "delta": string([]rune(step.Say)[half:])})
		self.item("completed", map[string]any{"type": "agentMessage", "id": id, "text": step.Say})
	}
	for _, call := range step.Calls {
		if err := self.call(call); err != nil {
			return err
		}
	}
	if 0 < len(step.Ask) {
		if err := self.ask(step.Ask); err != nil {
			return err
		}
	}
	if step.Wait {
		select {
		case id := <-self.wire.stop:
			return self.stopped(id)
		case <-self.wire.ctx.Done():
			return self.wire.ctx.Err()
		}
	}
	return nil
}

func (self *codex) stopped(id string) error {
	self.program.stopped()
	self.result(json.RawMessage(id), map[string]any{})
	return errStopped
}

// Sends a request of its own and waits for the answer, or for a stop, which takes the request back.
func (self *codex) request(method string, params map[string]any) (json.RawMessage, error) {
	id := fmt.Sprint(self.requests)
	self.requests += 1
	answered := self.wire.await(id)
	params["threadId"], params["turnId"], params["startedAtMs"] = codexThread, self.turnId, 0
	self.wire.write(map[string]any{"method": method, "id": json.RawMessage(id), "params": params})
	resolved := func() {
		self.wire.write(map[string]any{"method": "serverRequest/resolved", "params": map[string]any{"threadId": codexThread, "requestId": json.RawMessage(id)}})
	}
	select {
	case answer := <-answered:
		resolved()
		return answer, nil
	case stop := <-self.wire.stop:
		resolved()
		return nil, self.stopped(stop)
	case <-self.wire.ctx.Done():
		return nil, self.wire.ctx.Err()
	}
}

// One call: a shell command of {"command","cwd"}, or apply_patch of {"changes"}.
func (self *codex) call(call *Call) error {
	self.items += 1
	input := map[string]any{}
	_ = json.Unmarshal(call.Input, &input)
	kind, approval := "commandExecution", "item/commandExecution/requestApproval"
	if call.Tool == "apply_patch" {
		kind, approval = "fileChange", "item/fileChange/requestApproval"
	}
	id := fmt.Sprintf("call_%d", self.items)
	item := func(status string, more map[string]any) map[string]any {
		row := map[string]any{"type": kind, "id": id, "status": status}
		for _, members := range []map[string]any{input, more} {
			for name, value := range members {
				row[name] = value
			}
		}
		return row
	}
	self.item("started", item("inProgress", nil))
	ask := func(more map[string]any) (bool, error) {
		params := map[string]any{"itemId": id}
		if kind == "commandExecution" {
			params["kind"], params["command"], params["cwd"] = "command", input["command"], input["cwd"]
			params["proposedExecpolicyAmendment"] = []string{"touch"}
		}
		for name, value := range more {
			params[name] = value
		}
		answer, err := self.request(approval, params)
		if err != nil {
			return false, err
		}
		allowed := decisionOf(answer) == "accept"
		self.program.decided(&Decision{Tool: call.Tool, Allowed: allowed})
		return allowed, nil
	}
	if call.Permission {
		allowed, err := ask(nil)
		if err == nil && allowed && call.Retry {
			allowed, err = ask(map[string]any{"approvalId": "sandbox-retry:standin", "reason": "command failed; retry without sandbox?"})
		}
		if err != nil {
			self.item("completed", item("declined", nil))
			return err
		}
		if !allowed {
			self.item("completed", item("declined", nil))
			return nil
		}
	}
	status, exit := "completed", 0
	if call.Failed {
		status, exit = "failed", 1
	}
	done := map[string]any{}
	if kind == "commandExecution" {
		done["aggregatedOutput"], done["exitCode"] = call.Output, exit
	}
	self.item("completed", item(status, done))
	return nil
}

// The decision an approval's answer has.
func decisionOf(answer json.RawMessage) string {
	decision := struct {
		Decision string `json:"decision"`
	}{}
	_ = json.Unmarshal(answer, &decision)
	return decision.Decision
}

// Its own questions, as requestUserInput.
func (self *codex) ask(questions []*Question) error {
	self.items += 1
	rows := []any{}
	for i, question := range questions {
		rows = append(rows, map[string]any{"id": fmt.Sprintf("q%d", i), "header": question.Header, "question": question.Question,
			"isOther": true, "isSecret": question.Secret, "options": question.Options})
	}
	answer, err := self.request("item/tool/requestUserInput", map[string]any{"itemId": fmt.Sprintf("call_%d", self.items), "isBlocking": true, "questions": rows})
	if err != nil {
		return err
	}
	given := struct {
		Answers map[string]struct {
			Answers []string `json:"answers"`
		} `json:"answers"`
	}{}
	_ = json.Unmarshal(answer, &given)
	answers := map[string]string{}
	for i, question := range questions {
		answers[question.Question] = strings.Join(given.Answers[fmt.Sprintf("q%d", i)].Answers, ", ")
	}
	self.program.decided(&Decision{Tool: "question", Allowed: true, Answers: answers})
	return nil
}
