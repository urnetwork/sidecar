//go:build !ios_extension && !sidecar_http && !js

// Codex as a driven harness (DESIGN-COMPUTE §43.11, §7.12): `codex app-server`, JSON-RPC over its input and output,
// checked against 0.179.0.
//
//	open      initialize, initialized, skills/list for the commands and thread/start, on the gateway's provider with
//	          approvals "untrusted" by the person and writes kept to the workspace. A thread that starts on any other
//	          terms is refused. The provider is the config's own default: app-server takes no --profile, so an import
//	          is set up by `ur install codex --gateway --default`
//	turn      turn/start with the text as typed, and the skill it names beside it; turn/interrupt stops it. A turn no
//	          message started is stopped at once, and nothing of it is shown or allowed. The answer of turn/start names
//	          the message's own, so what comes of a turn before it waits for it, up to HeldMaxByteCount
//	items     agentMessage and reasoning are text; commandExecution, fileChange, mcpToolCall and webSearch are calls
//	prompts   command and file change approvals and requestUserInput go to the person, accepted once or declined. A
//	          command run again outside the sandbox is a prompt of its own, with why. Lasting grants are never given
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

const (
	// The model provider `ur install codex --gateway` writes.
	harnessCodexProvider = "ur"
	// Every command that is not a plain read asks, and the person answers.
	harnessCodexApprovalPolicy = "untrusted"
	harnessCodexReviewer       = "user"
	harnessCodexSandbox        = "workspace-write"
	// JSON-RPC's answer to a request not served here.
	harnessCodexNoMethod = -32601
)

// See harnessDrivenLink.
type harnessCodexLink struct {
	driven *HarnessDriven

	stateLock sync.Mutex
	requests  uint64
	// what takes the answer of each request under way
	waiting  map[string]func(result json.RawMessage, err error)
	threadId string
	turn     *harnessDrivenTurn
	ended    chan error
	// the turn's id once Codex gave one, and whether it was asked to stop before that
	turnId   string
	stopping bool
	// the turns that began and have not ended, and whether each was stopped as one no message started
	underWay map[string]bool

	// only the reader's goroutine uses these: the text items that came as a stream, and what each file change holds
	streamed map[string]bool
	changes  map[string][]*harnessCodexChange
	// the text item last shown, whether it was reasoning, and the message both are shown in
	itemId   string
	thinking bool
	message  string
	// what waits for turn/start's answer, in the order it came, and how long its lines were
	held          []*harnessCodexHeld
	heldByteCount int
}

// A link to driven with no request waiting and no turn under way.
func newHarnessCodexLink(driven *HarnessDriven) *harnessCodexLink {
	return &harnessCodexLink{driven: driven, waiting: map[string]func(result json.RawMessage, err error){},
		underWay: map[string]bool{}, streamed: map[string]bool{}, changes: map[string][]*harnessCodexChange{}}
}

// One line of its output: a request, a notification or an answer.
type harnessCodexMessage struct {
	Id     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// One of its requests or notifications as it was read, params nil where they are of no shape read here.
type harnessCodexHeld struct {
	message   *harnessCodexMessage
	params    *harnessCodexParams
	byteCount int
}

// The members its notifications and requests share.
type harnessCodexParams struct {
	ThreadId  string            `json:"threadId"`
	TurnId    string            `json:"turnId"`
	ItemId    string            `json:"itemId"`
	Delta     string            `json:"delta"`
	RequestId json.RawMessage   `json:"requestId"`
	Item      *harnessCodexItem `json:"item"`
	Turn      *harnessCodexTurn `json:"turn"`

	Kind           string  `json:"kind"`
	Command        *string `json:"command"`
	Cwd            string  `json:"cwd"`
	Reason         string  `json:"reason"`
	GrantRoot      *string `json:"grantRoot"`
	NetworkContext *struct {
		Host     string `json:"host"`
		Protocol string `json:"protocol"`
	} `json:"networkApprovalContext"`

	Questions []*harnessCodexQuestion `json:"questions"`

	ServerName string          `json:"serverName"`
	Message    string          `json:"message"`
	Meta       json.RawMessage `json:"_meta"`
}

// The turn a message names, "" for none.
func (self *harnessCodexParams) turnId() string {
	if self.TurnId == "" && self.Turn != nil {
		return self.Turn.Id
	}
	return self.TurnId
}

// One question of its requestUserInput.
type harnessCodexQuestion struct {
	Id       string `json:"id"`
	Header   string `json:"header"`
	Question string `json:"question"`
	IsSecret bool   `json:"isSecret"`
	Options  []struct {
		Label       string `json:"label"`
		Description string `json:"description"`
	} `json:"options"`
}

// A turn as turn/start and turn/completed give it.
type harnessCodexTurn struct {
	Id     string `json:"id"`
	Status string `json:"status"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// One item of a turn.
type harnessCodexItem struct {
	Type             string                `json:"type"`
	Id               string                `json:"id"`
	Text             string                `json:"text"`
	Summary          []string              `json:"summary"`
	Command          string                `json:"command"`
	Cwd              string                `json:"cwd"`
	AggregatedOutput string                `json:"aggregatedOutput"`
	ExitCode         *int                  `json:"exitCode"`
	Status           string                `json:"status"`
	Changes          []*harnessCodexChange `json:"changes"`
	Server           string                `json:"server"`
	Tool             string                `json:"tool"`
	Arguments        json.RawMessage       `json:"arguments"`
	Query            string                `json:"query"`
	Result           *struct {
		Content json.RawMessage `json:"content"`
	} `json:"result"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// One file of a change.
type harnessCodexChange struct {
	Path string          `json:"path"`
	Kind json.RawMessage `json:"kind"`
	Diff string          `json:"diff"`
}

// What the change does to the file, its new name where it moves.
func (self *harnessCodexChange) does() string {
	kind := struct {
		Type     string `json:"type"`
		MovePath string `json:"move_path"`
	}{}
	if json.Unmarshal(self.Kind, &kind) != nil {
		_ = json.Unmarshal(self.Kind, &kind.Type)
	}
	if kind.Type == "" {
		kind.Type = "change"
	}
	if kind.MovePath != "" {
		return kind.Type + " " + self.Path + " and move it to " + kind.MovePath
	}
	return kind.Type + " " + self.Path
}

// See harnessDrivenLink.
func (self *harnessCodexLink) command() []string {
	return []string{"codex", "app-server"}
}

// See harnessDrivenLink: none that names another account, address or settings folder.
func (self *harnessCodexLink) takes(name string) bool {
	return !strings.HasPrefix(name, "CODEX_") && !strings.HasPrefix(name, "OPENAI_")
}

// See harnessDrivenLink.
func (self *harnessCodexLink) environment() map[string]string {
	return map[string]string{}
}

// Sends a request, whose answer goes to take.
func (self *harnessCodexLink) request(method string, params any, take func(result json.RawMessage, err error)) error {
	self.stateLock.Lock()
	self.requests += 1
	id := self.requests
	self.waiting[strconv.FormatUint(id, 10)] = take
	self.stateLock.Unlock()
	return self.driven.write(map[string]any{"id": id, "method": method, "params": params})
}

// Sends a request and decodes its answer into result.
func (self *harnessCodexLink) ask(ctx context.Context, method string, params any, result any) error {
	answered := make(chan error, 1)
	if err := self.request(method, params, func(answer json.RawMessage, err error) {
		if err == nil {
			err = json.Unmarshal(answer, result)
		}
		answered <- err
	}); err != nil {
		return err
	}
	select {
	case err := <-answered:
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrHarnessDrivenRefused, method, err)
		}
		return nil
	case <-self.driven.done:
		return self.driven.ended()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// See harnessDrivenLink.
func (self *harnessCodexLink) open(ctx context.Context) ([]*harnessDrivenCommand, error) {
	workspace := self.driven.start.Workspace
	if err := self.ask(ctx, "initialize", map[string]any{
		"clientInfo": map[string]any{"name": "sidecar", "title": "sidecar", "version": "1"},
	}, &struct{}{}); err != nil {
		return nil, err
	}
	if err := self.driven.write(map[string]any{"method": "initialized"}); err != nil {
		return nil, err
	}
	skills := struct {
		Data []struct {
			Skills []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Path        string `json:"path"`
				Scope       string `json:"scope"`
				Enabled     *bool  `json:"enabled"`
			} `json:"skills"`
		} `json:"data"`
	}{}
	if err := self.ask(ctx, "skills/list", map[string]any{"cwds": []string{workspace}}, &skills); err != nil {
		return nil, err
	}
	thread := struct {
		Thread struct {
			Id string `json:"id"`
		} `json:"thread"`
		ModelProvider     string          `json:"modelProvider"`
		ApprovalPolicy    json.RawMessage `json:"approvalPolicy"`
		ApprovalsReviewer string          `json:"approvalsReviewer"`
		Sandbox           struct {
			Type string `json:"type"`
		} `json:"sandbox"`
	}{}
	if err := self.ask(ctx, "thread/start", map[string]any{
		"cwd": workspace, "model": self.driven.start.Model, "modelProvider": harnessCodexProvider,
		"approvalPolicy": harnessCodexApprovalPolicy, "approvalsReviewer": harnessCodexReviewer, "sandbox": harnessCodexSandbox,
	}, &thread); err != nil {
		return nil, err
	}
	if thread.Thread.Id == "" || thread.ModelProvider != harnessCodexProvider || string(thread.ApprovalPolicy) != strconv.Quote(harnessCodexApprovalPolicy) ||
		thread.ApprovalsReviewer != harnessCodexReviewer || thread.Sandbox.Type != "workspaceWrite" && thread.Sandbox.Type != "readOnly" {
		return nil, fmt.Errorf("%w: codex opened its thread on terms other than those it was given", ErrHarnessDrivenRefused)
	}
	self.stateLock.Lock()
	self.threadId = thread.Thread.Id
	self.stateLock.Unlock()
	listed := []*harnessDrivenCommand{}
	for _, folder := range skills.Data {
		for _, skill := range folder.Skills {
			if skill.Scope == "user" && (skill.Enabled == nil || *skill.Enabled) {
				listed = append(listed, &harnessDrivenCommand{full: skill.Name, about: skill.Description, path: skill.Path})
			}
		}
	}
	return harnessDrivenCommands(listed, self.driven.settings.CommandAboutCharCount), nil
}

// See harnessDrivenLink.
func (self *harnessCodexLink) begin(text string, turn *harnessDrivenTurn) (<-chan error, error) {
	input := []any{map[string]any{"type": "text", "text": text}}
	if command, _ := self.driven.command(text); command != nil {
		input = append(input, map[string]any{"type": "skill", "name": command.full, "path": command.path})
	}
	ended := make(chan error, 1)
	self.stateLock.Lock()
	threadId := self.threadId
	self.turn, self.ended, self.turnId, self.stopping = turn, ended, "", false
	self.stateLock.Unlock()
	return ended, self.request("turn/start", map[string]any{
		"threadId": threadId, "input": input, "approvalPolicy": harnessCodexApprovalPolicy, "approvalsReviewer": harnessCodexReviewer,
	}, func(result json.RawMessage, err error) {
		answer := struct {
			Turn harnessCodexTurn `json:"turn"`
		}{}
		if err == nil {
			err = json.Unmarshal(result, &answer)
		}
		if err == nil && answer.Turn.Id == "" {
			err = errors.New("it gave the turn no id")
		}
		stop := false
		if err != nil {
			self.finish(turn, fmt.Errorf("codex did not start the turn: %s", harnessDrivenCut(harnessDrivenLine(turn.agent.run.checkedText(err.Error())), harnessDrivenQuestionCharCount)))
		} else {
			turn.took()
			self.stateLock.Lock()
			if self.turn == turn {
				stop = self.stopping
				self.turnId = answer.Turn.Id
			}
			self.stateLock.Unlock()
		}
		self.stopStrays()
		if stop {
			go self.stop()
		}
		self.release()
	})
}

// See harnessDrivenLink.
func (self *harnessCodexLink) stop() {
	self.stateLock.Lock()
	threadId, turnId := self.threadId, self.turnId
	self.stopping = true
	self.stateLock.Unlock()
	if turnId == "" {
		// turn/start's answer brings the id a stop needs
		return
	}
	self.interrupt(threadId, turnId)
}

// Asks Codex to stop a turn, without waiting for its answer.
func (self *harnessCodexLink) interrupt(threadId string, turnId string) {
	if err := self.request("turn/interrupt", map[string]any{"threadId": threadId, "turnId": turnId}, func(json.RawMessage, error) {}); err != nil {
		self.log(err)
	}
}

// Stops the turns under way that no message started (§43.11), each once. Until turn/start's answer brings its turn's id
// one of them may be the message's own, so they are told apart then.
func (self *harnessCodexLink) stopStrays() {
	threadId, strays := func() (string, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.turn != nil && self.turnId == "" {
			return "", nil
		}
		strays := []string{}
		for turnId, stopped := range self.underWay {
			if turnId != self.turnId && !stopped {
				self.underWay[turnId] = true
				strays = append(strays, turnId)
			}
		}
		return self.threadId, strays
	}()
	// not under the lock, which each interrupt takes and which this may wait for (HarnessDriven.answer)
	for _, turnId := range strays {
		self.answer(func() error {
			self.interrupt(threadId, turnId)
			return nil
		})
	}
}

// Whether turnId, of a message Codex sent, is another turn than the person's message started. "" is no turn's.
func (self *harnessCodexLink) strayWithLock(turnId string) bool {
	return turnId != "" && (self.underWay[turnId] || self.turnId != "" && turnId != self.turnId)
}

// Ends turn, where it is still the one under way.
func (self *harnessCodexLink) finish(turn *harnessDrivenTurn, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if turn == nil || self.turn != turn {
		return
	}
	self.ended <- err
	self.turn, self.ended, self.turnId = nil, nil, ""
}

// See harnessDrivenLink.
func (self *harnessCodexLink) receive(line []byte) error {
	message := &harnessCodexMessage{}
	if err := json.Unmarshal(line, message); err != nil {
		return errors.New("a line that is no message")
	}
	if message.Method == "" {
		self.stateLock.Lock()
		take := self.waiting[string(message.Id)]
		delete(self.waiting, string(message.Id))
		self.stateLock.Unlock()
		if take == nil {
			return nil
		}
		if message.Error != nil {
			take(nil, errors.New(message.Error.Message))
		} else {
			take(message.Result, nil)
		}
		return nil
	}
	params := &harnessCodexParams{}
	if err := json.Unmarshal(message.Params, params); err != nil && 0 < len(message.Params) {
		if len(message.Id) == 0 {
			// a notification of a shape not read here is not one this Harness shows
			return nil
		}
		params = nil
	}
	if len(message.Id) == 0 {
		self.moved(message.Method, params)
	}
	self.take(&harnessCodexHeld{message: message, params: params, byteCount: len(line)})
	if max(self.driven.settings.HeldMaxByteCount, 0) < self.heldByteCount {
		return errors.New("more than it may write before it says which turn is the message's")
	}
	return nil
}

// Whose turn one is of: the message's, or nil for another's, of which nothing is shown and nobody is asked. waits says
// that only turn/start's answer can tell. What names no turn waits behind what does, so that all of it keeps its order.
func (self *harnessCodexLink) turnOf(one *harnessCodexHeld) (turn *harnessDrivenTurn, waits bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if one.params == nil {
		return self.turn, false
	}
	turnId, ours := one.params.turnId(), one.params.ThreadId == self.threadId
	if len(one.message.Id) == 0 && !ours || self.strayWithLock(turnId) {
		return nil, false
	}
	return self.turn, self.turn != nil && self.turnId == "" && (turnId != "" || ours && 0 < len(self.held))
}

// Takes one of its requests or notifications, or has it wait for turn/start's answer.
func (self *harnessCodexLink) take(one *harnessCodexHeld) {
	message, params := one.message, one.params
	turn, waits := self.turnOf(one)
	if waits {
		self.held = append(self.held, one)
		self.heldByteCount += one.byteCount
		return
	}
	if 0 < len(message.Id) {
		self.asked(message, params, turn)
		return
	}
	if turn == nil {
		return
	}
	switch message.Method {
	case "item/agentMessage/delta":
		self.streamed[params.ItemId] = true
		turn.delta(self.messageOf(params.ItemId, false), HarnessPiBlockText, params.Delta)
	case "item/reasoning/summaryTextDelta":
		self.streamed[params.ItemId] = true
		turn.delta(self.messageOf(params.ItemId, true), HarnessPiBlockThinking, params.Delta)
	case "item/started":
		self.started(turn, params.Item)
	case "item/completed":
		self.completed(turn, params.Item)
	case "serverRequest/resolved":
		turn.withdraw(string(params.RequestId))
	case "turn/completed":
		if params.Turn == nil {
			return
		}
		clear(self.streamed)
		clear(self.changes)
		self.itemId, self.thinking, self.message = "", false, ""
		switch {
		case params.Turn.Status == "completed":
			self.finish(turn, nil)
		case params.Turn.Error != nil && params.Turn.Error.Message != "":
			self.finish(turn, fmt.Errorf("the harness's turn failed: %s", harnessDrivenCut(harnessDrivenLine(turn.agent.run.checkedText(params.Turn.Error.Message)), harnessDrivenQuestionCharCount)))
		default:
			self.finish(turn, fmt.Errorf("the harness's turn ended as %q", harnessDrivenLine(params.Turn.Status)))
		}
	}
}

// Takes what waited for turn/start's answer. Where the message's turn ended among it, the rest may wait for the next's.
func (self *harnessCodexLink) release() {
	held := self.held
	self.held, self.heldByteCount = nil, 0
	for _, one := range held {
		self.take(one)
	}
}

// Notes a turn that began or ended, as it comes, so that one which ended while it waited is not asked to stop.
func (self *harnessCodexLink) moved(method string, params *harnessCodexParams) {
	began := method == "turn/started"
	if !began && method != "turn/completed" || params.Turn == nil {
		return
	}
	self.stateLock.Lock()
	ours := params.ThreadId == self.threadId
	if ours && began {
		self.underWay[params.Turn.Id] = false
	} else if ours {
		delete(self.underWay, params.Turn.Id)
	}
	self.stateLock.Unlock()
	if ours && began {
		self.stopStrays()
	}
}

// The message a text item is shown in: its own, or its reasoning's, which comes as an item before it.
func (self *harnessCodexLink) messageOf(itemId string, thinking bool) string {
	if itemId != self.itemId && !self.thinking {
		self.message = itemId
	}
	self.itemId, self.thinking = itemId, thinking
	return self.message
}

// The call an item is, nil for an item that is none.
func (self *harnessCodexItem) call() *HarnessPiToolCall {
	call := &HarnessPiToolCall{Id: self.Id}
	var arguments any
	switch self.Type {
	case "commandExecution":
		call.Name, arguments = "shell", map[string]any{"command": self.Command, "cwd": self.Cwd}
	case "fileChange":
		call.Name, arguments = "apply_patch", map[string]any{"changes": self.Changes}
	case "mcpToolCall":
		call.Name, call.Arguments = "mcp__"+self.Server+"__"+self.Tool, self.Arguments
		return call
	case "webSearch":
		call.Name, arguments = "web_search", map[string]any{"query": self.Query}
	default:
		return nil
	}
	call.Arguments, _ = json.Marshal(arguments)
	return call
}

// An item begins: a call shows as one.
func (self *harnessCodexLink) started(turn *harnessDrivenTurn, item *harnessCodexItem) {
	if item == nil {
		return
	}
	if item.Type == "fileChange" {
		self.changes[item.Id] = item.Changes
	}
	if call := item.call(); call != nil {
		turn.call("", call)
	}
}

// An item ends: a call has its result, and a text that did not come as a stream is shown whole.
func (self *harnessCodexLink) completed(turn *harnessDrivenTurn, item *harnessCodexItem) {
	if item == nil {
		return
	}
	if call := item.call(); call != nil {
		self.started(turn, item)
		text, isError := item.outcome()
		turn.result(item.Id, text, isError)
		return
	}
	if self.streamed[item.Id] {
		return
	}
	switch item.Type {
	case "agentMessage":
		turn.delta(self.messageOf(item.Id, false), HarnessPiBlockText, item.Text)
	case "reasoning":
		turn.delta(self.messageOf(item.Id, true), HarnessPiBlockThinking, strings.Join(item.Summary, "\n\n"))
	}
}

// A call's result as text, and whether it failed.
func (self *harnessCodexItem) outcome() (string, bool) {
	isError := self.Status == "failed" || self.Status == "declined"
	texts := []string{}
	if self.AggregatedOutput != "" {
		texts = append(texts, strings.TrimRight(self.AggregatedOutput, "\n"))
	}
	if self.Result != nil {
		texts = append(texts, harnessClaudeText(self.Result.Content))
	}
	if self.Error != nil {
		texts = append(texts, self.Error.Message)
	}
	switch {
	case self.Status == "declined":
		texts = append(texts, "It was denied.")
	case self.ExitCode != nil && *self.ExitCode != 0:
		texts = append(texts, fmt.Sprintf("[exit status %d]", *self.ExitCode))
	case len(texts) == 0 && isError:
		texts = append(texts, "It failed.")
	case len(texts) == 0:
		texts = append(texts, "Done.")
	}
	return strings.Join(texts, "\n"), isError
}

// Answers one of its requests: an approval, its questions, or a refusal.
func (self *harnessCodexLink) asked(message *harnessCodexMessage, params *harnessCodexParams, turn *harnessDrivenTurn) {
	id := string(message.Id)
	reply := func(result any) error {
		return self.driven.write(map[string]any{"id": message.Id, "result": result})
	}
	decide := func(allowed bool, _ string) error {
		if allowed {
			return reply(map[string]any{"decision": "accept"})
		}
		return reply(map[string]any{"decision": "decline"})
	}
	switch message.Method {
	case "item/commandExecution/requestApproval", "item/fileChange/requestApproval":
		if turn == nil || params == nil {
			self.answer(func() error { return decide(false, "") })
			return
		}
		act := self.act(message.Method, params)
		if act == nil {
			self.answer(func() error { return decide(false, "") })
			return
		}
		turn.ask(newHarnessDrivenPermission(id, act, turn.agent.run.checkedText, decide))
	case "item/tool/requestUserInput":
		if turn == nil || params == nil {
			self.answer(func() error { return reply(map[string]any{"answers": map[string]any{}}) })
			return
		}
		turn.ask(self.questions(id, params.Questions, turn.agent.run.checkedText, reply))
	case "mcpServer/elicitation/request":
		self.elicited(id, params, turn, reply)
	case "item/permissions/requestApproval":
		// a grant that outlasts one act is never given
		self.answer(func() error { return reply(map[string]any{"permissions": map[string]any{}, "scope": "turn"}) })
	default:
		// no credential, attestation or tool of this side's is Codex's to ask for
		self.answer(func() error {
			return self.driven.write(map[string]any{"id": message.Id, "error": map[string]any{
				"code": harnessCodexNoMethod, "message": "sidecar does not serve " + message.Method,
			}})
		})
	}
}

// Answers a request nobody is asked about, beside receive (HarnessDriven.answer).
func (self *harnessCodexLink) answer(write func() error) {
	self.driven.answer(write, self.log)
}

// Notes an answer that did not reach the harness, whose end says so to the person.
func (self *harnessCodexLink) log(err error) {
	if err != nil {
		self.driven.harness.log.Infof("[harness]codex did not get an answer: %v", err)
	}
}

// What an approval would let it do, nil where that can't be shown or would outlast the act.
func (self *harnessCodexLink) act(method string, params *harnessCodexParams) *harnessDrivenAct {
	why := ""
	if params.Reason != "" {
		why = "\nwhy it asks: " + params.Reason
	}
	if method == "item/fileChange/requestApproval" {
		changes := self.changes[params.ItemId]
		if params.GrantRoot != nil || len(changes) == 0 {
			return nil
		}
		lines, diffs := []string{}, []string{}
		for _, change := range changes {
			if change == nil {
				return nil
			}
			lines = append(lines, change.does())
			diffs = append(diffs, change.Path+":\n"+change.Diff)
		}
		return &harnessDrivenAct{wants: "Codex wants to change files.", shown: strings.Join(lines, "\n") + why, contents: strings.Join(diffs, "\n")}
	}
	switch {
	case params.NetworkContext != nil:
		shown := params.NetworkContext.Protocol + " " + params.NetworkContext.Host
		if params.Command != nil {
			shown += "\nfor the command: " + *params.Command
		}
		return &harnessDrivenAct{wants: "Codex wants to reach a host on the network.", shown: shown + why}
	case params.Command == nil:
		return nil
	case params.Kind == "" || params.Kind == "command":
		return &harnessDrivenAct{wants: "Codex wants to run a command.", shown: *params.Command + "\nin " + params.Cwd + why}
	case params.Kind == "writeStdin":
		return &harnessDrivenAct{wants: "Codex wants to type into a command that is running.", shown: *params.Command + why}
	}
	return nil
}

// The prompt for its own questions. A question the person can't be shown gets that as its answer, so the model asks
// another way instead of waiting for one.
func (self *harnessCodexLink) questions(id string, questions []*harnessCodexQuestion, check func(text string) string, reply func(result any) error) *harnessDrivenAsk {
	asked := []harnessDrivenQuestion{}
	secret := slices.ContainsFunc(questions, func(one *harnessCodexQuestion) bool { return one == nil || one.IsSecret })
	for _, one := range questions {
		if secret {
			break
		}
		question := harnessDrivenQuestion{question: one.Question, header: one.Header}
		for _, option := range one.Options {
			question.options = append(question.options, harnessDrivenOption{label: option.Label, description: option.Description})
		}
		asked = append(asked, question)
	}
	return newHarnessDrivenQuestions(id, asked, check, func(answers [][]string, why string) error {
		given := map[string]any{}
		for i, one := range questions {
			if one == nil {
				continue
			}
			answer := []string{"[sidecar] " + why}
			if answers != nil {
				answer = answers[i]
			}
			given[one.Id] = map[string]any{"answers": answer}
		}
		return reply(map[string]any{"answers": given})
	})
}

// An MCP server's request, of which only the approval of a call is served: sidecar's own tools ask the person
// themselves at the socket they act through, and another server's call is a card like a command's.
func (self *harnessCodexLink) elicited(id string, params *harnessCodexParams, turn *harnessDrivenTurn, reply func(result any) error) {
	answer := func(allowed bool, _ string) error {
		if allowed {
			return reply(map[string]any{"action": "accept", "content": map[string]any{}})
		}
		return reply(map[string]any{"action": "decline", "content": nil})
	}
	meta := map[string]json.RawMessage{}
	if params == nil || turn == nil || json.Unmarshal(params.Meta, &meta) != nil || string(meta["codex_approval_kind"]) != `"mcp_tool_call"` {
		self.answer(func() error { return answer(false, "") })
		return
	}
	if params.ServerName == "ur" {
		self.answer(func() error { return answer(true, "") })
		return
	}
	shown := "server: " + params.ServerName + "\n" + params.Message
	if arguments := meta["tool_params"]; 0 < len(arguments) {
		more, _ := harnessDrivenArguments(arguments)
		shown += "\n" + more
	} else {
		shown += "\nCodex did not say with which arguments."
	}
	turn.ask(newHarnessDrivenPermission(id, &harnessDrivenAct{wants: "Codex wants to use a tool of the pack's.", shown: shown}, turn.agent.run.checkedText, answer))
}
