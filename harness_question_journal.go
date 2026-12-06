//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sync"
	"time"
)

const (
	harnessQuestionTurnIdMember   = "sidecarQuestionTurnId"
	harnessQuestionPromptIdMember = "sidecarQuestionPromptId"
	harnessQuestionReopenedMember = "sidecarQuestionReopened"
)

// Independent runs never wait on one another's sealed store operations. The
// registry lock only owns the lifetime of the per-run operation lock.
var harnessQuestionOperations = struct {
	sync.Mutex
	runs map[Id]*harnessQuestionOperation
}{runs: map[Id]*harnessQuestionOperation{}}

type harnessQuestionOperation struct {
	serial sync.Mutex
	users  int
}

func lockHarnessQuestionRun(runId Id) func() {
	harnessQuestionOperations.Lock()
	operation := harnessQuestionOperations.runs[runId]
	if operation == nil {
		operation = &harnessQuestionOperation{}
		harnessQuestionOperations.runs[runId] = operation
	}
	operation.users++
	harnessQuestionOperations.Unlock()
	operation.serial.Lock()
	return func() {
		operation.serial.Unlock()
		harnessQuestionOperations.Lock()
		operation.users--
		if operation.users == 0 {
			delete(harnessQuestionOperations.runs, runId)
		}
		harnessQuestionOperations.Unlock()
	}
}

type harnessQuestionEntryIdentity struct {
	Key         string            `json:"key"`
	NodeId      Id                `json:"node_id"`
	ItemSha256  [sha256.Size]byte `json:"item_sha256"`
	ChainSha256 [sha256.Size]byte `json:"chain_sha256"`
}

func (self harnessQuestionEntryIdentity) valid() bool {
	return self.Key != "" && self.NodeId != (Id{}) && self.ItemSha256 != ([sha256.Size]byte{}) && self.ChainSha256 != ([sha256.Size]byte{})
}

type harnessQuestionPromptPosition struct {
	Entry harnessQuestionEntryIdentity `json:"entry"`
	Order uint64                       `json:"order"`
}

type harnessQuestionIdentityJournal interface {
	questionEntryIdentity(runId Id, key string) harnessQuestionEntryIdentity
}

func (self *harnessSessionJournal) questionEntryIdentity(runId Id, key string) harnessQuestionEntryIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[runId]
	if run == nil || run.keyNodes[key] == nil || run.keyNodes[key].journaled == nil {
		return harnessQuestionEntryIdentity{}
	}
	node := run.keyNodes[key].journaled
	return harnessQuestionEntryIdentity{Key: key, NodeId: node.NodeId, ItemSha256: node.ItemSha256, ChainSha256: node.ChainSha256}
}

func harnessQuestionEntryOf(journal HarnessContextJournal, runId Id, key string) harnessQuestionEntryIdentity {
	if identified, ok := journal.(harnessQuestionIdentityJournal); ok {
		return identified.questionEntryIdentity(runId, key)
	}
	return harnessQuestionEntryIdentity{}
}

func harnessQuestionRecordedEntry(journal HarnessContextJournal, node *HarnessJournalNode) harnessQuestionEntryIdentity {
	if node.untrustedAccounting {
		return harnessQuestionEntryIdentity{}
	}
	if signed := node.recorded; signed != nil {
		return harnessQuestionEntryIdentity{Key: node.Entry.Id(), NodeId: signed.NodeId,
			ItemSha256: signed.ItemSha256, ChainSha256: signed.ChainSha256}
	}
	if _, native := journal.(*harnessSessionJournal); native {
		return harnessQuestionEntryIdentity{}
	}
	return harnessQuestionEntryOf(journal, node.RunId, node.Entry.Id())
}

func (self *harnessAgent) startQuestionPrompt(entry *HarnessPiEntry) {
	self.questionPrompt.Order++
	self.questionPrompt.Entry = harnessQuestionEntryOf(self.harness.journal, self.run.Id(), entry.Id())
}

// The device's sealed store keeps questions between the call and its ordinary
// session tool result. A prompt document bounds every update to five calls.
// A per-run operation lock covers read, decide and commit.
type harnessQuestionJournal struct {
	open       *harnessStoreOpenRuns
	memoryLock sync.Mutex
	memory     map[Id]map[string][]byte
}

type harnessQuestionPrompt struct {
	Version int                           `json:"version"`
	Prompt  harnessQuestionPromptPosition `json:"prompt"`
	Records []harnessQuestionRecord       `json:"records"`
}

// The first format requires the answer write to precede a tool result or any
// later sequential tool in its batch.
const harnessQuestionJournalVersion = 1

type harnessQuestionRecord struct {
	Turn       harnessQuestionEntryIdentity `json:"turn"`
	TurnCount  int                          `json:"turn_count"`
	CallId     string                       `json:"call_id"`
	Request    HarnessQuestionRequest       `json:"request"`
	Resolution *HarnessQuestionResolution   `json:"resolution,omitempty"`
}

func newHarnessQuestionJournal(openRuns HarnessOpenRuns) *harnessQuestionJournal {
	open, _ := openRuns.(*harnessStoreOpenRuns)
	return &harnessQuestionJournal{open: open, memory: map[Id]map[string][]byte{}}
}

func (self *harnessQuestionJournal) store() (SidecarStore, error) {
	store, err := self.open.store()
	if err != nil {
		return nil, err
	}
	return store.Directory("questions", "")
}

func harnessQuestionPromptName(runId Id, prompt harnessQuestionPromptPosition) string {
	return "run-" + runId.String() + "-" + prompt.Entry.NodeId.String()
}

func (self *harnessQuestionJournal) load(runId Id, prompt harnessQuestionPromptPosition) (*harnessQuestionPrompt, error) {
	if !prompt.Entry.valid() || prompt.Order == 0 {
		return nil, ErrHarnessQuestionInvalid
	}
	var encoded []byte
	if self.open != nil {
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		reader, err := store.Open(harnessQuestionPromptName(runId, prompt))
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: prompt}, nil
		}
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		const maxBytes = 1 << 20
		encoded, err = io.ReadAll(io.LimitReader(reader, maxBytes+1))
		if err != nil || len(encoded) > maxBytes || len(encoded) == 0 {
			return nil, errors.Join(ErrHarnessQuestionInvalid, err)
		}
	} else {
		self.memoryLock.Lock()
		encoded = self.memory[runId][prompt.Entry.Key]
		self.memoryLock.Unlock()
		if encoded == nil {
			return &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: prompt}, nil
		}
	}
	var document harnessQuestionPrompt
	if err := json.Unmarshal(encoded, &document); err != nil {
		return nil, err
	}
	if document.Version != harnessQuestionJournalVersion || document.Prompt != prompt || len(document.Records) == 0 || len(document.Records) > 5 {
		return nil, ErrHarnessQuestionInvalid
	}
	for _, record := range document.Records {
		request := &record.Request
		if record.CallId == "" || !record.Turn.valid() || record.TurnCount < 1 || request.RunId != runId ||
			request.Id == (Id{}) || request.AgentId == (Id{}) || request.AskedAt.IsZero() || validateHarnessQuestions(request.Questions) != nil {
			return nil, ErrHarnessQuestionInvalid
		}
		if !record.validResolution() {
			return nil, ErrHarnessQuestionAnswer
		}
	}
	return &document, nil
}

func (self *harnessQuestionRecord) validResolution() bool {
	request, answer := &self.Request, self.Resolution
	if answer == nil {
		return request.Attended
	}
	if answer.Id != request.Id || answer.AgentId != request.AgentId || answer.RunId != request.RunId || answer.At.IsZero() {
		return false
	}
	switch answer.Source {
	case HarnessQuestionPerson:
		checked, err := checkHarnessQuestionAnswers(request.Questions, answer.Answers)
		return request.Attended && err == nil && len(answer.Decisions) == 0 && reflect.DeepEqual(checked, answer.Answers)
	case HarnessQuestionUnattended:
		return !request.Attended && reflect.DeepEqual(answer, request.recommend(answer.At, answer.Source))
	case HarnessQuestionTimeout, HarnessQuestionCanceled:
		return request.Attended && reflect.DeepEqual(answer, request.recommend(answer.At, answer.Source))
	default:
		return false
	}
}

func (self *harnessQuestionJournal) save(runId Id, document *harnessQuestionPrompt) error {
	encoded, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if self.open == nil {
		self.memoryLock.Lock()
		defer self.memoryLock.Unlock()
		if self.memory[runId] == nil {
			self.memory[runId] = map[string][]byte{}
		}
		self.memory[runId][document.Prompt.Entry.Key] = encoded
		return nil
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(harnessQuestionPromptName(runId, document.Prompt))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

func (self *harnessQuestions) begin(call *HarnessCall, turn harnessQuestionTurn, questions []HarnessQuestion) (*harnessQuestionWait, *harnessQuestionRecord, error) {
	runId := call.Run().Id()
	unlock := lockHarnessQuestionRun(runId)
	defer unlock()
	self.mu.Lock()
	busy := self.active[runId] != nil
	self.mu.Unlock()
	identity := harnessQuestionEntryOf(self.harness.journal, runId, turn.id)
	if busy || !identity.valid() || call.ToolCallId() == "" || len(call.ToolCallId()) > 512 {
		return nil, nil, ErrHarnessQuestionInvalid
	}
	prompt, err := self.journal.load(runId, turn.prompt)
	if err != nil {
		return nil, nil, fmt.Errorf("the questions did not read: %w", err)
	}
	var record *harnessQuestionRecord
	for i := range prompt.Records {
		prior := &prompt.Records[i]
		if prior.Turn.Key == turn.id && prior.CallId == call.ToolCallId() {
			if !turn.reopened || prior.Turn != identity || prior.Request.AgentId != call.AgentId() || !reflect.DeepEqual(prior.Request.Questions, questions) {
				return nil, nil, ErrHarnessQuestionInvalid
			}
			record = prior
			break
		}
	}
	if record == nil {
		if len(prompt.Records) >= turn.limit() {
			return nil, nil, ErrHarnessQuestionCap
		}
		now := self.harness.clock.Now().UTC()
		record = &harnessQuestionRecord{Turn: identity, TurnCount: turn.turnCount, CallId: call.ToolCallId(),
			Request: HarnessQuestionRequest{
				Id: NewId(), AgentId: call.AgentId(), RunId: runId, Questions: questions,
				AskedAt: now, Attended: call.Attached(), Tainted: call.Run().Tainted(),
			},
		}
		if !record.Request.Attended {
			record.Resolution = record.Request.recommend(now, HarnessQuestionUnattended)
		} else if timeout := self.harness.settings.QuestionTimeout; timeout > 0 {
			record.Request.Deadline = now.Add(timeout)
		}
		prompt.Records = append(prompt.Records, *record)
	}
	if err := self.journal.save(runId, prompt); err != nil {
		return nil, nil, fmt.Errorf("the question did not persist: %w", err)
	}
	if record.Resolution != nil {
		return nil, record, nil
	}
	// The saved question may be reopened after the run was further tainted.
	if call.Run().Tainted() {
		record.Request.Tainted = true
	}
	wait := &harnessQuestionWait{request: record.Request, prompt: turn.prompt, done: make(chan struct{})}
	self.mu.Lock()
	self.active[runId] = wait
	self.mu.Unlock()
	return wait, record, nil
}

// Durably chooses a resolution before waking the tool.
// If a previous commit was uncertain, its visible value still wins. Commit that
// same value before exposing it to callers.
func (self *harnessQuestions) resolve(wait *harnessQuestionWait, source HarnessQuestionSource, answers []HarnessQuestionAnswer) error {
	runId := wait.request.RunId
	unlock := lockHarnessQuestionRun(runId)
	defer unlock()
	self.mu.Lock()
	pending := self.active[runId] == wait && wait.answer == nil
	self.mu.Unlock()
	if !pending {
		return ErrHarnessQuestionNotPending
	}
	now := self.harness.clock.Now().UTC()
	late := source == HarnessQuestionPerson && wait.request.expired(now)
	if late {
		source = HarnessQuestionTimeout
	}
	var answer *HarnessQuestionResolution
	if source == HarnessQuestionPerson {
		answer = wait.request.resolution(now, source)
		answer.Answers = answers
	} else {
		answer = wait.request.recommend(now, source)
	}
	document, err := self.journal.load(runId, wait.prompt)
	if err != nil {
		return fmt.Errorf("the question did not read: %w", err)
	}
	for i := range document.Records {
		record := &document.Records[i]
		if record.Request.Id != wait.request.Id {
			continue
		}
		settled := record.Resolution != nil
		if !settled {
			record.Request.Tainted = wait.request.Tainted
			record.Resolution = answer
		}
		if err := self.journal.save(runId, document); err != nil {
			return fmt.Errorf("the answer did not persist: %w", err)
		}
		self.notePersonWords(record.Resolution, wait.prompt.Order, i+1)
		self.mu.Lock()
		wait.answer = record.Resolution
		close(wait.done)
		self.mu.Unlock()
		if settled || late {
			return ErrHarnessQuestionNotPending
		}
		return nil
	}
	return ErrHarnessQuestionNotPending
}

func (self *harnessQuestions) notePersonWords(answer *HarnessQuestionResolution, prompt uint64, call int) {
	if answer == nil || answer.Source != HarnessQuestionPerson || self.safety == nil {
		return
	}
	var words []string
	for _, item := range answer.Answers {
		if item.Other != nil {
			words = append(words, *item.Other)
		}
	}
	if len(words) == 0 {
		return
	}
	if inputs, err := self.safety(); err == nil && inputs != nil {
		inputs.questionPersonWords(answer.RunId, prompt, call, words)
	}
}

// Reads the signed original prompt markers and the tool calls on their path.
// The sealed journal supplies the winning answer, even before its ordinary
// result exists. Other branches and unverifiable nodes supply no person words.
func (self *harnessQuestions) restore(agent *harnessAgent, path, nodes []*HarnessJournalNode) error {
	runId := agent.run.Id()
	unlock := lockHarnessQuestionRun(runId)
	defer unlock()

	var prompts []harnessQuestionPromptPosition
	turns := map[string]*HarnessJournalNode{}
	for _, node := range path {
		if node == nil || node.RunId != runId || node.Entry == nil {
			continue
		}
		message := node.Entry.Message()
		if message == nil {
			continue
		}
		var startsPrompt bool
		if message.Role() == HarnessPiRoleUser && message.object.decode(harnessQuestionStartsPrompt, &startsPrompt) && startsPrompt {
			position := harnessQuestionPromptPosition{Entry: harnessQuestionRecordedEntry(self.harness.journal, node), Order: uint64(len(prompts) + 1)}
			prompts = append(prompts, position)
			agent.questionPrompt = position
		} else if message.Role() == HarnessPiRoleAssistant && message.object.str(harnessQuestionPromptIdMember) != "" {
			turns[node.Entry.Id()] = node
		}
	}
	if len(prompts) == 0 || !agent.questionPrompt.Entry.valid() {
		return nil
	}
	var current *harnessQuestionPrompt
	for _, position := range prompts {
		if !position.Entry.valid() || self.safety == nil && position != agent.questionPrompt {
			continue
		}
		prompt, err := self.journal.load(runId, position)
		if err != nil {
			return err
		}
		for i, record := range prompt.Records {
			if self.matchesRecordedQuestion(agent, position, &record, turns[record.Turn.Key]) {
				self.notePersonWords(record.Resolution, position.Order, i+1)
			} else if position == agent.questionPrompt {
				return ErrHarnessQuestionInvalid
			}
		}
		if position == agent.questionPrompt {
			current = prompt
		}
	}
	if current == nil || len(current.Records) == 0 {
		return nil
	}
	tool, _, available := agent.toolSet.tool(HarnessToolAskPerson)
	if _, native := tool.(*harnessAskPersonTool); !available || !native {
		return nil
	}
	return self.resumeQuestionTail(agent, current, path, nodes)
}

func (self *harnessQuestions) matchesRecordedQuestion(agent *harnessAgent, position harnessQuestionPromptPosition,
	record *harnessQuestionRecord, node *HarnessJournalNode) bool {
	if node == nil || record.Request.AgentId != agent.id || node.RunId != agent.run.Id() ||
		harnessQuestionRecordedEntry(self.harness.journal, node) != record.Turn {
		return false
	}
	message := node.Entry.Message()
	if message == nil || message.object.str(harnessQuestionPromptIdMember) != position.Entry.Key {
		return false
	}
	matched := 0
	for _, call := range message.ToolCalls() {
		if call.Id == record.CallId && call.Name == HarnessToolAskPerson {
			matched++
		}
	}
	return matched == 1
}

func (self *harnessQuestions) resumeQuestionTail(agent *harnessAgent, prompt *harnessQuestionPrompt, path, nodes []*HarnessJournalNode) error {
	var finished []*HarnessPiMessage
	tailKeys := map[string]bool{}
	for _, node := range slices.Backward(path) {
		if node == nil || node.RunId != agent.run.Id() || node.Entry == nil {
			return nil
		}
		tailKeys[node.Entry.Id()] = true
		message := node.Entry.Message()
		if message == nil || sessionHarnessIsSystem(node.Entry) {
			continue
		}
		if !harnessQuestionRecordedEntry(self.harness.journal, node).valid() {
			return nil
		}
		switch message.Role() {
		case HarnessPiRoleToolResult:
			finished = append(finished, message)
		case HarnessPiRoleAssistant:
			slices.Reverse(finished)
			return self.resumeQuestionBatch(agent, prompt, node, message, finished, tailKeys, nodes)
		default:
			return nil
		}
	}
	return nil
}

func (self *harnessQuestions) resumeQuestionBatch(agent *harnessAgent, prompt *harnessQuestionPrompt, node *HarnessJournalNode,
	message *HarnessPiMessage, finished []*HarnessPiMessage, tailKeys map[string]bool, nodes []*HarnessJournalNode) error {
	records := map[string]*harnessQuestionRecord{}
	for i := range prompt.Records {
		record := &prompt.Records[i]
		if record.Turn.Key == node.Entry.Id() {
			if records[record.CallId] != nil {
				return ErrHarnessQuestionInvalid
			}
			records[record.CallId] = record
		}
	}
	if len(records) == 0 {
		return nil
	}
	calls := message.ToolCalls()
	if len(finished) > len(calls) {
		return ErrHarnessQuestionInvalid
	}
	seen := map[string]bool{}
	for i, call := range calls {
		if seen[call.Id] {
			return ErrHarnessQuestionInvalid
		}
		seen[call.Id] = true
		if i >= len(finished) {
			continue
		}
		result := finished[i]
		if result.ToolCallId() != call.Id || result.ToolName() != call.Name {
			return ErrHarnessQuestionInvalid
		}
		if record := records[call.Id]; record != nil {
			if record.Resolution != nil && record.Resolution.Source == HarnessQuestionCanceled {
				return nil
			}
			var ordinary HarnessQuestionResolution
			if json.Unmarshal(result.Details(), &ordinary) != nil || !reflect.DeepEqual(record.Resolution, &ordinary) ||
				result.Text() != record.Resolution.toolResult().Text {
				return ErrHarnessQuestionInvalid
			}
		}
	}
	seenTail := map[string]bool{}
	afterTurn, stopped := false, false
	for _, aside := range nodes {
		if aside == nil || aside.RunId != agent.run.Id() || aside.Entry == nil {
			continue
		}
		key := aside.Entry.Id()
		if tailKeys[key] {
			if seenTail[key] {
				return ErrHarnessQuestionInvalid
			}
			seenTail[key] = true
			afterTurn = afterTurn || key == node.Entry.Id()
			continue
		}
		later := afterTurn
		if node.recordSequence != 0 && aside.recordSequence != 0 {
			later = node.recordSequence < aside.recordSequence
		}
		parent, _ := aside.Entry.ParentId()
		if output := aside.Entry.Message(); output != nil {
			if output.Role() == HarnessPiRoleToolResult && (tailKeys[parent] || later && records[output.ToolCallId()] != nil) {
				return ErrHarnessQuestionInvalid
			}
			if tailKeys[parent] && output.Role() == HarnessPiRoleAssistant &&
				(output.StopReason() == HarnessPiStopError || output.StopReason() == HarnessPiStopAborted) {
				stopped = true
			}
		}
	}
	if stopped || len(finished) == len(calls) {
		return nil
	}
	remaining := calls[len(finished):]
	record := records[remaining[0].Id]
	if record == nil || record.Resolution != nil && record.Resolution.Source == HarnessQuestionCanceled {
		return nil
	}
	if record.Resolution != nil && len(remaining) > 1 {
		return errors.New("the question was answered, but the remaining tool calls may already have started")
	}
	message.object.set(harnessQuestionTurnIdMember, record.Turn.Key)
	message.object.set(harnessQuestionReopenedMember, true)
	agent.paused = &harnessPause{turnCount: record.TurnCount, message: message, remaining: remaining, results: finished}
	return nil
}

func harnessQuestionBatchTurn(ctx context.Context, message *HarnessPiMessage, prompt harnessQuestionPromptPosition,
	mode HarnessMode, turnCount int) (context.Context, bool) {
	id := message.object.str(harnessQuestionTurnIdMember)
	if id == "" || !prompt.Entry.valid() || message.object.str(harnessQuestionPromptIdMember) != prompt.Entry.Key {
		return ctx, false
	}
	turn := harnessQuestionTurn{id: id, prompt: prompt, mode: mode, turnCount: turnCount}
	message.object.decode(harnessQuestionReopenedMember, &turn.reopened)
	return context.WithValue(ctx, harnessQuestionTurnKey{}, turn), turn.reopened
}

// The absolute deadline belongs to the first durable request, including downtime.
func (self *HarnessQuestionRequest) expired(now time.Time) bool {
	return !self.Deadline.IsZero() && !now.Before(self.Deadline)
}
