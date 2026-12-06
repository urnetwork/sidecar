//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	harnessQuestionTurnIdMember   = "sidecarQuestionTurnId"
	harnessQuestionReopenedMember = "sidecarQuestionReopened"
)

// Sealed replacement is atomic, and the mutex also serializes the preceding
// read if a local host is taking over the same store from another Harness.
var harnessQuestionStoreLock sync.Mutex

// The device's sealed store keeps questions between the call and its ordinary
// session tool result. A prompt document bounds every update to five calls.
// Within the run's owning Harness, the broker lock covers read, decide and commit.
type harnessQuestionJournal struct {
	open   *harnessStoreOpenRuns
	memory map[Id]map[uint64][]byte
}

type harnessQuestionPrompt struct {
	Prompt  uint64                  `json:"prompt"`
	Records []harnessQuestionRecord `json:"records"`
}

type harnessQuestionRecord struct {
	TurnId     string                     `json:"turn_id"`
	TurnCount  int                        `json:"turn_count"`
	CallId     string                     `json:"call_id"`
	Request    HarnessQuestionRequest     `json:"request"`
	Resolution *HarnessQuestionResolution `json:"resolution,omitempty"`
}

func newHarnessQuestionJournal(openRuns HarnessOpenRuns) *harnessQuestionJournal {
	open, _ := openRuns.(*harnessStoreOpenRuns)
	return &harnessQuestionJournal{open: open, memory: map[Id]map[uint64][]byte{}}
}

func (self *harnessQuestionJournal) store() (SidecarStore, error) {
	store, err := self.open.store()
	if err != nil {
		return nil, err
	}
	return store.Directory("questions", "")
}

func harnessQuestionPrefix(runId Id) string {
	return "run-" + runId.String() + "-"
}

func harnessQuestionPromptName(runId Id, prompt uint64) string {
	return fmt.Sprintf("%s%020d", harnessQuestionPrefix(runId), prompt)
}

func (self *harnessQuestionJournal) latest(runId Id) (uint64, error) {
	var latest uint64
	if self.open == nil {
		for prompt := range self.memory[runId] {
			latest = max(latest, prompt)
		}
		return latest, nil
	}
	store, err := self.store()
	if err != nil {
		return 0, err
	}
	prefix := harnessQuestionPrefix(runId)
	entries, err := store.List(prefix)
	if err != nil {
		return 0, err
	}
	for _, entry := range entries {
		prompt, err := strconv.ParseUint(strings.TrimPrefix(entry.Name, prefix), 10, 64)
		if err != nil || prompt == 0 || entry.Name != harnessQuestionPromptName(runId, prompt) {
			return 0, ErrHarnessQuestionInvalid
		}
		latest = max(latest, prompt)
	}
	return latest, nil
}

func (self *harnessQuestionJournal) load(runId Id, prompt uint64) (*harnessQuestionPrompt, error) {
	var encoded []byte
	if self.open != nil {
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		reader, err := store.Open(harnessQuestionPromptName(runId, prompt))
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return &harnessQuestionPrompt{Prompt: prompt}, nil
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
		encoded = self.memory[runId][prompt]
		if encoded == nil {
			return &harnessQuestionPrompt{Prompt: prompt}, nil
		}
	}
	var document harnessQuestionPrompt
	if err := json.Unmarshal(encoded, &document); err != nil {
		return nil, err
	}
	if document.Prompt != prompt || len(document.Records) == 0 || len(document.Records) > 5 {
		return nil, ErrHarnessQuestionInvalid
	}
	for _, record := range document.Records {
		request := &record.Request
		if record.CallId == "" || record.TurnId == "" || record.TurnCount < 1 || request.RunId != runId ||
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
		if self.memory[runId] == nil {
			self.memory[runId] = map[uint64][]byte{}
		}
		self.memory[runId][document.Prompt] = encoded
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
	self.mu.Lock()
	defer self.mu.Unlock()
	if self.journal.open != nil {
		harnessQuestionStoreLock.Lock()
		defer harnessQuestionStoreLock.Unlock()
	}
	runId := call.Run().Id()
	if self.active[runId] != nil {
		return nil, nil, ErrHarnessQuestionInvalid
	}
	prompt, err := self.journal.load(runId, turn.prompt)
	if err != nil {
		return nil, nil, fmt.Errorf("the questions did not read: %w", err)
	}
	var record *harnessQuestionRecord
	for i := range prompt.Records {
		prior := &prompt.Records[i]
		if prior.TurnId == turn.id && prior.CallId == call.ToolCallId() {
			if !turn.reopened || prior.Request.AgentId != call.AgentId() || !reflect.DeepEqual(prior.Request.Questions, questions) {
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
		record = &harnessQuestionRecord{TurnId: turn.id, TurnCount: turn.turnCount, CallId: call.ToolCallId(),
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
	self.active[runId] = wait
	return wait, record, nil
}

// Under the broker lock, durably chooses a resolution before waking the tool.
// If a previous commit was uncertain, its visible value still wins. Commit that
// same value before exposing it to callers.
func (self *harnessQuestions) resolve(wait *harnessQuestionWait, answer *HarnessQuestionResolution) error {
	if self.journal.open != nil {
		harnessQuestionStoreLock.Lock()
		defer harnessQuestionStoreLock.Unlock()
	}
	runId := wait.request.RunId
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
		wait.answer = record.Resolution
		close(wait.done)
		if settled {
			return ErrHarnessQuestionNotPending
		}
		return nil
	}
	return ErrHarnessQuestionNotPending
}

// Restores only the tail containing an ask_person call that was admitted before
// shutdown. Earlier messages and completed results remain in the session path.
func (self *harnessQuestions) restore(agent *harnessAgent, path []*HarnessJournalNode) error {
	self.mu.Lock()
	defer self.mu.Unlock()
	runId := agent.run.Id()
	latest, err := self.journal.latest(runId)
	if err != nil || latest == 0 {
		return err
	}
	agent.run.promptCount.Store(latest)
	prompt, err := self.journal.load(runId, latest)
	if err != nil {
		return err
	}
	var finished []*HarnessPiMessage
	for _, node := range slices.Backward(path) {
		if node == nil || node.Entry == nil {
			continue
		}
		message := node.Entry.Message()
		if message == nil || sessionHarnessIsSystem(node.Entry) {
			continue
		}
		if node.untrustedAccounting {
			return nil
		}
		switch message.Role() {
		case HarnessPiRoleToolResult:
			finished = append(finished, message)
		case HarnessPiRoleAssistant:
			for _, record := range prompt.Records {
				if record.TurnId == node.Entry.Id() && record.Request.AgentId == agent.id {
					if record.Resolution != nil && record.Resolution.Source == HarnessQuestionCanceled {
						return nil
					}
					_, _, available := agent.toolSet.tool(HarnessToolAskPerson)
					original := slices.ContainsFunc(message.ToolCalls(), func(call *HarnessPiToolCall) bool {
						return call.Name == HarnessToolAskPerson && call.Id == record.CallId
					})
					if available && original {
						slices.Reverse(finished)
						agent.paused = harnessQuestionRecoveredPause(message, record, finished)
					}
					return nil
				}
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

func harnessQuestionRecoveredPause(message *HarnessPiMessage, record harnessQuestionRecord, finished []*HarnessPiMessage) *harnessPause {
	message.object.set(harnessQuestionTurnIdMember, record.TurnId)
	message.object.set(harnessQuestionReopenedMember, true)
	remaining := []*HarnessPiToolCall{}
	for _, call := range message.ToolCalls() {
		if !slices.ContainsFunc(finished, func(result *HarnessPiMessage) bool {
			return result.ToolCallId() == call.Id && result.ToolName() == call.Name
		}) {
			remaining = append(remaining, call)
		}
	}
	return &harnessPause{turnCount: record.TurnCount, message: message, remaining: remaining, results: finished}
}

func harnessQuestionBatchTurn(ctx context.Context, message *HarnessPiMessage, prompt uint64, turnCount int) (context.Context, bool) {
	id := message.object.str(harnessQuestionTurnIdMember)
	if id == "" {
		return ctx, false
	}
	turn := harnessQuestionTurn{id: id, prompt: prompt, turnCount: turnCount}
	message.object.decode(harnessQuestionModeMember, &turn.mode)
	message.object.decode(harnessQuestionReopenedMember, &turn.reopened)
	return context.WithValue(ctx, harnessQuestionTurnKey{}, turn), turn.reopened
}

// A missing result for an interrupted sibling call must be supplied for the next
// inference. Sending an error preserves the transcript without repeating its I/O.
func (self *harnessAgent) runReopenedQuestionBatch(ctx context.Context, message *HarnessPiMessage, calls []*HarnessPiToolCall,
	done []*HarnessPiMessage, turnCount int) ([]*HarnessPiMessage, error) {
	for i, call := range calls {
		if !self.foreground() {
			self.pause(message, calls[i:], done, turnCount)
			return nil, errHarnessBackgrounded
		}
		if call.Name == HarnessToolAskPerson {
			var err error
			done, err = self.runTools(ctx, message, []*HarnessPiToolCall{call}, done, turnCount, nil)
			if err != nil {
				return nil, err
			}
			continue
		}
		result := &harnessCallResult{toolCall: call, keep: true, isError: true,
			text: "The run restarted before the result was recorded. Check the current state before trying this call again."}
		shown, err := self.persistResult(ctx, result, nil)
		if err != nil {
			return nil, err
		}
		done = append(done, shown)
	}
	return done, nil
}

// The absolute deadline belongs to the first durable request, including downtime.
func (self *HarnessQuestionRequest) expired(now time.Time) bool {
	return !self.Deadline.IsZero() && !now.Before(self.Deadline)
}
