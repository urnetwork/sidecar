//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	harnessQuestionTurnIdMember   = "sidecarQuestionTurnId"
	harnessQuestionPromptIdMember = "sidecarQuestionPromptId"
	harnessQuestionStopType       = "sidecar-question-stop"
)

// Independent runs never wait on one another's sealed store operations. The
// registry lock only owns the lifetime of the per-run operation lock.
var harnessQuestionOperations = struct {
	sync.Mutex
	runs map[Id]*harnessQuestionOperation
}{runs: map[Id]*harnessQuestionOperation{}}

// Serializes one run's question store operations while a caller is using or waiting for the lock.
type harnessQuestionOperation struct {
	serial sync.Mutex
	users  int
}

// Locks one run's question operations and returns its release function.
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

// Pairs the Pi key with the node and hashes from the signed session record.
type harnessQuestionEntryIdentity struct {
	Key         string            `json:"key"`
	NodeId      Id                `json:"node_id"`
	ItemSha256  [sha256.Size]byte `json:"item_sha256"`
	ChainSha256 [sha256.Size]byte `json:"chain_sha256"`
}

// Checks that every part of a signed entry's identity is present.
func (self harnessQuestionEntryIdentity) valid() bool {
	return self.Key != "" && self.NodeId != (Id{}) && self.ItemSha256 != ([sha256.Size]byte{}) && self.ChainSha256 != ([sha256.Size]byte{})
}

// Identifies an original user prompt and its ordinal among prompts in the run.
type harnessQuestionPromptPosition struct {
	Entry harnessQuestionEntryIdentity `json:"entry"`
	Order uint64                       `json:"order"`
}

// Provides authenticated session entry identities to the question broker.
type harnessQuestionIdentityJournal interface {
	questionEntryIdentity(ctx context.Context, runId Id, key string) harnessQuestionEntryIdentity
}

// Reads the journal's selected ancestry for live answer replay.
type harnessQuestionPathJournal interface {
	questionPath(runId Id, leaf string) ([]*HarnessJournalNode, error)
}

// Takes the live journal path ending at the requested leaf.
func (self *harnessSessionJournal) questionPath(runId Id, leaf string) ([]*HarnessJournalNode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path, err := self.pathWithLock(runId, leaf)
	if err != nil {
		return nil, err
	}
	nodes := make([]*HarnessJournalNode, 0, len(path))
	for _, held := range path {
		nodes = append(nodes, held.node)
	}
	return nodes, nil
}

// Looks up an entry once its native session record has been signed.
func (self *harnessSessionJournal) questionEntryIdentity(ctx context.Context, runId Id, key string) harnessQuestionEntryIdentity {
	held := func() *harnessSessionNode {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if run := self.runs[runId]; run != nil {
			return run.keyNodes[key]
		}
		return nil
	}()
	if held == nil || held.journaled == nil || held.node == nil || held.node.RunId != runId {
		return harnessQuestionEntryIdentity{}
	}
	node := held.journaled
	identity := harnessQuestionEntryIdentity{Key: key, NodeId: node.NodeId, ItemSha256: node.ItemSha256, ChainSha256: node.ChainSha256}
	if signed := held.node.recorded; signed != nil && !held.node.untrustedAccounting && signed.NodeId == node.NodeId &&
		signed.ItemSha256 == node.ItemSha256 && signed.ChainSha256 == node.ChainSha256 {
		return identity
	}
	if held.native == nil {
		return harnessQuestionEntryIdentity{}
	}
	record, ok := held.native.record.(*SidecarRecord)
	if !ok || record == nil || record.writer == nil {
		return harnessQuestionEntryIdentity{}
	}
	if harnessSealedSessionEntry(node.Entry) {
		return identity
	}
	found, err := record.hasRecordedWorkNode(ctx, runId, &sessionRecordedNode{
		NodeId: node.NodeId, ItemSha256: node.ItemSha256, ChainSha256: node.ChainSha256,
	})
	if err == nil && found {
		return identity
	}
	return harnessQuestionEntryIdentity{}
}

// Looks up a signed identity through journals that support question admission.
func harnessQuestionEntryOf(ctx context.Context, journal HarnessContextJournal, runId Id, key string) harnessQuestionEntryIdentity {
	if identified, ok := journal.(harnessQuestionIdentityJournal); ok {
		return identified.questionEntryIdentity(ctx, runId, key)
	}
	return harnessQuestionEntryIdentity{}
}

// Takes the verified identity of an entry read back for reopen.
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
	return harnessQuestionEntryOf(context.Background(), journal, node.RunId, node.Entry.Id())
}

// Advances the original prompt count and records the prompt's signed identity when held.
func (self *harnessAgent) startQuestionPrompt(ctx context.Context, entry *HarnessPiEntry) {
	self.questionPrompt.Order++
	self.questionPrompt.Entry = harnessQuestionEntryOf(ctx, self.harness.journal, self.run.Id(), entry.Id())
	self.questionPrompt.Entry.Key = entry.Id()
}

// Supplies proof that the batch has no later local entry that would prevent it from continuing.
type harnessQuestionContinuationJournal interface {
	questionContinuationClear(ctx context.Context, tail *HarnessJournalNode, stop *harnessQuestionStopProof) (bool, error)
}

// Resolves the native journal and record used to verify question entries.
func (self *harnessSessionJournal) questionSession() (*SessionJournal, *SidecarRecord, error) {
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	native, ok := store.(*SessionJournal)
	if !ok {
		return nil, nil, ErrHarnessQuestionInvalid
	}
	record, ok := native.record.(*SidecarRecord)
	if !ok || record == nil || record.writer == nil {
		return nil, nil, ErrHarnessQuestionInvalid
	}
	return native, record, nil
}

// A result has to be durable before a later sequential call can start. Require
// a stable, complete view proving there is no later local session entry. A child
// that goes on while the question waits may put its refused files on this run's
// record (harness_deadline_refused_kept.go), which is no call's result.
func (self *harnessSessionJournal) questionContinuationClear(ctx context.Context, tail *HarnessJournalNode, stop *harnessQuestionStopProof) (bool, error) {
	if tail.recordSequence == 0 || tail.recorded == nil || tail.untrustedAccounting {
		return false, nil
	}
	_, record, err := self.questionSession()
	if err != nil {
		return false, err
	}
	found, err := record.findRecordedSessionNode(ctx, tail.RunId,
		func(header *protocol.RecordHeader, body *protocol.SessionEntryBody) (bool, error) {
			if header.GetSeq() <= tail.recordSequence {
				return false, nil
			}
			entry := sessionContinueEntryOf(body.GetItem())
			if harnessRefusalRecorded(entry) {
				return false, nil
			}
			return stop == nil || !harnessQuestionStopControl(entry) ||
				stop.matchesControl(header, record.writer.sidecarId, entry, body), nil
		}, func(view *SessionRunView, writerId Id) (bool, error) {
			if view == nil {
				return false, ErrHarnessWorkHistory
			}
			checked := false
			for _, node := range view.Nodes {
				if node.WriterSidecarId != writerId || node.Source != RecordSourceObserved {
					continue
				}
				if node.Seq > tail.recordSequence {
					if node.Invalid != nil || node.Body == nil {
						return false, ErrHarnessWorkHistory
					}
					entry := sessionContinueEntryOf(node.Body.GetItem())
					if harnessRefusalRecorded(entry) {
						continue
					}
					if stop == nil || !harnessQuestionStopControl(entry) {
						return true, nil
					}
					if node.untrustedAccounting {
						continue
					}
					header, err := questionVaultHeader(record, view, node)
					if err != nil {
						return false, err
					}
					if stop.matchesControl(header, writerId, entry, node.Body) {
						return true, nil
					}
				}
				if node.Seq == tail.recordSequence {
					checked = node.Invalid == nil && !node.untrustedAccounting && node.Body != nil && tail.recorded.matches(node.Body)
				}
			}
			if !checked {
				return false, ErrHarnessWorkHistory
			}
			return false, nil
		}, nil)
	return !found && err == nil, err
}

// A vault projection omits the signed agent identity. Retrieve the exact
// verified record header of the entry used in this view.
func questionVaultHeader(record *SidecarRecord, view *SessionRunView, node *SessionReadNode) (*protocol.RecordHeader, error) {
	verified, ok := record.reader.Entry(view.LogId, node.EntryId)
	if !ok || verified.Header == nil || verified.Header.Header.GetSeq() != node.Seq {
		return nil, ErrHarnessWorkHistory
	}
	return verified.Header.Header, nil
}

// Finds a prior successful stop despite an index write failure or a collision.
// An uncertain prior append is never repeated until the reader proves absence.
func (self *harnessSessionJournal) questionStopAt(ctx context.Context, runId Id, key string, stop *harnessQuestionStopProof,
	attempted bool) (occupied bool, committed bool, err error) {
	session, record, err := self.questionSession()
	if err != nil {
		return false, false, err
	}
	_, _, occupied = session.Node(runId, key)
	if !occupied && !attempted {
		return false, false, nil
	}
	committed, err = record.findRecordedSessionNode(ctx, runId,
		func(header *protocol.RecordHeader, body *protocol.SessionEntryBody) (bool, error) {
			entry := sessionContinueEntryOf(body.GetItem())
			return harnessQuestionStoppedEntry(entry) && entry.Id() == key &&
				stop.matchesControl(header, record.writer.sidecarId, entry, body), nil
		}, func(view *SessionRunView, writerId Id) (bool, error) {
			if view == nil {
				return false, nil
			}
			for _, node := range view.Nodes {
				if node.Source != RecordSourceObserved || node.WriterSidecarId != writerId || node.untrustedAccounting {
					continue
				}
				entry := sessionContinueEntryOf(node.Body.GetItem())
				if !harnessQuestionStoppedEntry(entry) || entry.Id() != key {
					continue
				}
				if node.Invalid != nil {
					return false, ErrHarnessWorkHistory
				}
				header, err := questionVaultHeader(record, view, node)
				if err != nil {
					return false, err
				}
				if stop.matchesControl(header, writerId, entry, node.Body) {
					return true, nil
				}
			}
			if view.unheld {
				return false, ErrHarnessWorkHistory
			}
			return false, nil
		}, nil)
	return occupied, committed, err
}

// The device's sealed store keeps questions between the call and its ordinary
// session tool result. A prompt document holds at most the calls the larger
// strength cap admits, in at most QuestionRecordByteCount bytes for each.
// A per-run operation lock covers read, decide and commit.
type harnessQuestionJournal struct {
	open      *harnessStoreOpenRuns
	settings  *HarnessSettings
	stateLock sync.Mutex
	memory    map[Id]map[string][]byte
}

// The stored questions for one verified prompt.
type harnessQuestionPrompt struct {
	Version int                           `json:"version"`
	Prompt  harnessQuestionPromptPosition `json:"prompt"`
	Records []harnessQuestionRecord       `json:"records"`
}

// The first format requires the answer write to precede a tool result or any
// later sequential tool in its batch.
const harnessQuestionJournalVersion = 2

// One admitted question call, with its signed turn and winning outcome once settled.
type harnessQuestionRecord struct {
	Turn       harnessQuestionEntryIdentity `json:"turn"`
	TurnCount  int                          `json:"turn_count"`
	CallId     string                       `json:"call_id"`
	Request    HarnessQuestionRequest       `json:"request"`
	Resolution *HarnessQuestionResolution   `json:"resolution,omitempty"`
}

// Uses the device's sealed registry when available and memory for other Harness hosts.
func newHarnessQuestionJournal(openRuns HarnessOpenRuns, settings *HarnessSettings) *harnessQuestionJournal {
	open, _ := openRuns.(*harnessStoreOpenRuns)
	return &harnessQuestionJournal{open: open, settings: settings, memory: map[Id]map[string][]byte{}}
}

// The most calls one prompt document holds: the larger of the two strengths' caps, so a prompt
// asked at either strength reads back, once for those that nobody was there for and once for the person who came later.
func (self *harnessQuestionJournal) recordCount() int {
	return 2 * max(self.settings.QuestionStrongCallCount, self.settings.QuestionWeakCallCount)
}

// The most bytes one prompt document takes, written or read.
func (self *harnessQuestionJournal) byteCount() int {
	return self.recordCount() * self.settings.QuestionRecordByteCount
}

// Opens the sealed question directory under the run registry.
func (self *harnessQuestionJournal) store() (SidecarStore, error) {
	store, err := self.open.store()
	if err != nil {
		return nil, err
	}
	return store.Directory("questions", "")
}

// Names a prompt file by its run, ordinal, and signed node.
func harnessQuestionPromptName(runId Id, prompt harnessQuestionPromptPosition) string {
	return fmt.Sprintf("%s%020d-%s", harnessQuestionRunPrefix(runId), prompt.Order, prompt.Entry.NodeId.String())
}

// Returns the common file prefix for questions in one run.
func harnessQuestionRunPrefix(runId Id) string {
	return "run-" + runId.String() + "-"
}

// Reads the prompt's document or returns an empty one when it has no saved questions.
func (self *harnessQuestionJournal) load(runId Id, prompt harnessQuestionPromptPosition) (*harnessQuestionPrompt, error) {
	if !prompt.Entry.valid() || prompt.Order == 0 {
		return nil, ErrHarnessQuestionInvalid
	}
	document, err := self.read(runId, harnessQuestionPromptName(runId, prompt))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: prompt}, nil
	}
	if err != nil {
		return nil, err
	}
	if document.Prompt != prompt {
		return nil, ErrHarnessQuestionInvalid
	}
	return document, nil
}

// Reads a bounded prompt document and validates each request and resolution.
func (self *harnessQuestionJournal) read(runId Id, name string) (*harnessQuestionPrompt, error) {
	var encoded []byte
	if self.open != nil {
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		reader, err := store.Open(name)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		encoded, err = io.ReadAll(io.LimitReader(reader, int64(max(self.byteCount(), 0))+1))
		if err != nil {
			return nil, errors.Join(ErrHarnessQuestionInvalid, err)
		}
	} else {
		self.stateLock.Lock()
		encoded = self.memory[runId][name]
		self.stateLock.Unlock()
		if encoded == nil {
			return nil, ErrSidecarStoreAbsent
		}
	}
	if len(encoded) == 0 || len(encoded) > self.byteCount() {
		return nil, ErrHarnessQuestionInvalid
	}
	var document harnessQuestionPrompt
	if err := json.Unmarshal(encoded, &document); err != nil {
		return nil, err
	}
	if document.Version != harnessQuestionJournalVersion || !document.Prompt.Entry.valid() || document.Prompt.Order == 0 ||
		name != harnessQuestionPromptName(runId, document.Prompt) || len(document.Records) == 0 ||
		len(document.Records) > self.recordCount() {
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

// Checks a stored resolution against its request and the rules for its source.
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
		if answer.Why != "" {
			return false
		}
		checked, err := checkHarnessQuestionAnswers(request.Questions, answer.Answers)
		return request.Attended && err == nil && len(answer.Unanswered)+len(answer.Decisions) == 0 && reflect.DeepEqual(checked, answer.Answers)
	case HarnessQuestionUnattended:
		return !request.Attended && request.wentUnanswered(answer)
	case HarnessQuestionWithdrawn:
		return request.Attended && validHarnessQuestionText(answer.Why, 300, false) && len(answer.Answers)+len(answer.Unanswered)+len(answer.Decisions) == 0
	case HarnessQuestionTimeout:
		return request.Attended && request.wentUnanswered(answer)
	case HarnessQuestionCanceled:
		return request.Attended && reflect.DeepEqual(answer, request.resolution(answer.At, answer.Source))
	default:
		return false
	}
}

// Whether answer is what this release records where nobody answered, or what an earlier one did.
func (self *HarnessQuestionRequest) wentUnanswered(answer *HarnessQuestionResolution) bool {
	return reflect.DeepEqual(answer, self.unanswered(answer.At, answer.Source)) || reflect.DeepEqual(answer, self.recommend(answer.At, answer.Source))
}

// Commits a complete replacement of the prompt's question document. A document
// that read would refuse is refused here, so the stored one stays readable.
func (self *harnessQuestionJournal) save(runId Id, document *harnessQuestionPrompt) error {
	encoded, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if len(document.Records) > self.recordCount() || len(encoded) > self.byteCount() {
		return ErrHarnessQuestionInvalid
	}
	if self.open == nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.memory[runId] == nil {
			self.memory[runId] = map[string][]byte{}
		}
		self.memory[runId][harnessQuestionPromptName(runId, document.Prompt)] = encoded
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

// Admits a signed call within the prompt's limit or takes up its exact recovered question.
func (self *harnessQuestions) begin(ctx context.Context, call *HarnessCall, turn harnessQuestionTurn, questions []HarnessQuestion) (*harnessQuestionWait, *harnessQuestionRecord, error) {
	runId := call.Run().Id()
	unlock := lockHarnessQuestionRun(runId)
	defer unlock()
	identity := harnessQuestionEntryOf(ctx, self.harness.journal, runId, turn.id)
	if !identity.valid() || call.ToolCallId() == "" || len(call.ToolCallId()) > self.harness.settings.QuestionCallIdByteCount {
		return nil, nil, harnessNotAsked(fmt.Errorf("%w: the call has no id that the record can keep", ErrHarnessQuestionInvalid))
	}
	prompt, err := self.journal.load(runId, turn.prompt)
	if err != nil {
		return nil, nil, harnessNotAsked(fmt.Errorf("the questions did not read: %w", err))
	}
	var record *harnessQuestionRecord
	for i := range prompt.Records {
		prior := &prompt.Records[i]
		if prior.Turn.Key == turn.id && prior.CallId == call.ToolCallId() {
			recovered := turn.recovered
			if recovered == nil || recovered.Request.Id != prior.Request.Id || prior.Turn != identity ||
				prior.Request.AgentId != call.AgentId() || !reflect.DeepEqual(prior.Request.Questions, questions) {
				return nil, nil, ErrHarnessQuestionInvalid
			}
			record = prior
			break
		}
	}
	if record == nil {
		attended := call.Attached() || 0 < turn.waits
		if err := turn.limited(self.harness.settings, prompt.Records, attended); err != nil {
			return nil, nil, err
		}
		now := self.harness.clock.Now().UTC()
		record = &harnessQuestionRecord{Turn: identity, TurnCount: turn.turnCount, CallId: call.ToolCallId(),
			Request: HarnessQuestionRequest{
				Id: NewId(), AgentId: call.AgentId(), RunId: runId, Questions: questions,
				AskedAt: now, Attended: attended, Tainted: call.Run().Tainted(),
			},
		}
		if !record.Request.Attended {
			record.Resolution = record.Request.unanswered(now, HarnessQuestionUnattended)
		} else if timeout := turn.timeout(self.harness.settings); timeout > 0 {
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
	wait := &harnessQuestionWait{request: record.Request, prompt: turn.prompt, turn: record.Turn, callId: record.CallId, driven: 0 < turn.waits, done: make(chan struct{})}
	self.stateLock.Lock()
	if self.active[wait.request.Id] != nil {
		self.stateLock.Unlock()
		return nil, nil, ErrHarnessQuestionInvalid
	}
	self.active[wait.request.Id] = wait
	self.stateLock.Unlock()
	return wait, record, nil
}

// Durably chooses a resolution before waking the tool.
// If a previous commit was uncertain, its visible value still wins. Commit that
// same value before exposing it to callers.
func (self *harnessQuestions) resolve(wait *harnessQuestionWait, source HarnessQuestionSource, answers []HarnessQuestionAnswer, why string) error {
	runId := wait.request.RunId
	unlock := lockHarnessQuestionRun(runId)
	defer unlock()
	self.stateLock.Lock()
	pending := self.active[wait.request.Id] == wait && wait.answer == nil && (!wait.stopping || source == HarnessQuestionCanceled)
	self.stateLock.Unlock()
	if !pending {
		return ErrHarnessQuestionNotPending
	}
	now := self.harness.clock.Now().UTC()
	late := (source == HarnessQuestionPerson || source == HarnessQuestionWithdrawn) && wait.request.expired(now)
	if late {
		source = HarnessQuestionTimeout
	}
	answer := wait.request.resolution(now, source)
	switch source {
	case HarnessQuestionPerson:
		answer.Answers = answers
	case HarnessQuestionWithdrawn:
		answer.Why = why
	case HarnessQuestionTimeout:
		answer = wait.request.unanswered(now, source)
	}
	answer, settled, err := self.commitResolution(wait, answer)
	if err != nil {
		return err
	}
	if answer.Source == HarnessQuestionPerson {
		self.replayPersonWords(answer)
	}
	self.stateLock.Lock()
	wait.answer = answer
	close(wait.done)
	self.stateLock.Unlock()
	if settled || late {
		return ErrHarnessQuestionNotPending
	}
	return nil
}

// The per-run operation lock covers reading and writing the first resolution.
func (self *harnessQuestions) commitResolution(wait *harnessQuestionWait, answer *HarnessQuestionResolution) (*HarnessQuestionResolution, bool, error) {
	runId := wait.request.RunId
	document, err := self.journal.load(runId, wait.prompt)
	if err != nil {
		return nil, false, fmt.Errorf("the question did not read: %w", err)
	}
	for i := range document.Records {
		record := &document.Records[i]
		if record.Request.Id != wait.request.Id {
			continue
		}
		if record.Turn != wait.turn || record.CallId != wait.callId || record.Request.AgentId != wait.request.AgentId {
			return nil, false, ErrHarnessQuestionInvalid
		}
		settled := record.Resolution != nil
		if !settled {
			record.Request.Tainted = wait.request.Tainted
			record.Resolution = answer
		}
		if err := self.journal.save(runId, document); err != nil {
			return nil, false, fmt.Errorf("the answer did not persist: %w", err)
		}
		return record.Resolution, settled, nil
	}
	return nil, false, ErrHarnessQuestionNotPending
}

// Recognizes the reserved session note for a stopped question.
func harnessQuestionStoppedEntry(entry *HarnessPiEntry) bool {
	return entry != nil && entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessQuestionStopType
}

// Recognizes an assistant message ending in error or abort.
func harnessQuestionTerminalEntry(entry *HarnessPiEntry) bool {
	if entry == nil {
		return false
	}
	message := entry.Message()
	return message != nil && message.Role() == HarnessPiRoleAssistant &&
		(message.StopReason() == HarnessPiStopError || message.StopReason() == HarnessPiStopAborted)
}

// Identifies entries that can establish a stopped batch when authenticated.
func harnessQuestionStopControl(entry *HarnessPiEntry) bool {
	return harnessQuestionStoppedEntry(entry) || harnessQuestionTerminalEntry(entry)
}

// A local stop names the exact admitted question and both signed entries it belongs to.
type harnessQuestionStopWitness struct {
	RunId    Id                           `json:"run_id"`
	AgentId  Id                           `json:"agent_id"`
	Question Id                           `json:"question"`
	Prompt   harnessQuestionEntryIdentity `json:"prompt"`
	Turn     harnessQuestionEntryIdentity `json:"turn"`
	Slot     uint64                       `json:"slot,omitempty"`
}

// The only possible parents are the verified entries in the interrupted batch.
type harnessQuestionStopProof struct {
	witness harnessQuestionStopWitness
	parents map[string]harnessQuestionEntryIdentity
}

// Derives the stop note key from the question and its collision slot.
func harnessQuestionStopKey(id Id, slot uint64) string {
	key := "question-stop-" + id.String()
	if slot != 0 {
		key += "-" + strconv.FormatUint(slot, 10)
	}
	return key
}

// Verifies the stop's session parent and chain hash against an entry in the batch.
func (self harnessQuestionStopProof) matchesParent(entry *HarnessPiEntry, identity harnessQuestionEntryIdentity, recordedParent []byte) bool {
	if entry == nil || identity.Key != entry.Id() || !identity.valid() {
		return false
	}
	parentKey, _ := entry.ParentId()
	parent := self.parents[parentKey]
	return parent.valid() && (recordedParent == nil || bytes.Equal(recordedParent, parent.NodeId[:])) &&
		sessionChainSha256(parent.ChainSha256[:], identity.ItemSha256[:]) == identity.ChainSha256
}

// Checks the stop's parent and the exact question and turn it names.
func (self harnessQuestionStopProof) matches(entry *HarnessPiEntry, identity harnessQuestionEntryIdentity, recordedParent []byte) bool {
	if !self.matchesParent(entry, identity, recordedParent) {
		return false
	}
	witness, ok := harnessQuestionStopWitnessOf(entry)
	expected := self.witness
	expected.Slot = witness.Slot
	return ok && witness == expected
}

// The key is fixed by the admitted question and its deterministic collision slot.
func harnessQuestionStopWitnessOf(entry *HarnessPiEntry) (harnessQuestionStopWitness, bool) {
	var witness harnessQuestionStopWitness
	if !harnessQuestionStoppedEntry(entry) {
		return witness, false
	}
	decoder := json.NewDecoder(bytes.NewReader(entry.Field("data")))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&witness)
	return witness, err == nil && witness.Question != (Id{}) && witness.RunId != (Id{}) && witness.AgentId != (Id{}) &&
		witness.Prompt.valid() && witness.Turn.valid() && entry.Id() == harnessQuestionStopKey(witness.Question, witness.Slot)
}

// Only the local observed record binds a stop to the admitted run and agent.
func (self harnessQuestionStopProof) matchesControl(header *protocol.RecordHeader, writerId Id, entry *HarnessPiEntry, body *protocol.SessionEntryBody) bool {
	return harnessQuestionObservedHeader(header, writerId, self.witness.RunId, self.witness.AgentId) && self.matchesBody(entry, body)
}

// Checks that an authenticated header names the local writer, run, and agent.
func harnessQuestionObservedHeader(header *protocol.RecordHeader, writerId, runId, agentId Id) bool {
	return RecordKind(header.GetKind()) == RecordKindSessionEntry && RecordSource(header.GetSource()) == RecordSourceObserved &&
		bytes.Equal(header.GetWriterSidecarId(), writerId[:]) && bytes.Equal(header.GetRunId(), runId[:]) &&
		bytes.Equal(header.GetAgentId(), agentId[:])
}

// Checks a stop entry's body, provenance, and signed link to its parent.
func (self harnessQuestionStopProof) matchesBody(entry *HarnessPiEntry, body *protocol.SessionEntryBody) bool {
	if !harnessQuestionStopControl(entry) || body.GetType() != uint32(SessionNodeTypeOfPi(entry.Type())) {
		return false
	}
	if untrusted, _ := sessionHarnessEntryTrust(entry); untrusted {
		return false
	}
	if len(body.GetNodeId()) != len(Id{}) || len(body.GetItemSha256()) != sha256.Size || len(body.GetChainSha256()) != sha256.Size ||
		len(body.GetParentNodeId()) != len(Id{}) || len(body.GetParentRunId()) != 0 {
		return false
	}
	identity := harnessQuestionEntryIdentity{Key: entry.Id(), NodeId: Id(body.GetNodeId()),
		ItemSha256: [sha256.Size]byte(body.GetItemSha256()), ChainSha256: [sha256.Size]byte(body.GetChainSha256())}
	parentKey, _ := entry.ParentId()
	parent := self.parents[parentKey]
	if !self.matchesParent(entry, identity, body.GetParentNodeId()) ||
		SessionNodeCheck(body, &SessionNodeCheckArgs{ParentChainSha256: parent.ChainSha256[:]}) != nil {
		return false
	}
	if harnessQuestionTerminalEntry(entry) {
		return true
	}
	return self.matches(entry, identity, body.GetParentNodeId())
}

// Records a signed stop away from the model's path and reuses a matching note on retry.
func (self *harnessQuestions) journalQuestionStop(ctx context.Context, native *harnessWorkContext, wait *harnessQuestionWait, at time.Time) error {
	if native == nil {
		return ErrHarnessRunInvalid
	}
	agent := native.agent
	runId, agentId := wait.request.RunId, wait.request.AgentId
	paths, canRead := self.harness.journal.(harnessQuestionPathJournal)
	if !canRead || agent.run.Id() != runId || agent.id != agentId {
		return ErrHarnessQuestionInvalid
	}
	leaf := func() string {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return agent.leafNodeId
	}()
	identify := func(key string) harnessQuestionEntryIdentity {
		return harnessQuestionEntryOf(ctx, self.harness.journal, runId, key)
	}
	parent := identify(leaf)
	prompt, turn := wait.prompt.Entry, wait.turn
	if !prompt.valid() {
		prompt = identify(prompt.Key)
	}
	if !turn.valid() {
		turn = identify(turn.Key)
	}
	if !parent.valid() || !prompt.valid() || !turn.valid() {
		return ErrHarnessQuestionInvalid
	}
	witness := harnessQuestionStopWitness{RunId: runId, AgentId: agentId, Question: wait.request.Id, Prompt: prompt, Turn: turn}
	proof := harnessQuestionStopProof{witness: witness, parents: map[string]harnessQuestionEntryIdentity{leaf: parent}}
	stopAt := func(key string, attempted bool) (occupied bool, committed bool, err error) {
		if journal, ok := self.harness.journal.(*harnessSessionJournal); ok {
			return journal.questionStopAt(ctx, runId, key, &proof, attempted)
		}
		if path, err := paths.questionPath(runId, key); err == nil && len(path) > 0 && path[len(path)-1].RunId == runId {
			held := path[len(path)-1]
			return true, !held.Untrusted && !held.untrustedAccounting && held.AgentId == agentId &&
				proof.matches(held.Entry, identify(key), nil), nil
		}
		return false, false, nil
	}
	var key string
	for slot := uint64(0); ; slot++ {
		key = harnessQuestionStopKey(wait.request.Id, slot)
		occupied, committed, err := stopAt(key, wait.stopAttemptedKey == key)
		if err != nil || committed {
			return err
		}
		if !occupied {
			witness.Slot = slot
			break
		}
	}
	data, err := json.Marshal(witness)
	if err != nil {
		return err
	}
	marks, err := agent.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	// A stop ends this branch without putting a synthetic tool result or
	// the stop note on the path the model reads next.
	entry := NewHarnessPiCustomEntry(key, leaf, at, harnessQuestionStopType, data)
	wait.stopAttemptedKey = key
	if err := agent.appendNode(ctx, &HarnessJournalNode{
		RunId: runId, AgentId: agentId, Entry: entry, Tainted: agent.run.Tainted(), Marks: marks,
	}); err != nil {
		return err
	}
	_, committed, err := stopAt(key, true)
	if err != nil {
		return err
	}
	if !committed {
		return ErrHarnessQuestionInvalid
	}
	return nil
}

// Returns the current safety inputs if the host can supply them.
func (self *harnessQuestions) safetyInputs() *SafetyInputs {
	if self.safety != nil {
		if inputs, err := self.safety(); err == nil {
			return inputs
		}
	}
	return nil
}

// Applies committed person text in order along the run's selected path.
func (self *harnessQuestions) replayPersonWords(answer *HarnessQuestionResolution) {
	inputs := self.safetyInputs()
	agent, exists := self.harness.agentOf(answer.AgentId)
	paths, canRead := self.harness.journal.(harnessQuestionPathJournal)
	if inputs == nil || !exists || !canRead || agent.run.Id() != answer.RunId {
		return
	}
	agent.stateLock.Lock()
	leaf := agent.leafNodeId
	agent.stateLock.Unlock()
	path, err := paths.questionPath(answer.RunId, leaf)
	if err != nil {
		return
	}
	ctx := context.Background()
	identify := func(node *HarnessJournalNode) harnessQuestionEntryIdentity {
		if node.untrustedAccounting {
			return harnessQuestionEntryIdentity{}
		}
		return harnessQuestionEntryOf(ctx, self.harness.journal, answer.RunId, node.Entry.Id())
	}
	prompts, turns := harnessQuestionLineage(answer.RunId, path, identify)
	for _, position := range prompts {
		if !position.Entry.valid() {
			continue
		}
		prompt, err := self.journal.load(answer.RunId, position)
		if err != nil {
			return
		}
		for i, record := range prompt.Records {
			if matchesHarnessQuestionOnPath(agent, position, &record, turns[record.Turn.Key], identify) {
				noteHarnessQuestionTargets(inputs, &record.Request)
				noteHarnessQuestionPersonWords(inputs, record.Resolution, position.Order, i+1)
			}
		}
	}
}

// Keeps a tainted run's question among what the run may have copied from untrusted text, so that a target the person only
// picked there is not taken for one they named.
func noteHarnessQuestionTargets(inputs *SafetyInputs, request *HarnessQuestionRequest) {
	if inputs == nil || !request.Tainted {
		return
	}
	texts := []string{}
	for _, question := range request.Questions {
		texts = append(texts, question.Question, question.Header)
		for _, option := range question.Options {
			texts = append(texts, option.Label, option.Description, option.Preview)
		}
	}
	inputs.questionTargets(request.RunId, texts)
}

// Records exact Other text from the person with its durable prompt and call order.
func noteHarnessQuestionPersonWords(inputs *SafetyInputs, answer *HarnessQuestionResolution, prompt uint64, call int) {
	if inputs == nil || answer == nil || answer.Source != HarnessQuestionPerson {
		return
	}
	var words []string
	for _, item := range answer.Answers {
		if item.Other != nil {
			words = append(words, *item.Other)
		}
	}
	inputs.questionPersonWords(answer.RunId, prompt, call, words)
}

// An assistant entry paired with its original prompt on the selected path.
type harnessQuestionPathTurn struct {
	node   *HarnessJournalNode
	prompt harnessQuestionPromptPosition
}

// The original prompt and its assistant calls occupy the same selected path
// when replayed live or reopened. Registry files alone cannot select a path.
func harnessQuestionLineage(runId Id, path []*HarnessJournalNode, identify func(*HarnessJournalNode) harnessQuestionEntryIdentity) (
	[]harnessQuestionPromptPosition, map[string]harnessQuestionPathTurn) {
	var prompts []harnessQuestionPromptPosition
	var current harnessQuestionPromptPosition
	turns := map[string]harnessQuestionPathTurn{}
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
			current = harnessQuestionPromptPosition{Entry: identify(node), Order: uint64(len(prompts) + 1)}
			prompts = append(prompts, current)
		} else if current.Entry.valid() && message.Role() == HarnessPiRoleAssistant &&
			message.object.str(harnessQuestionPromptIdMember) == current.Entry.Key {
			turns[node.Entry.Id()] = harnessQuestionPathTurn{node: node, prompt: current}
		}
	}
	return prompts, turns
}

// The signed assistant turn and the question the deferred result identifies.
type harnessQuestionReceiptKey struct {
	turn     string
	question Id
}

// A deferred question requires the signed receipt on the selected path, in
// the matching batch. A side branch or an unmatched call id grants no reply.
func harnessDeferredReceipts(agent *harnessAgent, path []*HarnessJournalNode, turns map[string]harnessQuestionPathTurn,
	identify func(*HarnessJournalNode) harnessQuestionEntryIdentity) map[harnessQuestionReceiptKey]*HarnessPiMessage {
	receipts := map[harnessQuestionReceiptKey]*HarnessPiMessage{}
	var turn string
	var batch []*HarnessPiToolCall
	for _, node := range path {
		if node == nil || node.Entry == nil || node.RunId != agent.run.Id() {
			break
		}
		message := node.Entry.Message()
		if message == nil || sessionHarnessIsSystem(node.Entry) {
			continue
		}
		switch message.Role() {
		case HarnessPiRoleAssistant:
			batch = nil
			turn = node.Entry.Id()
			if turns[turn].node == node && identify(node).valid() {
				if calls, err := harnessRecordedToolCalls(message); err == nil {
					batch = calls
				}
			}
		case HarnessPiRoleToolResult:
			if len(batch) == 0 || batch[0].Id != message.ToolCallId() || batch[0].Name != message.ToolName() {
				batch = nil
				continue
			}
			batch = batch[1:]
			if message.ToolName() != HarnessToolAskPerson || message.IsError() || node.Untrusted || node.AgentId != agent.id || !identify(node).valid() {
				continue
			}
			var receipt struct {
				Asked Id `json:"asked"`
			}
			if json.Unmarshal(message.Details(), &receipt) == nil && receipt.Asked != (Id{}) {
				receipts[harnessQuestionReceiptKey{turn: turn, question: receipt.Asked}] = message
			}
		default:
			batch = nil
		}
	}
	return receipts
}

// Compare a native question receipt with the exact text and identifier made
// by the broker, including the notice which accompanied the call.
func (self *harnessQuestionRecord) hasReceipt(result *HarnessPiMessage) bool {
	if !self.Request.Attended || result == nil || result.ToolCallId() != self.CallId {
		return false
	}
	receipt := self.Request.asked()
	return bytes.Equal(result.Details(), receipt.Details) && result.Text() == receipt.Text
}

// The sealed journal supplies the winning answer before its ordinary result.
func (self *harnessQuestions) restore(ctx context.Context, agent *harnessAgent, path, nodes []*HarnessJournalNode) error {
	runId := agent.run.Id()
	unlock := lockHarnessQuestionRun(runId)
	defer unlock()

	identify := func(node *HarnessJournalNode) harnessQuestionEntryIdentity {
		return harnessQuestionRecordedEntry(self.harness.journal, node)
	}
	prompts, turns := harnessQuestionLineage(runId, path, identify)
	if len(prompts) == 0 {
		return nil
	}
	agent.questionPrompt = prompts[len(prompts)-1]
	if !agent.questionPrompt.Entry.valid() {
		return nil
	}
	inputs := self.safetyInputs()
	receipts := harnessDeferredReceipts(agent, path, turns, identify)
	var current *harnessQuestionPrompt
	for _, position := range prompts {
		if !position.Entry.valid() || (inputs == nil && len(receipts) == 0 && position != agent.questionPrompt) {
			continue
		}
		prompt, err := self.journal.load(runId, position)
		if err != nil {
			return err
		}
		for i, record := range prompt.Records {
			if matchesHarnessQuestionOnPath(agent, position, &record, turns[record.Turn.Key], identify) {
				noteHarnessQuestionTargets(inputs, &record.Request)
				noteHarnessQuestionPersonWords(inputs, record.Resolution, position.Order, i+1)
				key := harnessQuestionReceiptKey{turn: record.Turn.Key, question: record.Request.Id}
				if record.Resolution == nil && record.hasReceipt(receipts[key]) {
					agent.reopenedQuestions = append(agent.reopenedQuestions, &harnessQuestionWait{request: record.Request,
						prompt: position, turn: record.Turn, callId: record.CallId, done: make(chan struct{})})
				}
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
	return self.resumeQuestionTail(ctx, agent, current, path, nodes)
}

// Checks that the sealed question belongs to exactly one native call on the prompt's path.
func matchesHarnessQuestionOnPath(agent *harnessAgent, position harnessQuestionPromptPosition, record *harnessQuestionRecord,
	turn harnessQuestionPathTurn, identify func(*HarnessJournalNode) harnessQuestionEntryIdentity) bool {
	if turn.node == nil || turn.prompt != position || record.Request.AgentId != agent.id ||
		turn.node.RunId != agent.run.Id() || identify(turn.node) != record.Turn {
		return false
	}
	calls, err := harnessRecordedToolCalls(turn.node.Entry.Message())
	if err != nil {
		return false
	}
	matched := 0
	for _, call := range calls {
		if call.Id == record.CallId && call.Name == HarnessToolAskPerson {
			matched++
		}
	}
	return matched == 1
}

// The context key for checking a detached stop during reopen.
type harnessQuestionReopenKey struct{}

// Verifies whether an unindexed stop can be omitted from model context.
type harnessQuestionReopenCheck func(*HarnessJournalNode) bool

// The local snapshot must stay complete while a missing stop index is checked.
type harnessQuestionReopenVault struct {
	record      *SidecarRecord
	view        *SessionRunView
	revision    uint64
	readerHead  RecordChainHead
	writerState sessionWorkProofState
}

// Reads this writer's contiguous verified vault head with its view revision.
func (self *RecordReader) questionWriterHead(vaultId, writerId Id) (RecordChainHead, uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[vaultId]
	if log == nil || !log.complete {
		return RecordChainHead{}, 0, false
	}
	chain := log.writerChains[writerId]
	if chain == nil {
		return RecordChainHead{}, log.searchRevision, true
	}
	if chain.head != uint64(len(chain.seqLeafs)) || len(chain.forkedLeafs) != 0 {
		return RecordChainHead{}, 0, false
	}
	return RecordChainHead{Seq: chain.head, Leaf: chain.seqLeafs[chain.head]}, log.searchRevision, true
}

// Captures a complete local vault view and the writer state used to check it.
func (self *harnessSessionJournal) questionReopenVault(runId Id) *harnessQuestionReopenVault {
	_, record, err := self.questionSession()
	if err != nil {
		return nil
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil
	}
	writerState, err := record.writer.workProofState(vaultId)
	readerHead, revision, complete := record.reader.questionWriterHead(vaultId, record.writer.sidecarId)
	if err != nil || writerState.incomplete || !complete {
		return nil
	}
	view, err := reader.view(vaultId, runId, 0)
	if err != nil || view.unheld {
		return nil
	}
	return &harnessQuestionReopenVault{record: record, view: view, revision: revision, readerHead: readerHead, writerState: writerState}
}

// Checks that the reader and writer still match the captured snapshot.
func (self *harnessQuestionReopenVault) stable() bool {
	writerState, err := self.record.writer.workProofState(self.view.LogId)
	readerHead, revision, complete := self.record.reader.questionWriterHead(self.view.LogId, self.record.writer.sidecarId)
	return err == nil && writerState == self.writerState && complete && readerHead == self.readerHead && revision == self.revision
}

// Returns only the cached authenticated header bytes and leaf, without opening
// or copying any bodies. A changed reader revision invalidates the proof.
func (self *harnessQuestionReopenVault) readLeaf(seq uint64) (leaf [sha256.Size]byte, signed []byte, ok bool) {
	reader := self.record.reader
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[self.view.LogId]
	if log == nil || !log.complete || log.searchRevision != self.revision {
		return leaf, nil, false
	}
	chain := log.writerChains[self.record.writer.sidecarId]
	if chain == nil {
		return leaf, nil, false
	}
	leaf, ok = chain.seqLeafs[seq]
	entry := log.leafEntries[leaf]
	if !ok || entry == nil || entry.Leaf != leaf || entry.State == RecordEntryForked || len(entry.SignedBytes) == 0 {
		return leaf, nil, false
	}
	return leaf, entry.SignedBytes, true
}

// A contiguous count alone does not check a successor read before its
// predecessor. Match each signed predecessor hash against the held leaf.
func (self *harnessQuestionReopenVault) checkedReadChain(ctx context.Context) bool {
	var previous [sha256.Size]byte
	writerId, logId := self.record.writer.sidecarId, self.view.LogId
	for seq := uint64(1); seq <= self.readerHead.Seq; seq++ {
		leaf, signed, ok := self.readLeaf(seq)
		if ctx.Err() != nil || !ok {
			return false
		}
		header, signedHeader, err := recordSignedHeader(signed)
		if err != nil || header.LeafHash() != leaf || header.Header.GetSeq() != seq ||
			!bytes.Equal(signedHeader.GetSignerId(), writerId[:]) || !bytes.Equal(header.Header.GetWriterSidecarId(), writerId[:]) ||
			!bytes.Equal(header.Header.GetLogId(), logId[:]) ||
			!bytes.Equal(header.Header.GetPrevSha256(), previous[:]) {
			return false
		}
		previous = leaf
	}
	return previous == self.readerHead.Leaf
}

// The ordinary Pi tree cannot prove a node has no signed descendants. Both
// held and queued children count, independent of their record source or agent.
// A nil set means the run's signed parent links could not be checked.
func (self *harnessQuestionReopenVault) signedParentNodeIds(ctx context.Context) map[Id]bool {
	if !self.checkedReadChain(ctx) {
		return nil
	}
	parentNodeIds := map[Id]bool{}
	addParent := func(body *protocol.SessionEntryBody) {
		parent, parentRun := body.GetParentNodeId(), body.GetParentRunId()
		if len(parent) == len(Id{}) && (len(parentRun) == 0 || bytes.Equal(parentRun, self.view.RunId[:])) {
			parentNodeIds[Id(parent)] = true
		}
	}
	for _, node := range self.view.Nodes {
		if ctx.Err() != nil || node.Invalid != nil || node.Body == nil {
			return nil
		}
		addParent(node.Body)
	}
	writer := self.record.writer
	pending, err := writer.chain.Pending(self.view.LogId)
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	if err != nil {
		return nil
	}
	chainHead := self.readerHead
	for _, entry := range pending {
		if ctx.Err() != nil {
			return nil
		}
		header, signed, err := recordSignedHeader(entry.Signed)
		if err != nil {
			return nil
		}
		if !bytes.Equal(header.Header.GetWriterSidecarId(), writer.sidecarId[:]) || !bytes.Equal(signed.GetSignerId(), writer.sidecarId[:]) ||
			!bytes.Equal(header.Header.GetLogId(), self.view.LogId[:]) || header.Header.GetSeq() != entry.Seq || header.LeafHash() != entry.Leaf ||
			bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
				bridge.SignedKeyAlgSigning, writer.identityPublicKey) != nil {
			return nil
		}
		if entry.Seq <= self.readerHead.Seq {
			if leaf, _, ok := self.readLeaf(entry.Seq); !ok || leaf != entry.Leaf {
				return nil
			}
			continue
		}
		if entry.Seq != chainHead.Seq+1 || !bytes.Equal(header.Header.GetPrevSha256(), chainHead.Leaf[:]) {
			return nil
		}
		chainHead = RecordChainHead{Seq: entry.Seq, Leaf: entry.Leaf}
		if RecordKind(header.Header.GetKind()) != RecordKindSessionEntry || !bytes.Equal(header.Header.GetRunId(), self.view.RunId[:]) {
			continue
		}
		body, err := self.record.pendingSessionWorkNode(header, entry)
		if err != nil || body == nil || recordSessionEntryValidate(body) != nil {
			return nil
		}
		addParent(body)
	}
	// An acknowledgement can remove a queued entry before this reader sees
	// the push. Every leaf through the durable writer head must be present.
	if chainHead != self.writerState.head {
		return nil
	}
	return parentNodeIds
}

// An unindexed stop is unnecessary to model context only after its signed
// evidence and the sealed question it names pass. Ordinary reopen does no
// extra record reads. A candidate uses one local vault view for this reopen.
func (self *harnessQuestions) reopenContext(ctx context.Context, agent *harnessAgent, keyNodes map[string]*HarnessJournalNode) context.Context {
	journal, ok := self.harness.journal.(*harnessSessionJournal)
	if !ok {
		return ctx
	}
	runId := agent.run.Id()
	vault := sync.OnceValue(func() *harnessQuestionReopenVault {
		return journal.questionReopenVault(runId)
	})
	signedParents := sync.OnceValue(func() map[Id]bool {
		if snapshot := vault(); snapshot != nil {
			return snapshot.signedParentNodeIds(ctx)
		}
		return nil
	})
	type observed struct {
		header *protocol.RecordHeader
		body   *protocol.SessionEntryBody
	}
	observedNodes := map[*HarnessJournalNode]observed{}
	observedNode := func(node *HarnessJournalNode) observed {
		if stored, ok := observedNodes[node]; ok {
			return stored
		}
		observedNodes[node] = observed{}
		if node == nil || node.RunId != runId || node.recorded == nil || node.untrustedAccounting || node.recordSequence == 0 {
			return observed{}
		}
		snapshot := vault()
		if snapshot == nil {
			return observed{}
		}
		raw, ok := snapshot.view.Node(node.recorded.NodeId)
		if !ok || raw.Seq != node.recordSequence || raw.Invalid != nil || raw.untrustedAccounting || !node.recorded.matches(raw.Body) {
			return observed{}
		}
		header, err := questionVaultHeader(snapshot.record, snapshot.view, raw)
		if err != nil || !harnessQuestionObservedHeader(header, snapshot.record.writer.sidecarId, runId, agent.id) {
			return observed{}
		}
		stored := observed{header: header, body: raw.Body}
		observedNodes[node] = stored
		return stored
	}
	observedLink := func(parent, child *HarnessJournalNode) bool {
		before, after := observedNode(parent), observedNode(child)
		if before.body == nil || after.body == nil || after.header.GetSeq() <= before.header.GetSeq() ||
			len(after.body.GetParentRunId()) != 0 || !bytes.Equal(after.body.GetParentNodeId(), before.body.GetNodeId()) {
			return false
		}
		chain := sessionChainSha256(before.body.GetChainSha256(), after.body.GetItemSha256())
		return bytes.Equal(chain[:], after.body.GetChainSha256())
	}
	check := harnessQuestionReopenCheck(func(node *HarnessJournalNode) bool {
		if ctx.Err() != nil || node == nil || node.RunId != runId || node.Untrusted {
			return false
		}
		witness, ok := harnessQuestionStopWitnessOf(node.Entry)
		if !ok || witness.RunId != runId || witness.AgentId != agent.id {
			return false
		}
		parentKey, _ := node.Entry.ParentId()
		proof := self.reopenedQuestionStopProof(agent, witness, parentKey, keyNodes, observedLink)
		if proof == nil || !observedLink(keyNodes[parentKey], node) {
			return false
		}
		stop := observedNode(node)
		snapshot := vault()
		if !proof.matchesControl(stop.header, snapshot.record.writer.sidecarId, sessionContinueEntryOf(stop.body.GetItem()), stop.body) {
			return false
		}
		parents := signedParents()
		return parents != nil && !parents[node.recorded.NodeId] && ctx.Err() == nil && snapshot.stable()
	})
	return context.WithValue(ctx, harnessQuestionReopenKey{}, check)
}

// A detached stop takes its original prompt and batch from its own ancestry.
// Earlier stops can remain in the record when a new prompt is already open.
func (self *harnessQuestions) reopenedQuestionStopProof(agent *harnessAgent, witness harnessQuestionStopWitness, parentKey string,
	keyNodes map[string]*HarnessJournalNode, observedLink func(parent, child *HarnessJournalNode) bool) *harnessQuestionStopProof {
	runId := agent.run.Id()
	identify := func(node *HarnessJournalNode) harnessQuestionEntryIdentity {
		return harnessQuestionRecordedEntry(self.harness.journal, node)
	}
	var path []*HarnessJournalNode
	seen := map[string]bool{}
	for key := parentKey; key != ""; {
		if seen[key] {
			return nil
		}
		node := keyNodes[key]
		if node == nil || node.RunId != runId || node.Entry == nil {
			break
		}
		seen[key] = true
		path = append(path, node)
		key, _ = node.Entry.ParentId()
	}
	slices.Reverse(path)
	_, turns := harnessQuestionLineage(runId, path, identify)
	turn := turns[witness.Turn.Key]
	if turn.node == nil || turn.prompt.Entry != witness.Prompt || identify(turn.node) != witness.Turn {
		return nil
	}
	promptIndex := slices.Index(path, keyNodes[witness.Prompt.Key])
	if promptIndex < 0 {
		return nil
	}
	// The item's Pi parent key and the signed session parent are separate.
	// Each link through the admitted turn must agree in both records.
	for i := promptIndex + 1; i < len(path); i++ {
		if !observedLink(path[i-1], path[i]) {
			return nil
		}
	}
	document, err := self.journal.load(runId, turn.prompt)
	if err != nil {
		return nil
	}
	toolCalls, err := harnessRecordedToolCalls(turn.node.Entry.Message())
	if err != nil {
		return nil
	}
	next := 0
	for _, node := range path[slices.Index(path, turn.node)+1:] {
		message := node.Entry.Message()
		if message == nil || sessionHarnessIsSystem(node.Entry) {
			continue
		}
		if next >= len(toolCalls) || !identify(node).valid() || message.Role() != HarnessPiRoleToolResult ||
			message.ToolCallId() != toolCalls[next].Id || message.ToolName() != toolCalls[next].Name {
			return nil
		}
		next++
	}
	if next >= len(toolCalls) || toolCalls[next].Name != HarnessToolAskPerson {
		return nil
	}
	for _, record := range document.Records {
		if record.Request.Id == witness.Question && record.CallId == toolCalls[next].Id &&
			matchesHarnessQuestionOnPath(agent, turn.prompt, &record, turn, identify) {
			return &harnessQuestionStopProof{
				witness: harnessQuestionStopWitness{RunId: record.Request.RunId, AgentId: record.Request.AgentId, Question: record.Request.Id,
					Prompt: document.Prompt.Entry, Turn: record.Turn},
				parents: map[string]harnessQuestionEntryIdentity{parentKey: identify(keyNodes[parentKey])},
			}
		}
	}
	return nil
}

// Finds the assistant call and its recorded results at the end of the run's selected path.
func (self *harnessQuestions) resumeQuestionTail(ctx context.Context, agent *harnessAgent, prompt *harnessQuestionPrompt, path, nodes []*HarnessJournalNode) error {
	var finished []*HarnessPiMessage
	tailKeys := map[string]*HarnessJournalNode{}
	for _, node := range slices.Backward(path) {
		if node == nil || node.RunId != agent.run.Id() || node.Entry == nil {
			return nil
		}
		tailKeys[node.Entry.Id()] = node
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
			return self.resumeQuestionBatch(ctx, agent, prompt, node, message, finished, tailKeys, path[len(path)-1], nodes)
		default:
			return nil
		}
	}
	return nil
}

// Checks the recorded results and prepares the unfinished calls when recovery is unambiguous.
func (self *harnessQuestions) resumeQuestionBatch(ctx context.Context, agent *harnessAgent, prompt *harnessQuestionPrompt, node *HarnessJournalNode,
	message *HarnessPiMessage, finished []*HarnessPiMessage, tailKeys map[string]*HarnessJournalNode, tail *HarnessJournalNode, nodes []*HarnessJournalNode) error {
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
	calls, err := harnessRecordedToolCalls(message)
	if err != nil || len(finished) > len(calls) {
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
		if result == nil || result.ToolCallId() != call.Id || result.ToolName() != call.Name {
			return ErrHarnessQuestionInvalid
		}
		if _, err := harnessRecordedBlocks(result); err != nil {
			return ErrHarnessQuestionInvalid
		}
		if record := records[call.Id]; record != nil {
			if record.Resolution != nil && record.Resolution.Source == HarnessQuestionCanceled {
				return nil
			}
			// A deferred answer is recorded separately from the tool's immediate receipt.
			if record.hasReceipt(result) {
				continue
			}
			var ordinary HarnessQuestionResolution
			if json.Unmarshal(result.Details(), &ordinary) != nil || !reflect.DeepEqual(record.Resolution, &ordinary) ||
				!record.Resolution.answered(result.Text()) {
				return ErrHarnessQuestionInvalid
			}
		}
	}
	remaining := calls[len(finished):]
	var record *harnessQuestionRecord
	var stop *harnessQuestionStopProof
	if len(remaining) > 0 {
		record = records[remaining[0].Id]
		if record != nil {
			parents := make(map[string]harnessQuestionEntryIdentity, len(tailKeys))
			for key, held := range tailKeys {
				parents[key] = harnessQuestionRecordedEntry(self.harness.journal, held)
			}
			stop = &harnessQuestionStopProof{
				witness: harnessQuestionStopWitness{RunId: record.Request.RunId, AgentId: record.Request.AgentId,
					Question: record.Request.Id, Prompt: prompt.Prompt.Entry, Turn: record.Turn},
				parents: parents,
			}
		}
	}
	seenTail := map[string]bool{}
	afterTurn := false
	for _, aside := range nodes {
		if aside == nil || aside.RunId != agent.run.Id() || aside.Entry == nil {
			continue
		}
		key := aside.Entry.Id()
		if tailKeys[key] != nil {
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
			if output.Role() == HarnessPiRoleToolResult && (tailKeys[parent] != nil || later && records[output.ToolCallId()] != nil) {
				return ErrHarnessQuestionInvalid
			}
		}
	}
	if record == nil || record.Resolution != nil && record.Resolution.Source == HarnessQuestionCanceled {
		return nil
	}
	proof, ok := self.harness.journal.(harnessQuestionContinuationJournal)
	if !ok {
		return nil
	}
	if clear, err := proof.questionContinuationClear(ctx, tail, stop); !clear || err != nil {
		// The historical run remains available while the local writer or
		// the vault may hold an unseen result or stop for this turn.
		return nil
	}
	message.object.set(harnessQuestionTurnIdMember, record.Turn.Key)
	agent.paused = &harnessPause{turnCount: record.TurnCount, message: message, remaining: remaining, results: finished, recoveredQuestion: record}
	return nil
}

// Adds the question's prompt and turn identity to the batch context.
func harnessQuestionBatchTurn(ctx context.Context, message *HarnessPiMessage, prompt harnessQuestionPromptPosition,
	strength HarnessStrength, questionCap int64, turnCount int, recovered *harnessQuestionRecord, programTimeout time.Duration) (context.Context, bool) {
	id := message.object.str(harnessQuestionTurnIdMember)
	if id == "" || prompt.Entry.Key == "" || message.object.str(harnessQuestionPromptIdMember) != prompt.Entry.Key {
		return ctx, false
	}
	turn := harnessQuestionTurn{id: id, prompt: prompt, strength: strength, questionCap: questionCap, turnCount: turnCount, recovered: recovered,
		programTimeout: programTimeout}
	return context.WithValue(ctx, harnessQuestionTurnKey{}, turn), recovered != nil
}

// The absolute deadline belongs to the first durable request, including downtime.
func (self *HarnessQuestionRequest) expired(now time.Time) bool {
	return !self.Deadline.IsZero() && !now.Before(self.Deadline)
}
