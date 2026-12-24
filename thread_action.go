//go:build !ios_extension && !sidecar_http

// The two calls behind Finish, Drop and Restore (§36.12, §36.13). A preview grants no authority.
// On the second call, rebuild it from this person's complete vault and the current on-device state.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrThreadReviewChanged = errors.New("the thread changed, review it again")
	ErrThreadNeedsOwner    = errors.New("open this thread in the view that owns it")
	ErrThreadNoSession     = errors.New("open a harness with sidecar on the device that holds this work")
)

const (
	ThreadFinish  = "finish"
	ThreadDrop    = "drop"
	ThreadRestore = "restore"
)

// A person chooses one row, or all eligible work in one repository or the entire review. Never accept a
// caller's preview, source, tip, repository path to delete, command list or target as an execution plan.
type ThreadChoice struct {
	ClosePull   bool                    `json:"closePull,omitempty"`
	Backlog     string                  `json:"backlog,omitempty"`
	Verb        string                  `json:"verb"`
	Id          string                  `json:"id,omitempty"`
	All         bool                    `json:"all,omitempty"`
	Repository  string                  `json:"repository,omitempty"`
	Always      bool                    `json:"always,omitempty"`
	Practice    string                  `json:"practice,omitempty"`
	Recommended bool                    `json:"recommended,omitempty"`
	Answer      string                  `json:"answer,omitempty"`
	Answers     []HarnessQuestionAnswer `json:"answers,omitempty"`
}

// A new preview is required whenever the choice, answer, thread version or work being shown changes.
type ThreadPreview struct {
	ClosePullAvailable bool                    `json:"closePullAvailable,omitempty"`
	PullProof          string                  `json:"pullProof,omitempty"`
	Members            []ThreadPreview         `json:"members,omitempty"`
	Digest             string                  `json:"digest,omitempty"`
	Title              string                  `json:"title"`
	Lines              []string                `json:"lines"`
	Notes              []ThreadNote            `json:"notes,omitempty"`
	Revision           string                  `json:"revision,omitempty"`
	Question           *HarnessQuestionRequest `json:"question,omitempty"`
	Answers            []HarnessQuestionAnswer `json:"answers,omitempty"`
	Plan               *ThreadFinishPlan       `json:"plan,omitempty"`
	Loss               *ThreadDropPreview      `json:"loss,omitempty"`
	Need               string                  `json:"need,omitempty"`
	Blocked            string                  `json:"blocked,omitempty"`
	BlockedBy          *ThreadBlock            `json:"blockedBy,omitempty"`
	Untrusted          bool                    `json:"untrusted,omitempty"`
}

// Private state never crosses a daemon boundary. The preview is its complete displayable projection.
type threadDecision struct {
	pull    *threadPullEffect
	batch   []*threadDecision
	preview ThreadPreview
	store   *ThreadStore
	version *ThreadVersion
	agent   HarnessAgent
	message string
	origin  *HarnessOrigin
	work    *threadWorkDecision
}

// An open thread store belongs to the same member as the agent registry and the daemon call.
func (self *Harness) threadDecisionStore() (*ThreadStore, error) {
	if self != nil && self.threads != nil {
		switch store := self.threads.store.(type) {
		case *ThreadStore:
			return store, nil
		case *harnessSidecarThreads:
			return store.opened()
		}
	}
	return nil, ErrThreadVaultUnavailable
}

// A live question is always answered through its own journal. Show the complete selected answer before submitting.
func (self *threadDecision) liveQuestion(request *HarnessQuestionRequest, choice *ThreadChoice) error {
	if choice.Verb != ThreadFinish || choice.Answer != "" || choice.Always || choice.Practice != "" {
		return ErrThreadNeedsOwner
	}
	self.preview = ThreadPreview{Title: "Answer the question", Question: request, Revision: threadReviewId(request.Id), Untrusted: request.Tainted}
	answers := choice.Answers
	if choice.Recommended {
		if len(answers) > 0 {
			return ErrHarnessQuestionAnswer
		}
		for i, q := range request.Questions {
			if q.Recommended == nil {
				return ErrHarnessQuestionAnswer
			}
			answers = append(answers, HarnessQuestionAnswer{Question: i, Choices: []int{*q.Recommended}})
		}
	}
	if len(answers) == 0 {
		self.preview.Need = "answers"
		self.preview.block(ThreadBlockedAnswer, "", "Choose an answer")
		return nil
	}
	checked, err := checkHarnessQuestionAnswers(request.Questions, answers)
	if err != nil {
		return err
	}
	self.preview.Answers = checked
	for _, answer := range checked {
		q := request.Questions[answer.Question]
		self.preview.Lines = append(self.preview.Lines, q.Question)
		for _, index := range answer.Choices {
			option := q.Options[index]
			self.preview.Lines = append(self.preview.Lines, option.Label, option.Description)
			if option.Preview != "" {
				self.preview.Lines = append(self.preview.Lines, option.Preview)
			}
		}
		if answer.Other != nil {
			self.preview.Lines = append(self.preview.Lines, *answer.Other)
		}
	}
	return nil
}

// A stopped question needs the original run. Model-supplied recommendations retain their provenance even
// after selection. Only words the person typed on this call are a new trusted prompt.
func (self *threadDecision) stoppedQuestion(h *Harness, choice *ThreadChoice) error {
	t := self.version.Thread
	if t.What != ThreadWhatAsked && len(choice.Answers) != 0 || choice.Practice != "" || choice.Always {
		return ErrThreadInvalid
	}
	switch {
	case t.What == ThreadWhatAsked:
		if err := self.stoppedCard(h, choice); err != nil {
			return err
		}
		if self.preview.Need != "" {
			return nil
		}
	case t.What == ThreadWhatAsk:
		if choice.Recommended || choice.Answer != "" || t.Where.Message == "" {
			return ErrThreadInvalid
		}
		self.message = t.Where.Message
		self.origin = HarnessUnknownOrigin("the earlier request")
	case choice.Recommended:
		if choice.Answer != "" || t.DefaultChoice == "" {
			return ErrThreadInvalid
		}
		self.message = t.DefaultChoice
		self.origin = HarnessUnknownOrigin("the run's recommendation")
	default:
		if strings.TrimSpace(choice.Answer) == "" {
			self.preview.Need = "answer"
			self.preview.block(ThreadBlockedAnswer, "", "Enter an answer")
			return nil
		}
		if !threadTextValid(choice.Answer, self.store.Settings().WhereMaxCharCount) {
			return ErrThreadInvalid
		}
		self.message = choice.Answer
		self.origin = HarnessPersonOrigin()
	}
	self.preview.note(ThreadNote{Id: ThreadNoteContinue, Text: self.message}, "Continue the original run with", self.message)
	if t.Source.AgentId == nil || t.Source.RunId == nil {
		self.preview.block(ThreadBlockedNoSession, "", ErrThreadNoSession.Error())
		return nil
	}
	agent, ok := h.Agent(*t.Source.AgentId)
	if !ok || agent.Run() == nil || agent.Run().Id() != *t.Source.RunId || agent.Running() {
		self.preview.block(ThreadBlockedRunBusy, "", "Open the original run when it is idle")
		return nil
	}
	self.agent = agent
	return nil
}

// Pick the current row by id. Never resolve by a displayed label. An editor or redaction has its own actor.
func (self *Harness) threadDecision(ctx context.Context, choice *ThreadChoice) (*threadDecision, error) {
	if choice == nil || choice.ClosePull && (choice.Verb != ThreadDrop || choice.Id == "" || choice.Backlog != "" || choice.All) {
		return nil, ErrThreadInvalid
	}
	if choice.Backlog != "" {
		if choice.Verb != ThreadDrop || choice.All || choice.Id != "" || choice.Repository != "" {
			return nil, ErrThreadInvalid
		}
	} else if choice.All == (choice.Id != "") || !choice.All && choice.Repository != "" {
		return nil, ErrThreadInvalid
	}
	if choice.Verb != ThreadFinish && choice.Verb != ThreadDrop && choice.Verb != ThreadRestore {
		return nil, ErrThreadInvalid
	}
	hasAnswer := choice.Recommended || choice.Answer != "" || len(choice.Answers) > 0
	if choice.Verb != ThreadFinish && (hasAnswer || choice.Always || choice.Practice != "" || choice.All) {
		return nil, ErrThreadInvalid
	}
	if choice.All && hasAnswer {
		return nil, ErrThreadInvalid
	}
	store, err := self.threadDecisionStore()
	if err != nil {
		return nil, err
	}
	versions, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	decision := &threadDecision{store: store}
	if choice.Backlog != "" {
		return decision, self.previewThreadBacklog(ctx, decision, choice, versions)
	}
	if choice.All {
		return decision, self.threadPreviewWork(ctx, choice, decision, versions)
	}
	id, err := threadReviewParseId(choice.Id)
	if err != nil {
		return nil, err
	}
	for _, request := range self.threadReviewQuestions() {
		if request.Id == id {
			return decision, decision.liveQuestion(request, choice)
		}
	}
	for _, v := range versions {
		if v.Thread.Id == id {
			decision.version = v
			break
		}
	}
	v := decision.version
	if v == nil {
		return nil, ErrThreadNotFound
	}
	t := v.Thread
	if v.Forked || t.State == ThreadStateFinishing {
		return nil, ErrThreadReviewChanged
	}
	if t.What == ThreadWhatRedacted || t.What == ThreadWhatEditorDraft {
		return nil, ErrThreadNeedsOwner
	}
	if choice.Verb == ThreadRestore {
		if !threadRestorable(t, store.Now(), store.Settings()) {
			return nil, ErrThreadNotFound
		}
	} else if !t.State.Counted() {
		return nil, ErrThreadReviewChanged
	}
	decision.preview = ThreadPreview{Title: t.Title, Revision: threadReviewId(v.EntryId), Untrusted: v.Flagged, Lines: []string{threadReviewSource(t.Source)}}
	if choice.ClosePull && (t.Kind != ThreadKindWork || t.Where.PullRequest == "") {
		return nil, ErrThreadInvalid
	}
	if t.Kind != ThreadKindQuestion && hasAnswer {
		return nil, ErrThreadInvalid
	}
	if t.Kind == ThreadKindWork && t.What == ThreadWhatPullRequest {
		if choice.Verb == ThreadFinish || t.Unverified || v.Pending || t.Where.PullRequest == "" {
			return nil, ErrThreadNeedsOwner
		}
		if choice.Verb == ThreadRestore {
			decision.preview.note(ThreadNote{Id: ThreadNoteReopenedPull}, "Reopen this thread without changing the pull request on its host.")
			return decision, nil
		}
		decision.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: threadKeptDays(store.Settings().DroppedKept)},
			"Drop only this thread. Keep all branches and files. Restore the thread within 30 days.")
		host := &self.threads.work
		var place threadArchivePlace
		if host.drops != nil {
			if current, _, err := host.drops.resolve(); err == nil {
				place = current
			}
		}
		return decision, host.previewPullClose(ctx, decision, choice, place)
	}
	if t.Kind == ThreadKindWork && threadKeptElsewhere(t.What) {
		if choice.Practice != "" || choice.Always {
			return nil, ErrThreadInvalid
		}
		switch choice.Verb {
		case ThreadDrop:
			note, line := ThreadNotePullDropped, "Drop only this thread. Restore the thread within 30 days."
			if t.What == ThreadWhatChange {
				note, line = ThreadNoteChangeDropped, "Drop only this thread. The work stays in jj. Restore the thread within 30 days."
			}
			decision.preview.note(ThreadNote{Id: note, Count: threadKeptDays(store.Settings().DroppedKept)}, line)
		case ThreadRestore:
			decision.preview.note(ThreadNote{Id: ThreadNoteReopened}, "Reopen this thread")
		default:
			return nil, ErrThreadNeedsOwner
		}
		return decision, nil
	}
	if t.Kind == ThreadKindWork && t.What == ThreadWhatParkedCall {
		// its request alone lets the action run, and is answered where requests are; a dropped one comes back only when
		// the agent asks again
		switch {
		case choice.Practice != "" || choice.Always:
			return nil, ErrThreadInvalid
		case t.Unverified:
			return nil, ErrThreadReviewChanged
		case choice.Verb != ThreadDrop:
			return nil, ErrThreadNeedsOwner
		}
		decision.preview.note(ThreadNote{Id: ThreadNoteActionDropped},
			"Drop this action. An approval given later does nothing. The agent has to ask again.")
		return decision, nil
	}
	if t.Kind == ThreadKindWork {
		return decision, self.threadPreviewWork(ctx, choice, decision, []*ThreadVersion{v})
	}
	if choice.Practice != "" || choice.Always {
		return nil, ErrThreadInvalid
	}
	switch choice.Verb {
	case ThreadFinish:
		if t.Kind == ThreadKindQuestion {
			return decision, decision.stoppedQuestion(self, choice)
		}
		decision.preview.noteFixed(len(v.ProblemRunIds))
	case ThreadDrop:
		decision.preview.note(ThreadNote{Id: ThreadNoteQuestionDropped, Count: threadKeptDays(store.Settings().DroppedKept)},
			"Drop without continuing the run. Restore within 30 days.")
		if t.DefaultChoice != "" {
			decision.preview.note(ThreadNote{Id: ThreadNoteDefaultStands, Text: t.DefaultChoice}, "Default already in effect", t.DefaultChoice)
		}
	case ThreadRestore:
		decision.preview.note(ThreadNote{Id: ThreadNoteReopened}, "Reopen this thread")
	}
	return decision, nil
}

// Whether the review only puts such work's thread away, since the work itself is kept and decided elsewhere: jj alone
// moves or abandons a change, and what a run left of its own is in the run's record.
func threadKeptElsewhere(what ThreadWhat) bool {
	switch what {
	case ThreadWhatChange, ThreadWhatLaterList, ThreadWhatJobResult, ThreadWhatCheckpoint:
		return true
	}
	return false
}

// The interval is half open. A clock that jumped backwards cannot bring a future close into the review. A dropped action
// has nothing to restore: its request was taken back.
func threadRestorable(t *Thread, now time.Time, settings *ThreadSettings) bool {
	if t.State != ThreadStateDropped || t.Close == nil || t.What == ThreadWhatParkedCall {
		return false
	}
	closed := time.UnixMilli(t.Close.AtMillis)
	return !now.Before(closed) && now.Before(closed.Add(settings.DroppedKept))
}

// Commit to every displayed word, the reviewed version and the choices. A digest is never a credential.
func (self *threadDecision) digest(choice *ThreadChoice) (string, error) {
	body, err := json.Marshal([]any{choice, &self.preview})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]), nil
}

// The review's first call. A blocked preview can explain what to open or choose and cannot be confirmed.
func (self *Harness) PreviewThread(ctx context.Context, choice *ThreadChoice) (*ThreadPreview, error) {
	decision, err := self.threadDecision(ctx, choice)
	if err != nil {
		return nil, err
	}
	if decision.preview.Blocked == "" {
		decision.preview.Digest, err = decision.digest(choice)
		if err != nil {
			return nil, err
		}
	}
	return &decision.preview, nil
}

// Executes only a confirmed decision on an unchanged preview. MCP and hook sessions cannot supply this origin.
func (self *Harness) ApplyThread(ctx context.Context, choice *ThreadChoice, digest string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	decision, err := self.threadDecision(ctx, choice)
	if err != nil {
		return err
	}
	expected, err := decision.digest(choice)
	if err != nil {
		return err
	}
	if decision.preview.Blocked != "" || digest != expected {
		return ErrThreadReviewChanged
	}
	if q := decision.preview.Question; q != nil && decision.version == nil {
		return self.AnswerQuestion(q.AgentId, q.RunId, &HarnessQuestionResponse{Id: q.Id, Answers: decision.preview.Answers})
	}
	if len(decision.batch) != 0 {
		return self.threads.work.drops.applyBatch(ctx, decision.batch)
	}
	if decision.work != nil {
		return decision.applyWork(ctx, self, choice)
	}
	if decision.agent != nil {
		// Claim this exact version before starting the continuation. No vault lock spans the prompt.
		claimed, err := decision.mark(ctx, ThreadStateFinishing, 0, "")
		if err != nil {
			return err
		}
		decision.version = claimed
		if err := decision.agent.PromptAs(ctx, decision.origin, decision.message, nil); err != nil {
			_, resetErr := decision.mark(context.WithoutCancel(ctx), ThreadStateOpen, 0, "")
			return errors.Join(err, resetErr)
		}
		_, err = decision.mark(context.WithoutCancel(ctx), ThreadStateFinished, ThreadEvidenceAnswer, "Answered")
		return err
	}
	switch choice.Verb {
	case ThreadRestore:
		_, err = decision.mark(ctx, ThreadStateOpen, 0, "")
	case ThreadDrop:
		cancels, err := self.dropCancels(ctx, decision)
		if err != nil {
			return err
		}
		dropped, err := decision.mark(ctx, ThreadStateDropped, ThreadEvidenceDropped, "Dropped")
		switch {
		case err != nil:
			return err
		case cancels != nil:
			return decision.fileDropCancels(ctx, dropped, cancels)
		case decision.pull != nil:
			return decision.pull.request(ctx, dropped.EntryId)
		}
		return nil
	case ThreadFinish:
		if decision.version == nil || decision.version.Thread.Kind != ThreadKindProblem {
			return ErrThreadInvalid
		}
		_, err = decision.mark(ctx, ThreadStateFinished, ThreadEvidenceFinished, "Fixed")
	default:
		return ErrThreadInvalid
	}
	return err
}

// Write the evidence as the person's own act. A later filing or another device's decision wins the race.
func (self *threadDecision) mark(ctx context.Context, state ThreadState, evidence ThreadEvidence, text string) (*ThreadVersion, error) {
	v := self.version
	return self.store.changeReviewed(ctx, v.Thread.Id, &v.EntryId, RecordSourceApprover, func(t *Thread) error {
		now := self.store.Now()
		if t.State == ThreadStateDropped && !threadRestorable(t, now, self.store.Settings()) {
			return ErrThreadReviewChanged
		}
		t.State, t.Close = state, nil
		t.ActivityMillis = max(t.ActivityMillis, now.UnixMilli())
		if t.What != ThreadWhatPullRequest {
			t.WaitsOn = ThreadWaitsOnPerson
		}
		if t.What == ThreadWhatParkedCall && state == ThreadStateDropped {
			// the device it waits on says what became of the Drop, whichever device writes it
			holder := v.actionHolder()
			t.Source.SidecarId, t.Next = &holder, ""
		}
		if evidence != 0 {
			t.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: now.UnixMilli(), Evidence: evidence, Text: text}
		}
		return nil
	})
}
