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
	ErrThreadSessionBusy   = errors.New("the harness that holds this work is still finishing other work in its repository")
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
	// Drops a question the end check found as one that never was, which the record keeps apart (§36.17).
	NotOpen bool `json:"notOpen,omitempty"`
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
	// the request whose own approval finishes a parked call, where Need is "approval"
	Approval  string       `json:"approval,omitempty"`
	Blocked   string       `json:"blocked,omitempty"`
	BlockedBy *ThreadBlock `json:"blockedBy,omitempty"`
	Untrusted bool         `json:"untrusted,omitempty"`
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
	// a drop of work whose folder is no longer on this device, so the thread alone is dropped
	gone  bool
	draft *fileDraftReview
	// the device that holds the run, where that is another of the person's: it decides
	owner *threadOwner
	// continues a run that is closed, where its agent is no longer open
	sessions threadSessions
	// a waiting question the person drops, and the threads it was filed as
	question *harnessQuestionWait
	asked    []*ThreadVersion
	// the person's yes or no on a template's finding, which closes its thread and continues no run
	answer string
}

// An open thread store belongs to the same member as the agent registry and the daemon call.
func (self *Harness) threadDecisionStore() (*ThreadStore, error) {
	if self != nil && self.threads != nil {
		switch store := self.threads.store.(type) {
		case *ThreadStore:
			return store, nil
		case interface{ opened() (*ThreadStore, error) }:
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
	if t.What == ThreadWhatFinding {
		return self.findingAnswer(choice)
	}
	card := threadProseCard(self.version)
	if t.What != ThreadWhatAsked && card == nil && len(choice.Answers) != 0 || choice.Practice != "" || choice.Always {
		return ErrThreadInvalid
	}
	switch {
	case card != nil && choice.Answer == "" && !choice.Recommended:
		if err := self.proseCard(card, choice); err != nil {
			return err
		}
		if self.preview.Need != "" {
			return nil
		}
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
	self.continueRun(h)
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
	if choice.All && hasAnswer || choice.NotOpen && (choice.Verb != ThreadDrop || choice.Id == "" || choice.ClosePull) {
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
	for _, v := range versions {
		if v.Thread.Id == id {
			decision.version = v
			break
		}
	}
	// A waiting question is decided on its own card, by the request's id or by the thread it was filed as.
	for _, request := range self.threadReviewQuestions() {
		wait := func() *harnessQuestionWait {
			self.questions.stateLock.Lock()
			defer self.questions.stateLock.Unlock()
			return self.questions.active[request.Id]
		}()
		named := request.Id == id || decision.version != nil && decision.version.Thread.State.Counted() &&
			wait != nil && self.questions.waitingThread(decision.version.Thread) == wait
		if !named {
			continue
		}
		decision.version = nil
		if choice.Verb == ThreadDrop {
			if choice.NotOpen {
				return nil, ErrThreadInvalid
			}
			if wait == nil {
				return nil, ErrThreadReviewChanged
			}
			return decision, decision.dropQuestion(ctx, wait, versions)
		}
		return decision, decision.liveQuestion(request, choice)
	}
	v := decision.version
	if v == nil {
		return nil, ErrThreadNotFound
	}
	if v, err = store.settle(ctx, v); err != nil {
		return nil, err
	}
	decision.version = v
	t := v.Thread
	if t.State == ThreadStateFinishing && (t.Kind == ThreadKindWork && !threadRunFinishes(t) || self.threads.continuing(t.Id)) {
		return nil, ErrThreadReviewChanged
	}
	if t.What == ThreadWhatRedacted {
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
	if t.Kind != ThreadKindQuestion && hasAnswer || choice.NotOpen && (t.Kind != ThreadKindQuestion || !t.Found) {
		return nil, ErrThreadInvalid
	}
	if t.What == ThreadWhatEditorDraft {
		if err := self.previewDraft(decision, choice); err != nil {
			return nil, err
		}
		return decision, nil
	}
	if owner := self.threadOwner(v); owner != nil && choice.Verb != ThreadRestore && threadOwnerDecides(t) {
		preview, err := owner.preview(ctx, choice)
		if err != nil {
			return nil, err
		}
		if preview != nil {
			decision.owner, decision.preview = owner, *preview
			return decision, nil
		}
		// A question can be dropped without its device, whose review then shows it dropped. A waiting action can where this
		// device cancels its request itself (dropCancels): else its device would still hold it.
		if choice.Verb == ThreadFinish || t.What == ThreadWhatParkedCall && self.approvals == nil {
			decision.preview.block(ThreadBlockedNoSession, "", ErrThreadNoSession.Error())
			return decision, nil
		}
	}
	if threadRunFinishes(t) && choice.Verb == ThreadFinish || t.What == ThreadWhatChildBranch && choice.Verb != ThreadFinish {
		return decision, decision.leftover(self, choice)
	}
	if t.Kind == ThreadKindWork && t.What == ThreadWhatPullRequest {
		if choice.Verb == ThreadFinish || t.Unverified || t.Where.PullRequest == "" {
			return nil, ErrThreadNeedsOwner
		}
		if v.Pending {
			landed, err := store.land(ctx, t.Id, v.EntryId)
			if err != nil {
				return nil, err
			}
			v, t, decision.version = landed, landed.Thread, landed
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
	if choice.Verb != ThreadFinish && threadGone(t) {
		// the branch no longer holds the work, so there is nothing to archive, remove or put back
		if choice.Verb == ThreadRestore {
			decision.preview.note(ThreadNote{Id: ThreadNoteReopened}, "Reopen this thread. Its work is not brought back.")
			return decision, nil
		}
		decision.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: threadKeptDays(store.Settings().DroppedKept)},
			"Drop only this thread. Its work is already gone from the branch, so nothing is removed. Restore the thread within 30 days.")
		if t.Where.Oid != nil {
			decision.preview.Lines = append(decision.preview.Lines, "Last commit "+t.Where.Oid.String())
		}
		return decision, nil
	}
	if choice.Verb == ThreadDrop && self.threads.work.folderGone(v) {
		decision.gone = true
		decision.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: threadKeptDays(store.Settings().DroppedKept)},
			"Drop only this thread. "+t.Where.Repository+" is no longer on this device, so nothing is removed. Restore the thread within 30 days.")
		return decision, nil
	}
	if t.Kind == ThreadKindWork && t.What == ThreadWhatParkedCall && t.Unverified {
		return nil, ErrThreadReviewChanged
	}
	if threadKeptElsewhere(t) {
		// no repository holds it, so there is nothing to archive
		return decision, decision.keptElsewhere(choice.Verb)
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
		if choice.NotOpen {
			decision.preview.Lines = append(decision.preview.Lines, "Drop it as not a question.")
		}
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
// moves or abandons a change, and what a run of the Harness left, a call, a result, a list or a checkpoint, is in the
// run's record (§36.13's leftovers).
func threadKeptElsewhere(t *Thread) bool {
	switch t.What {
	case ThreadWhatChange, ThreadWhatLaterList, ThreadWhatParkedCall, ThreadWhatJobResult, ThreadWhatCheckpoint:
		return t.Kind == ThreadKindWork
	}
	return false
}

// What dropping or restoring such a thread does. Finish is the run's own (leftover) or jj's, never the review's.
func (self *threadDecision) keptElsewhere(verb string) error {
	kept := threadKeptDays(self.store.Settings().DroppedKept)
	what := self.version.Thread.What
	switch {
	case verb == ThreadFinish:
		return ErrThreadNeedsOwner
	case verb == ThreadRestore:
		self.preview.note(ThreadNote{Id: ThreadNoteReopened}, "Reopen this thread")
	case what == ThreadWhatParkedCall:
		// a dropped one comes back only when the agent asks again
		self.preview.note(ThreadNote{Id: ThreadNoteActionDropped}, "Withdraw this action and cancel its request. It can't be restored.",
			"An approval given later does nothing. The agent has to ask again.")
	case what == ThreadWhatChange:
		self.preview.note(ThreadNote{Id: ThreadNoteChangeDropped, Count: kept}, "Drop only this thread. The work stays in jj. Restore the thread within 30 days.")
	case what == ThreadWhatJobResult:
		self.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: kept}, "Discard this result. Restore within 30 days.")
	case what == ThreadWhatLaterList:
		self.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: kept}, "Discard this list. Restore within 30 days.")
	default:
		self.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: kept}, "Drop only this thread. Restore the thread within 30 days.")
	}
	return nil
}

// The close of a thread dropped once its work was gone, which tells its Restore that no archive holds the work.
const threadDroppedGone = "Dropped, its work already gone"

// Whether the work a thread names is gone from the repository (§36.9's gone), or was when the person dropped it.
func threadGone(t *Thread) bool {
	return t.Kind == ThreadKindWork && (t.State == ThreadStateGoneUnmerged || t.State == ThreadStateDropped && t.Close != nil && t.Close.Text == threadDroppedGone)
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
	// the thread's id in one text, whichever way it was given
	named := *choice
	named.Id = ToolIdDigits(choice.Id)
	body, err := json.Marshal([]any{&named, &self.preview})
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
	if decision.preview.Blocked == "" && decision.owner == nil {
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
	if decision.owner != nil {
		if decision.preview.Blocked != "" || digest == "" || digest != decision.preview.Digest {
			return ErrThreadReviewChanged
		}
		return decision.owner.apply(ctx, choice, digest)
	}
	expected, err := decision.digest(choice)
	if err != nil {
		return err
	}
	if decision.preview.Blocked != "" || digest != expected {
		return ErrThreadReviewChanged
	}
	if decision.question != nil {
		return decision.applyDropQuestion(ctx, self)
	}
	if q := decision.preview.Question; q != nil && decision.version == nil {
		return self.AnswerQuestion(q.AgentId, q.RunId, &HarnessQuestionResponse{Id: q.Id, Answers: decision.preview.Answers})
	}
	if len(decision.batch) != 0 {
		return self.threads.work.drops.applyBatch(ctx, decision.batch)
	}
	if decision.work != nil {
		if choice.Verb == ThreadFinish {
			return self.threads.work.carries.carry(ctx, digest, func(ctx context.Context, tell func(error)) error {
				return decision.applyWork(ctx, self, choice, tell)
			})
		}
		return decision.applyWork(ctx, self, choice, nil)
	}
	if decision.draft != nil {
		switch choice.Verb {
		case ThreadFinish:
			return decision.draft.finish(ctx, decision.version.Thread)
		case ThreadRestore:
			return decision.draft.restore(ctx, decision.version.Thread)
		}
		return decision.draft.drop(ctx, decision.version.Thread)
	}
	if decision.agent != nil || decision.sessions != nil {
		return decision.applyContinue(ctx, self)
	}
	if choice.NotOpen {
		_, err := decision.mark(ctx, ThreadStateDropped, ThreadEvidenceNotOpen, "Dropped: not a question")
		return err
	}
	if decision.answer != "" {
		_, err := decision.mark(ctx, ThreadStateFinished, ThreadEvidenceAnswer, decision.answer)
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
		text := "Dropped"
		if decision.gone || decision.version.Thread.What != ThreadWhatPullRequest && threadGone(decision.version.Thread) {
			text = threadDroppedGone
		}
		request, waits := self.parked.requestOf(decision.version)
		dropped, err := decision.mark(ctx, ThreadStateDropped, ThreadEvidenceDropped, text)
		if cancel := self.threads.work.cancel; err == nil && waits && cancel != nil && !self.parked.othersWaitOn(decision.version.Thread, request) {
			// the call is withdrawn already, and its request taken back here (harness_wait_drop.go); this takes the request off
			// the person's other devices at once (§36.13's leftovers)
			if cancelErr := cancel(ctx, request); cancelErr != nil {
				self.log.Warningf("[harness]the request of a dropped call was not canceled: %v", cancelErr)
			}
		}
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
		// Finish, Drop or Restore here takes the place of a drop still waiting on another device
		t.DropMillis = 0
		// The version's writer is now this device. The run stays where it was.
		if holder := threadHolder(v); t.Source.Kind == ThreadSourceRun && holder != (Id{}) {
			t.Source.SidecarId = &holder
		}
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
