//go:build !ios_extension && !sidecar_http

// A question still waiting when its run ends (DESIGN-COMPUTE §36.6's asked): "its card stays answerable, and the thread
// is that card". The end check files it, the person's answer or the agent's withdrawal closes it with that as the
// evidence, and the person's Drop cancels the question, so the default the agent stated stands and the run stays as it
// is.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// What a thread of one question of a request names it by.
func harnessQuestionThreadMessage(request Id, at int) string {
	return fmt.Sprintf("%s/%d", request, at)
}

// What each question's thread of a request names it by.
func harnessQuestionThreadMessages(request *HarnessQuestionRequest) []string {
	messages := []string{}
	for at := range request.Questions {
		messages = append(messages, harnessQuestionThreadMessage(request.Id, at))
	}
	return messages
}

// The questions of agentId's run the person can still answer.
func (self *harnessQuestions) waiting(agentId, runId Id) []*harnessQuestionWait {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	waiting := []*harnessQuestionWait{}
	for _, wait := range self.active {
		if wait.ready && !wait.stopping && wait.answer == nil && wait.request.AgentId == agentId && wait.request.RunId == runId {
			waiting = append(waiting, wait)
		}
	}
	return waiting
}

// The waiting question an asked thread is the card of, nil where none waits here.
func (self *harnessQuestions) waitingThread(thread *Thread) *harnessQuestionWait {
	if self == nil || thread.What != ThreadWhatAsked || thread.Source.AgentId == nil || thread.Source.RunId == nil {
		return nil
	}
	for _, wait := range self.waiting(*thread.Source.AgentId, *thread.Source.RunId) {
		if slices.Contains(harnessQuestionThreadMessages(&wait.request), thread.Where.Message) {
			return wait
		}
	}
	return nil
}

// Notes that wait's threads are filed. An answer that came while they were being filed closes them here.
func (self *harnessQuestions) threadFiled(ctx context.Context, wait *harnessQuestionWait) {
	self.stateLock.Lock()
	wait.filed = true
	answer := wait.answer
	self.stateLock.Unlock()
	if answer != nil {
		self.harness.threads.questionAnswered(ctx, &wait.request, answer)
	}
}

// Closes the threads wait was filed as with what settled it, once. Whoever comes second returns as they are closed.
func (self *harnessQuestions) closeThread(ctx context.Context, wait *harnessQuestionWait, answer *HarnessQuestionResolution) {
	self.stateLock.Lock()
	filed, others, closed := wait.filed, wait.threadsClosed, make(chan struct{})
	if others == nil {
		wait.threadsClosed = closed
	}
	self.stateLock.Unlock()
	if others != nil {
		select {
		case <-others:
		case <-ctx.Done():
		}
		return
	}
	defer close(closed)
	if filed {
		self.harness.threads.questionAnswered(ctx, &wait.request, answer)
	}
}

// Cancels a question the person dropped. The agent hears nothing, so its run isn't continued.
func (self *harnessQuestions) drop(wait *harnessQuestionWait) error {
	return self.resolve(wait, HarnessQuestionCanceled, nil, "")
}

// The person's answer to one question, as a thread's evidence shows it.
func (self *HarnessQuestionResolution) answerText(question *HarnessQuestion, at int) string {
	for _, answer := range self.Answers {
		if answer.Question != at {
			continue
		}
		if answer.Other != nil {
			return *answer.Other
		}
		labels := []string{}
		for _, choice := range answer.Choices {
			labels = append(labels, question.Options[choice].Label)
		}
		if len(labels) != 0 {
			return strings.Join(labels, ", ")
		}
	}
	return harnessQuestionNoAnswer
}

// Closes the threads of a settled question, each with who settled it and how. A canceled question's stay open: its
// card is still answerable, in a new message of the run.
func (self *harnessThreads) questionAnswered(ctx context.Context, request *HarnessQuestionRequest, answer *HarnessQuestionResolution) {
	if self == nil || answer.Source == HarnessQuestionCanceled {
		return
	}
	settings := self.store.Settings()
	ctx, cancel := context.WithTimeout(threadRunContext(context.WithoutCancel(ctx), settings), settings.EndCheckTimeout)
	defer cancel()
	versions, err := self.store.List(ctx)
	if err != nil && versions == nil {
		self.harness.log.Warningf("[harness]the answered question's thread did not read: %v", err)
		return
	}
	for at := range request.Questions {
		message := harnessQuestionThreadMessage(request.Id, at)
		for _, version := range versions {
			thread := version.Thread
			if thread.What != ThreadWhatAsked || !thread.State.Counted() || thread.Where.Message != message ||
				thread.Source.RunId == nil || *thread.Source.RunId != request.RunId {
				continue
			}
			close := &ThreadClose{By: ThreadCloserPerson, AtMillis: self.store.Now().UnixMilli(), Evidence: ThreadEvidenceAnswer,
				Text: threadAnswerText(self.store, &request.RunId, answer.answerText(&request.Questions[at], at))}
			switch answer.Source {
			case HarnessQuestionWithdrawn:
				close.By, close.Evidence, close.Text = ThreadCloserAgent, ThreadEvidenceWithdrawn, self.store.Words(&request.RunId, answer.Why, settings.WhyMaxCharCount)
			case HarnessQuestionPerson:
			default:
				close.By, close.Evidence = ThreadCloserEvidence, ThreadEvidenceSettled
				close.Text = self.store.Words(&request.RunId, "decided for you: "+answer.answerText(&request.Questions[at], at), settings.WhyMaxCharCount)
			}
			if _, err := self.store.Close(ctx, thread.Id, ThreadStateFinished, close, RecordSourceObserved); err != nil {
				self.harness.log.Warningf("[harness]the answered question's thread did not close: %v", err)
			}
		}
	}
}

// A close's evidence where the person answered: their own words, as Recently closed shows them (§36.13).
func threadAnswerText(store HarnessThreads, runId *Id, answer string) string {
	return store.Words(runId, "your answer: "+answer, store.Settings().WhyMaxCharCount)
}

// A drop of a question that still waits, by the card or by the thread it was filed as. Before the run ends there is no
// thread to drop: the question belongs to the run.
func (self *threadDecision) dropQuestion(ctx context.Context, wait *harnessQuestionWait, versions []*ThreadVersion) error {
	for at := range wait.request.Questions {
		message := harnessQuestionThreadMessage(wait.request.Id, at)
		for _, version := range versions {
			thread := version.Thread
			if thread.What != ThreadWhatAsked || !thread.State.Counted() || thread.Where.Message != message {
				continue
			}
			version, err := self.store.settle(ctx, version)
			if err != nil {
				return err
			}
			if thread = version.Thread; !thread.State.Counted() || thread.State == ThreadStateFinishing {
				return ErrThreadReviewChanged
			}
			self.asked = append(self.asked, version)
			if self.preview.Title == "" {
				self.preview = ThreadPreview{Title: thread.Title, Revision: threadReviewId(version.EntryId), Lines: []string{threadReviewSource(thread.Source)}}
			} else {
				self.preview.Lines = append(self.preview.Lines, thread.Title)
			}
			self.preview.Untrusted = self.preview.Untrusted || version.Flagged
			if thread.DefaultChoice != "" {
				self.preview.note(ThreadNote{Id: ThreadNoteDefaultStands, Text: thread.DefaultChoice}, "Default already in effect", thread.DefaultChoice)
			}
		}
	}
	if len(self.asked) == 0 {
		return ErrThreadNeedsOwner
	}
	self.preview.note(ThreadNote{Id: ThreadNoteQuestionDropped, Count: threadKeptDays(self.store.Settings().DroppedKept)},
		"Drop without continuing the run. Restore within 30 days.")
	self.question = wait
	return nil
}

// Cancels the question first: an answer given meanwhile wins, and a drop that then fails leaves the card open.
func (self *threadDecision) applyDropQuestion(ctx context.Context, h *Harness) error {
	if err := h.questions.drop(self.question); err != nil {
		if errors.Is(err, ErrHarnessQuestionNotPending) {
			return ErrThreadReviewChanged
		}
		return err
	}
	var errs []error
	for _, version := range self.asked {
		one := &threadDecision{store: self.store, version: version}
		_, err := one.mark(ctx, ThreadStateDropped, ThreadEvidenceDropped, "Dropped")
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
