//go:build !ios_extension && !sidecar_http

// A stopped ask_person retains its full options in the existing authenticated question journal.
// A thread stores only the run, card and question index. A changed, missing or answered card refuses.
package sidecar

import (
	"bytes"
	"fmt"
	"strings"
)

// Resolve one call that was canceled, or that nobody answered in time, in this run's own sealed registry. Missing
// evidence never falls back to sending a clipped recommendation from the shared thread label.
func (self *harnessQuestionJournal) stoppedCard(t *Thread, store *ThreadStore) (*HarnessQuestionRequest, error) {
	if self == nil || t.What != ThreadWhatAsked || t.Source.RunId == nil || t.Source.AgentId == nil || t.Source.Kind != ThreadSourceRun || t.Unverified {
		return nil, ErrThreadNeedsOwner
	}
	run, settings := *t.Source.RunId, store.Settings()
	release := lockHarnessQuestionRun(run)
	defer release()
	names := []string{}
	if self.open == nil {
		self.stateLock.Lock()
		for name := range self.memory[run] {
			names = append(names, name)
		}
		self.stateLock.Unlock()
	} else {
		store, err := self.store()
		if err != nil {
			return nil, ErrThreadNeedsOwner
		}
		entries, err := store.List(harnessQuestionRunPrefix(run))
		if err != nil {
			return nil, ErrThreadNeedsOwner
		}
		for _, entry := range entries {
			names = append(names, entry.Name)
		}
	}
	var found *HarnessQuestionRequest
	for _, name := range names {
		prompt, err := self.read(run, name)
		if err != nil {
			return nil, ErrThreadReviewChanged
		}
		for _, record := range prompt.Records {
			request := record.Request
			for i, q := range request.Questions {
				if fmt.Sprintf("%s/%d", request.Id, i) != t.Where.Message {
					continue
				}
				if found != nil || record.Resolution == nil ||
					record.Resolution.Source != HarnessQuestionCanceled && len(record.Resolution.Unanswered) == 0 ||
					request.RunId != run || request.AgentId != *t.Source.AgentId ||
					!store.holds(t.Title, q.Question, settings.TitleMaxCharCount) {
					return nil, ErrThreadReviewChanged
				}
				label := ""
				if q.Recommended != nil {
					label = q.Options[*q.Recommended].Label
				}
				if !store.holds(t.DefaultChoice, label, settings.DefaultMaxCharCount) {
					return nil, ErrThreadReviewChanged
				}
				request.Questions = []HarnessQuestion{q}
				found = &request
			}
		}
	}
	if found == nil {
		return nil, ErrThreadNeedsOwner
	}
	return found, nil
}

// Project the selected question as one card. Its original tool call is already over. The
// answer continues the same idle run with a new prompt, never a second resolution of that call.
func (self *threadDecision) stoppedCard(h *Harness, choice *ThreadChoice) error {
	if h.questions == nil || self.version.Pending || self.version.Forked {
		return ErrThreadReviewChanged
	}
	request, err := h.questions.journal.stoppedCard(self.version.Thread, self.store)
	if err != nil {
		return err
	}
	if !self.store.permitsCard(request) {
		return ErrThreadReviewChanged
	}
	if err := self.liveQuestion(request, choice); err != nil {
		return err
	}
	self.preview.Revision = threadReviewId(self.version.EntryId)
	self.preview.Untrusted = self.preview.Untrusted || self.version.Flagged
	if self.preview.Need != "" {
		return nil
	}
	if len(self.preview.Answers) != 1 {
		return ErrHarnessQuestionAnswer
	}
	answer := self.preview.Answers[0]
	if answer.Other != nil {
		self.message = *answer.Other
		self.origin = HarnessPersonOrigin()
	} else {
		var labels []string
		for _, index := range answer.Choices {
			labels = append(labels, request.Questions[0].Options[index].Label)
		}
		self.message = strings.Join(labels, "\n")
		// A custom exclusion can span the newline between two separately safe labels.
		if !self.store.permitsCard(request, self.message) {
			return ErrThreadReviewChanged
		}
		self.origin = HarnessUnknownOrigin("the earlier question's options")
	}
	return nil
}

// The attached device's redaction list can change after a question was asked. Require the
// detached-history projector and its guard for both literal and decoded pre-masked spellings.
type threadCardProjection interface {
	projectDetached(text []byte) ([]byte, int, error)
	unsafeDetachedMarker(text []byte) bool
}

// Display the original options only when the authenticated owner can still see every word.
// Labels and recommendation indices are operational and cannot be substituted or partially masked.
func (self *ThreadStore) permitsCard(card *HarnessQuestionRequest, continuation ...string) bool {
	projection, _ := self.log.(threadCardProjection)
	if log, ok := self.log.(*threadRecordLog); ok {
		projection, _ = any(log.redactor).(threadCardProjection)
	}
	if projection == nil {
		return false
	}
	for _, q := range card.Questions {
		words := append([]string{q.Question, q.Header}, continuation...)
		for _, option := range q.Options {
			words = append(words, option.Label, option.Description, option.Preview)
		}
		for _, text := range words {
			if text == "" {
				continue
			}
			raw := []byte(text)
			if projection.unsafeDetachedMarker(raw) {
				return false
			}
			clean, count, err := projection.projectDetached(raw)
			if err != nil || count != 0 || !bytes.Equal(clean, raw) {
				return false
			}
		}
	}
	return true
}
