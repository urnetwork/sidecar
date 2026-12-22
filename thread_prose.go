//go:build !ios_extension && !sidecar_http

// The card of a question a run left in its last message (DESIGN-COMPUTE §36.6's prose). The model offered no options
// there, so a question that takes yes or no gets those two, with Other for the person's own words, which the card of
// every question has; a question that asks which gets the person's own words alone. A sentence the check filed though
// it was no question is dropped as that, which the person's record keeps apart (§36.17).

package sidecar

import (
	"slices"
	"strings"
	"time"
)

// The openings of the prose check's list that ask for a choice between things, not for yes or no.
var threadProseChoiceOpenings = []string{"which ", "what ", "would you prefer"}

// The options of a question that takes yes or no: sidecar's words, never the model's.
var threadProseOptions = []HarnessQuestionOption{
	{Label: "Yes", Description: "Go on with it"},
	{Label: "No", Description: "Leave it as it is"},
}

// The card of a last message's question the check found, nil for one that takes the person's own words.
func threadProseCard(version *ThreadVersion) *HarnessQuestionRequest {
	t := version.Thread
	opening := strings.ToLower(t.Title)
	if t.What != ThreadWhatProse || !t.Found || slices.ContainsFunc(threadProseChoiceOpenings, func(choice string) bool { return strings.HasPrefix(opening, choice) }) {
		return nil
	}
	card := &HarnessQuestionRequest{Id: t.Id, AskedAt: time.UnixMilli(t.OpenedMillis).UTC(), Attended: true, Tainted: version.Flagged,
		Questions: []HarnessQuestion{{Question: t.Title, Header: "Question", Options: slices.Clone(threadProseOptions)}}}
	if t.Source.AgentId != nil && t.Source.RunId != nil {
		card.AgentId, card.RunId = *t.Source.AgentId, *t.Source.RunId
	}
	return card
}

// Shows the card and takes the person's choice on it, the message that continues the run. Yes and No are the person's
// act on sidecar's own words, so they are as trusted as words they typed.
func (self *threadDecision) proseCard(card *HarnessQuestionRequest, choice *ThreadChoice) error {
	if err := self.liveQuestion(card, choice); err != nil {
		return err
	}
	self.preview.Revision = threadReviewId(self.version.EntryId)
	if self.preview.Need != "" {
		return nil
	}
	answer := self.preview.Answers[0]
	if answer.Other != nil {
		self.message = *answer.Other
	} else {
		self.message = card.Questions[0].Options[answer.Choices[0]].Label
	}
	self.origin = HarnessPersonOrigin()
	return nil
}
