//go:build !ios_extension

// What a person reads of a delivery that didn't pass its review (T70, T71),
// as fields. The run's question and the held kind 31 request show the same
// card, so an app never reads a verdict or an action out of a sentence. It is
// for reading alone: it names no approval, grants nothing and is never signed.
package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
)

// One action the run wants to take, as the daemon's own renderer gave it to the
// reviewer (harnessAgent.reviewPreview). The encoding is signed in a kind 31
// request, so its members do not change.
type deliveryReviewPreview struct {
	Kind     string                    `json:"kind"`
	Fields   []*ApprovalRenderField    `json:"fields"`
	Sections []*ApprovalComputeSection `json:"sections,omitempty"`
	Subject  string                    `json:"subject,omitempty"`
	Text     string                    `json:"text,omitempty"`
}

// A named value of an action, printable.
type DeliveryReviewField struct {
	// record.proto's name for it, such as recipients
	Name  string `json:"name"`
	Value string `json:"value"`
}

// A long value of an action, such as a message's body.
type DeliveryReviewSection struct {
	// record.proto's path of the field it shows, such as send.text
	Name string `json:"name"`
	// what it is, in the daemon's words
	Title string `json:"title"`
	// escaped as an approver's device escapes them (ApprovalUntrustedLines)
	Lines []string `json:"lines"`
}

// One action the run wants to take.
type DeliveryReviewAction struct {
	// the action's kind as record.proto names it: mail_send, dns_set
	Kind     string                   `json:"kind"`
	Fields   []*DeliveryReviewField   `json:"fields"`
	Sections []*DeliveryReviewSection `json:"sections"`
	// a message's subject and its lines, escaped; empty for another action
	Subject string   `json:"subject"`
	Text    []string `json:"text"`
}

// The verdict, what waits on it, and until when.
type DeliveryReviewCard struct {
	Model string `json:"model"`
	// major or blocker: a card is made for a failed review alone
	Severity string `json:"severity"`
	// the reviewer's own words, untrusted, each escaped
	Reasons []HarnessReviewReason   `json:"reasons"`
	Actions []*DeliveryReviewAction `json:"actions"`
	// the run's result as the reviewer read it, untrusted, escaped; empty on a
	// run's question, whose result is above it in the run
	Result []string `json:"result"`
	// when a held delivery was filed and when it is dropped, in unix
	// milliseconds; 0 on a run's question
	CreatedMillis int64 `json:"created_millis"`
	ExpiresMillis int64 `json:"expires_millis"`
}

// The card of a failed review and the previews it held, or nil when one of them
// cannot be shown whole: the screen then shows the whole text it always did.
func newDeliveryReviewCard(review *HarnessReview, previews []string) *DeliveryReviewCard {
	if review == nil || review.Verdict.Pass || strings.TrimSpace(review.Model) == "" ||
		len(review.Verdict.Reasons) == 0 || len(previews) == 0 {
		return nil
	}
	card := &DeliveryReviewCard{
		Model:    ApprovalUntrustedText(review.Model),
		Severity: review.Verdict.Severity,
		Reasons:  []HarnessReviewReason{},
		Actions:  []*DeliveryReviewAction{},
		Result:   []string{},
	}
	for _, reason := range review.Verdict.Reasons {
		card.Reasons = append(card.Reasons, HarnessReviewReason{
			Criterion: ApprovalUntrustedText(reason.Criterion),
			Finding:   ApprovalUntrustedText(reason.Finding),
			Evidence:  ApprovalUntrustedText(reason.Evidence),
		})
	}
	for _, encoded := range previews {
		action := newDeliveryReviewAction(encoded)
		if action == nil {
			return nil
		}
		card.Actions = append(card.Actions, action)
	}
	return card
}

// encoded as its members, or nil where this build doesn't know them all or an entry of a list is missing.
func decodeDeliveryReviewPreview(encoded string) *deliveryReviewPreview {
	decoder := json.NewDecoder(strings.NewReader(encoded))
	decoder.DisallowUnknownFields()
	preview := &deliveryReviewPreview{}
	if decoder.Decode(preview) != nil || decoder.More() || preview.Kind == "" || len(preview.Fields) == 0 ||
		slices.Contains(preview.Fields, nil) || slices.Contains(preview.Sections, nil) {
		return nil
	}
	return preview
}

// The action of an encoded preview in lines, for a request's own text, whose renderer escapes each. What somebody wrote,
// a section's lines and the text, is set in, so that no line of it passes for a field. A preview that
// decodeDeliveryReviewPreview doesn't know is one line as it stands, so nothing is left out.
func deliveryReviewPreviewLines(encoded string) []string {
	preview := decodeDeliveryReviewPreview(encoded)
	if preview == nil {
		return []string{encoded}
	}
	lines := []string{preview.Kind}
	for _, field := range preview.Fields {
		lines = append(lines, field.Name+": "+field.Value)
	}
	for _, section := range preview.Sections {
		lines = append(append(lines, section.Title), deliveryReviewSetIn(section.Lines)...)
	}
	if preview.Subject != "" {
		lines = append(lines, "subject: "+preview.Subject)
	}
	if preview.Text != "" {
		lines = append(append(lines, "text:"), deliveryReviewSetIn(strings.Split(preview.Text, "\n"))...)
	}
	return lines
}

// lines, each two spaces in.
func deliveryReviewSetIn(lines []string) []string {
	set := []string{}
	for _, line := range lines {
		set = append(set, "  "+line)
	}
	return set
}

// The action of one encoded preview, or nil when it is not one this build
// wrote: a member it does not know may be what the person has to see.
func newDeliveryReviewAction(encoded string) *DeliveryReviewAction {
	preview := decodeDeliveryReviewPreview(encoded)
	if preview == nil {
		return nil
	}
	action := &DeliveryReviewAction{
		Kind:     ApprovalPrintable(preview.Kind),
		Fields:   []*DeliveryReviewField{},
		Sections: []*DeliveryReviewSection{},
		Subject:  ApprovalUntrustedText(preview.Subject),
		Text:     []string{},
	}
	for _, field := range preview.Fields {
		// the renderer made both printable
		action.Fields = append(action.Fields, &DeliveryReviewField{Name: ApprovalPrintable(field.Name), Value: ApprovalPrintable(field.Value)})
	}
	for _, section := range preview.Sections {
		lines := []string{}
		for _, line := range section.Lines {
			// the renderer escaped it, so escaping again would double each backslash
			lines = append(lines, ApprovalPrintable(line))
		}
		action.Sections = append(action.Sections, &DeliveryReviewSection{
			Name: ApprovalPrintable(section.Name), Title: ApprovalPrintable(section.Title), Lines: lines,
		})
	}
	if preview.Text != "" {
		action.Text = ApprovalUntrustedLines(preview.Text)
	}
	return action
}

// The card of a held kind 31 request, or nil as newDeliveryReviewCard.
func (self *DeliveryReviewApproval) card() *DeliveryReviewCard {
	card := newDeliveryReviewCard(&self.Review, []string{self.Preview})
	if card == nil {
		return nil
	}
	card.Result = ApprovalUntrustedLines(self.Result)
	card.CreatedMillis = self.CreatedMillis
	card.ExpiresMillis = self.ExpiresMillis
	return card
}

// The card as lines, for a view that has no fields: a terminal, or an app from
// before the card.
func (self *DeliveryReviewCard) lines() []string {
	lines := []string{}
	for _, reason := range self.Reasons {
		lines = append(lines, reason.Criterion+" — "+reason.Finding+" ("+reason.Evidence+")")
	}
	for _, action := range self.Actions {
		lines = append(lines, "", action.Kind)
		for _, field := range action.Fields {
			lines = append(lines, field.Name+": "+field.Value)
		}
		for _, section := range action.Sections {
			lines = append(lines, section.Title)
			lines = append(lines, section.Lines...)
		}
		if action.Subject != "" {
			lines = append(lines, "subject: "+action.Subject)
		}
		lines = append(lines, action.Text...)
	}
	return lines
}
