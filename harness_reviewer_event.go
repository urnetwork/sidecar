//go:build !ios_extension && !sidecar_http

// §49.14. A review is a private result card, never a new prompt,
// executable action, or substitute for an approval.
package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// T70, delivered once per valid verdict in order of its checks.
const HarnessEventReview HarnessEventType = "review"

// Register the local terminal renderer for the same event the app sees.
func init() {
	RegisterHarnessEventType(HarnessEventReview, renderHarnessReview)
}

// A card contains just the review data, without the evidence sent to
// the model or any part of the unreviewed reply.
func harnessReviewCard(result *HarnessReview) *HarnessEvent {
	return newHarnessEventOf(HarnessEventReview, "verdict", result.Verdict, "model", result.Model, "cost", result.Cost)
}

// The card with the run's review totals so far (§49.12). A fail's retry is
// a second check, and its card names the attempt it judged.
func (self *harnessDeliveryReviewer) card(result *HarnessReview) *HarnessEvent {
	event := harnessReviewCard(result)
	if self.budget == nil || self.agent == nil {
		return event
	}
	checks, cost := self.spent()
	event.fields.set("checks", checks)
	event.fields.set("runCost", cost)
	if attempts := self.agent.amplifier.attempts; 1 < attempts {
		event.fields.set("attempt", attempts)
		event.fields.set("attemptCap", self.agent.harness.settings.CheckAttemptCount)
	}
	return event
}

// The reviewer's own line on the meter.
func harnessReviewMeterLine(checks int, cost uint64) string {
	unit := "checks"
	if checks == 1 {
		unit = "check"
	}
	return fmt.Sprintf("reviewer %d %s, %s", checks, unit, harnessMeterMoney(cost))
}

// Keep the verdict beside the run without ever placing it on the model
// context path. A journal failure refuses the outward call as well.
func (self *harnessDeliveryReviewer) record(ctx context.Context, result *HarnessReview) error {
	agent := self.agent
	if result == nil || agent == nil || agent.harness == nil || agent.harness.journal == nil || agent.run == nil || ctx.Err() != nil {
		return ErrHarnessReviewUnavailable
	}
	body, err := json.Marshal(result)
	if err != nil {
		return ErrHarnessReviewInvalid
	}
	entry := NewHarnessPiCustomEntry(agent.entryIds.next(), agent.turnPoint().leaf, agent.harness.clock.Now(), string(HarnessEventReview), body)
	marks, err := agent.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	if err := agent.appendNode(ctx, &HarnessJournalNode{
		RunId: agent.run.Id(), AgentId: agent.id, Entry: entry, Tainted: agent.run.Tainted(), Marks: marks,
	}); err != nil {
		return ErrHarnessReviewUnavailable
	}
	card := self.card(result)
	// the session's node that holds it, by which a view knows the two for one
	card.fields.set("entry", entry.Id())
	_, err = agent.harness.publishEvent(agent.id, card, nil)
	return err
}

// Reviewer text is untrusted, even when the decision is a pass.
func renderHarnessReview(event *HarnessEvent) ([]string, error) {
	var model string
	var cost uint64
	if event == nil || event.Type != HarnessEventReview || !event.Decode("model", &model) || model == "" || !event.Decode("cost", &cost) {
		return nil, ErrHarnessReviewInvalid
	}
	verdict, err := ParseHarnessReviewVerdict(event.Field("verdict"), DefaultDeliveryReviewSettings())
	if err != nil {
		return nil, err
	}
	line := "Reviewed before delivery · passed"
	if !verdict.Pass {
		line = "Didn't pass review"
	}
	lines := []string{fmt.Sprintf("%s · %s · %s", line, HarnessSanitizeLine(model), verdict.Severity)}
	if len(verdict.Reasons) > 0 {
		lines = append(lines, "The reviewer's reading of the result")
		for _, reason := range verdict.Reasons {
			lines = append(lines, HarnessSanitizeLine(reason.Criterion), HarnessSanitizeLine(reason.Finding), HarnessSanitizeLine(reason.Evidence))
		}
	}
	// A card written before the totals is one check at its own cost.
	checks, total, attempt, attemptCap := 1, cost, 0, 0
	if event.Decode("checks", &checks) && !event.Decode("runCost", &total) || checks < 1 {
		return nil, ErrHarnessReviewInvalid
	}
	if event.Decode("attempt", &attempt) && event.Decode("attemptCap", &attemptCap) {
		if attempt < 1 || attemptCap < attempt {
			return nil, ErrHarnessReviewInvalid
		}
		lines = append(lines, fmt.Sprintf("attempt %d of %d", attempt, attemptCap))
	}
	return append(lines, harnessReviewMeterLine(checks, total)), nil
}

// The question to an attended run whose delivery didn't pass: its card, and the
// same in words for a view that knows no card. Without a card the words hold
// the verdict and the actions as they were encoded, so nothing is left out.
func harnessReviewQuestion(review *HarnessReview, previews []string) (string, *DeliveryReviewCard, error) {
	if card := newDeliveryReviewCard(review, previews); card != nil {
		return "Didn't pass review (" + card.Severity + ")\n" + strings.Join(card.lines(), "\n"), card, nil
	}
	verdict, err := json.Marshal(review.Verdict)
	if err != nil {
		return "", nil, err
	}
	return "Didn't pass review. " + ApprovalPrintable(string(verdict)) + "\n" + strings.Join(previews, "\n"), nil, nil
}

// Mark a review dialog and its response without inspecting the person's
// answer or the text that the reviewer supplied.
const harnessReviewPromptPrefix = "delivery_review/"

// A view that cannot read a private work report also cannot see the
// review, pending delivery, or decision dialog on that report.
func (self *HarnessEvent) privateReview() bool {
	switch self.Type {
	case HarnessEventReview:
		return true
	case HarnessEventApprovalPending:
		return self.fields.str("kind") == deliveryReviewTool
	case HarnessEventUiRequest, HarnessEventUiResponse:
		return strings.HasPrefix(self.fields.str("id"), harnessReviewPromptPrefix)
	}
	return false
}

// The list is a private copy furnished by the UI broker for this view.
func privateHarnessReviewRequest(request *HarnessUiRequest) bool {
	return request != nil && strings.HasPrefix(request.Id, harnessReviewPromptPrefix)
}
