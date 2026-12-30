//go:build !ios_extension

// The card of a request the device's check sent to the person (DESIGN-COMPUTE §27.9, §27.11; R-SAFE-7, D-SAFE-9;
// SAFE-M13-11), on every leg the approval card renders on, as approval_compute_render.go is. A tainted request at
// version 5 whose field 70 the card renders says "your automatic check did not approve this" (SafetyAskCard), with
// field 70's rules in words where it names any and, on the device that runs the run, the verdict's reason. Where the
// reason is not_acknowledged it carries the offer "Let the check decide these", which opens approvals:auto's whole text
// and takes the acknowledgment as the person's own act (CTRUST's AckComputeDisclosureShown, `ur disclosures ack
// approvals:auto`).
//
// check/'s compute browser leg rule keeps every safety_ file off the sidecar_http leg, the extension's Worker's, which
// still renders approval cards, so the card lives here; safety_render.go holds what only the compute legs show, an
// automatic decision's note.
//
// An app says each of its sentences by its note (Notes; owner decision 1161), as warnings of the request's page.
//
// The agent sees none of it: the card is the person's view, never a tool's result (§27.8). Numbers are §27.7's and
// §27.6's; the words are this build's. Pure, safe for concurrent use.

package sidecar

import (
	"fmt"
	"strings"
)

// What the card of a request the check did not approve says, and its offer.
const (
	SafetyAskCardText   = "your automatic check did not approve this"
	SafetyAutoOfferText = "Let the check decide these"
)

// approvals:auto's id, as the card's offer names it, and §27.6's not_acknowledged, by number (safety_auto_ok.go's
// SafetyReason, which the sidecar_http leg's card render does not build).
const (
	safetyAutoOfferDisclosureId       = "approvals:auto"
	safetyRenderReasonNotAcknowledged = 9
)

// Rule numbers follow SafetyRule in safety_rules.go. Rule 19 belongs to the verdict alone (QD-2140), and rule 20 to an
// action alone, whose card says it by its own sentence too (ApprovalNoteDoesCalendarSession).
var safetyRuleWords = map[uint32]string{
	1:  "it reaches another member's agent, enclave or inbox",
	2:  "it reaches other people: an event with attendees, or a send",
	3:  "no rule of the service's definition classifies the call",
	4:  "it calls a definition of your own",
	5:  "it starts an interactive session",
	6:  "it continues a run",
	7:  "it crosses between your private data and an enclave's agents' container",
	8:  "its budget passes the amount the check may approve",
	9:  "what would leave looks like a secret",
	10: "it holds hidden characters",
	11: "it reaches a destination you have not used",
	12: "the calendar is shared or published, or its provider does not say it is neither",
	13: "an event's link is flagged",
	14: "this device no longer holds everything the run read",
	15: "it would send private data to support",
	16: "it names a file",
	17: "it sends a run or a steer to a connected harness",
	18: "your agent writes to support while Not private is off, for you or for your team",
	19: "the action's target may have been copied from untrusted text",
	20: "it is the first change an agent makes to this calendar account in this session",
}

// One rule in words, or its number where this build has none.
func SafetyRuleWords(rule uint32) string {
	if words, ok := safetyRuleWords[rule]; ok {
		return words
	}
	return fmt.Sprintf("rule %d", rule)
}

// §27.6's reasons in words, by number, for the card on the device that runs the run.
var safetyReasonWords = map[uint32]string{
	2:  "what the run read, or the action's text, looks like instructions hidden for the agent",
	3:  "the action's text holds hidden characters",
	4:  "a rule of the check's holds, or your settings or the network's send these to you",
	5:  "the check reached its limit for the run, the minute or the day",
	6:  "the check already asked you in this run",
	7:  "the check is not available on this device",
	8:  "this device no longer holds everything the run read",
	9:  "you have not acknowledged approvals:auto",
	10: "you said that requests like this one should come to you",
}

// One reason in words, empty for clean, unspecified or a number this build does not name.
func safetyReasonText(reason uint32) string {
	return safetyReasonWords[reason]
}

// The notes of the rules and of the reasons, by number. A reason that says what a rule does has the rule's.
var (
	safetyRuleNotes = map[uint32]string{
		1: ApprovalNoteCheckMember, 2: ApprovalNoteCheckPeople, 3: ApprovalNoteCheckUnclassified, 4: ApprovalNoteCheckOwnDefinition,
		5: ApprovalNoteCheckSession, 6: ApprovalNoteCheckContinues, 7: ApprovalNoteCheckCrosses, 8: ApprovalNoteCheckBudget,
		9: ApprovalNoteCheckSecret, 10: ApprovalNoteCheckHidden, 11: ApprovalNoteCheckNewDestination, 12: ApprovalNoteCheckCalendarShared,
		13: ApprovalNoteCheckEventLink, 14: ApprovalNoteCheckReadMissing, 15: ApprovalNoteCheckSupportPrivate, 16: ApprovalNoteCheckFile,
		17: ApprovalNoteCheckAttached, 18: ApprovalNoteCheckSupportTee, 19: ApprovalNoteCheckCopied,
	}
	safetyReasonNotes = map[uint32]string{
		2: ApprovalNoteCheckInstructions, 3: ApprovalNoteCheckHidden, 4: ApprovalNoteCheckAlways, 5: ApprovalNoteCheckLimit,
		6: ApprovalNoteCheckAskedBefore, 7: ApprovalNoteCheckUnavailable, 8: ApprovalNoteCheckReadMissing, 9: ApprovalNoteCheckNotAcknowledged,
		10: ApprovalNoteCheckMarked,
	}
)

// The note of a rule or a reason, whose words are text: one this build does not name is said as it is.
func safetyCheckNote(notes map[uint32]string, number uint32, text string) *ApprovalNote {
	id := notes[number]
	if id == "" {
		id = ApprovalNoteCheckOther
	}
	return approvalNoteSaying(id, text)
}

// What the card of a request the check sent to the person adds.
type SafetyAskCard struct {
	// SafetyAskCardText.
	Text string `json:"text"`
	// Field 70's rules in words, in its order.
	Rules []string `json:"rules,omitempty"`
	// The verdict's reason in words, on the device that runs the run alone.
	Reason string `json:"reason,omitempty"`
	// SafetyAutoOfferText and the disclosure it opens, where the reason is not_acknowledged.
	Offer             string `json:"offer,omitempty"`
	OfferDisclosureId string `json:"offer_disclosure_id,omitempty"`
	// Text, each rule and the reason by id, in that order; two that say the same are one on the page.
	Notes []*ApprovalNote `json:"notes,omitempty"`
}

// The card's note for a request at version 5 whose action carries field 70, filed tainted, nil for any other: reason
// is the verdict's (§27.6's number, 0 where this device holds none) and runningDevice whether this device runs the run.
func SafetyAskCardOf(request *StoredApprovalRequest, reason uint32, runningDevice bool) *SafetyAskCard {
	if request == nil || request.Request == nil || !request.Request.GetTainted() || request.Action == nil {
		return nil
	}
	action := request.Action.Action
	auto := action.GetAuto()
	if action.GetVersion() != canonicalActionVersionCompute || auto == nil {
		return nil
	}
	card := &SafetyAskCard{Text: SafetyAskCardText, Notes: []*ApprovalNote{approvalNoteSaying(ApprovalNoteCheckAsks, SafetyAskCardText)}}
	for _, rule := range auto.GetRules() {
		card.Rules = append(card.Rules, SafetyRuleWords(rule))
		if rule == approvalComputeAutoRuleFirstInSession {
			// the page says what a yes to it does (approvalMeaningNotes), and says it once
			continue
		}
		card.Notes = append(card.Notes, safetyCheckNote(safetyRuleNotes, rule, SafetyRuleWords(rule)))
	}
	if runningDevice {
		card.Reason = safetyReasonText(reason)
		if card.Reason != "" {
			card.Notes = append(card.Notes, safetyCheckNote(safetyReasonNotes, reason, card.Reason))
		}
		if reason == safetyRenderReasonNotAcknowledged {
			card.Offer = SafetyAutoOfferText
			card.OfferDisclosureId = safetyAutoOfferDisclosureId
		}
	}
	return card
}

// The card's lines, indented as the render's other lines are.
func (self *SafetyAskCard) Lines() []string {
	lines := []string{"  " + self.Text}
	if 0 < len(self.Rules) {
		lines = append(lines, "  it always asks you when "+strings.Join(self.Rules, "; "))
	}
	if self.Reason != "" {
		lines = append(lines, "  why: "+self.Reason)
	}
	if self.Offer != "" {
		lines = append(lines, fmt.Sprintf("  %s: read %s and acknowledge it (ur disclosures ack %s)", self.Offer, self.OfferDisclosureId, self.OfferDisclosureId))
	}
	return lines
}
