//go:build !ios_extension

// Never a person's (DESIGN-COMPUTE §27.9's last paragraphs, §27.11; R-SAFE-7, D-SAFE-6, D-SAFE-9; SAFE-M13-11): how
// every surface shows an automatic decision and a request the check sent to the person.
//
//	decision   a channel-4 decision shows as "approved automatically by this device's check", naming the device that
//	           signed it and the model its verdict names, with the verdict's reason and score, never the person's name
//	           and never as their approval (SafetyDecisionNote): the approvals history (safety_history.go), the
//	           disclosure verifier's report, and the ocsf and otel exports (record_export_ocsf.go, record_export_otel.go),
//	           beside the run's note, approval_resolved's (harness_event_sidecar.go's HarnessAutomaticDecisionNote)
//	card       a tainted request at version 5 whose field 70 the card renders says "your automatic check did not approve
//	           this" (SafetyAskCard): field 70's rules in words where it names any, and on the device that runs the run,
//	           the verdict's reason; where the reason is not_acknowledged, the offer "Let the check decide these", which
//	           opens approvals:auto's whole text and takes the acknowledgment as the person's own act (CTRUST's
//	           AckComputeDisclosureShown, `ur disclosures ack approvals:auto`)
//	summary    approvals:auto's summary line (§27.11) shows beside each note where the policy's disclosure renders
//
// The agent sees none of it: these are the person's views, never a tool's result (§27.8). Numbers are field 70's and
// §27.6's; the words are this build's. Pure, safe for concurrent use, on every leg but the ios_extension legs, as the
// card's render is.

package sidecar

import (
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// What every surface says of an automatic decision and of a request the check did not approve.
const (
	SafetyAutoDecisionText = RecordAutoDecisionNote
	SafetyAskCardText      = "your automatic check did not approve this"
	SafetyAutoOfferText    = "Let the check decide these"
)

// approvals:auto's id, as the card's offer names it, and §27.6's numbers this file reads (safety_auto_ok.go's
// SafetyReason, which the ios_extension and sidecar_http legs' card render does not build).
const (
	safetyAutoOfferDisclosureId       = "approvals:auto"
	safetyRenderReasonClean           = 1
	safetyRenderReasonNotAcknowledged = 9
)

// §27.7's rules in words, by field 70's numbers (safety_rules.go's SafetyRule): why the check never decides an action.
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
	17: "it sends a run or a steer to an attached harness's session",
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
	2: "what the run read, or the action's text, looks like instructions hidden for the agent",
	3: "the action's text holds hidden characters",
	4: "a rule of the check's holds, or your settings or the network's send these to you",
	5: "the check reached its limit for the run, the minute or the day",
	6: "the check already asked you in this run",
	7: "the check is not available on this device",
	8: "this device no longer holds everything the run read",
	9: "you have not acknowledged approvals:auto",
}

// One reason in words, empty for clean, unspecified or a number this build does not name.
func safetyReasonText(reason uint32) string {
	return safetyReasonWords[reason]
}

// A channel-4 decision as every surface shows it: never the person's name, never as their approval.
type SafetyDecisionNote struct {
	// SafetyAutoDecisionText.
	Text string `json:"text"`
	// The device whose check decided: the decision's signer.
	DeviceId Id `json:"device_id"`
	// The model the verdict names, and its SHA-256 in hex.
	Model       string `json:"model"`
	ModelSha256 string `json:"model_sha256"`
	// The verdict's reason, by §27.6's name, and its score and threshold in basis points.
	Reason               string `json:"reason"`
	ScoreBasisPoints     uint32 `json:"score_basis_points"`
	ThresholdBasisPoints uint32 `json:"threshold_basis_points"`
	// approvals:auto's summary line, empty where none rendered.
	Summary string `json:"summary,omitempty"`
}

// The note of decision, false for any decision that is not channel 4's with auto set.
func SafetyDecisionNoteOf(decision *StoredApprovalDecision, summary string) (*SafetyDecisionNote, bool) {
	if decision == nil || decision.Decision == nil || decision.Signed == nil {
		return nil, false
	}
	body := decision.Decision
	if protocol.ApprovalChannel(body.GetChannel()) != protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO || !body.GetAuto() {
		return nil, false
	}
	verdict := body.GetAutoVerdict()
	note := &SafetyDecisionNote{
		Text:                 SafetyAutoDecisionText,
		Model:                ApprovalPrintable(verdict.GetModel()),
		ModelSha256:          fmt.Sprintf("%x", verdict.GetModelSha256()),
		Reason:               safetyReasonName(verdict.GetReason()),
		ScoreBasisPoints:     verdict.GetScore(),
		ThresholdBasisPoints: verdict.GetThreshold(),
		Summary:              ApprovalPrintable(summary),
	}
	if len(decision.Signed.GetSignerId()) == recordIdByteCount {
		note.DeviceId = Id(decision.Signed.GetSignerId())
	}
	return note, true
}

// §27.6's name of a reason by number; the only reason an automatic approval carries is clean.
func safetyReasonName(reason uint32) string {
	if reason == safetyRenderReasonClean {
		return "clean"
	}
	return fmt.Sprintf("reason %d", reason)
}

// The note in one line: the text, the device and the model, the reason and score, and the summary.
func (self *SafetyDecisionNote) Line() string {
	line := fmt.Sprintf("%s: device %s, model %s, %s at %d of %d basis points", self.Text, self.DeviceId, self.Model,
		self.Reason, self.ScoreBasisPoints, self.ThresholdBasisPoints)
	if self.Summary != "" {
		line += ". approvals:auto: " + self.Summary
	}
	return line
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
	card := &SafetyAskCard{Text: SafetyAskCardText}
	for _, rule := range auto.GetRules() {
		card.Rules = append(card.Rules, SafetyRuleWords(rule))
	}
	if runningDevice {
		card.Reason = safetyReasonText(reason)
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
