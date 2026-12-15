//go:build !ios_extension && !sidecar_http

// Never a person's (DESIGN-COMPUTE §27.9's last paragraphs, §27.11; R-SAFE-7, D-SAFE-6, D-SAFE-9; SAFE-M13-11): how
// every surface shows an automatic decision.
//
//	decision   a channel-4 decision shows as "approved automatically by this device's check", naming the device that
//	           signed it and the model its verdict names, with the verdict's reason and score, never the person's name
//	           and never as their approval (SafetyDecisionNote): the approvals history (safety_history.go), the
//	           disclosure verifier's report, and the ocsf and otel exports (record_export_ocsf.go, record_export_otel.go),
//	           beside the run's note, approval_resolved's (harness_event_sidecar.go's HarnessAutomaticDecisionNote)
//	card       a request the check sent to the person: approval_auto_card.go's SafetyAskCard, on every leg the approval
//	           card renders on, since a safety_ file stays off the extension's Worker's leg
//	summary    approvals:auto's summary line (§27.11) shows beside each note where the policy's disclosure renders
//
// The agent sees none of it: these are the person's views, never a tool's result (§27.8). Numbers are field 70's and
// §27.6's; the words are this build's. Pure, safe for concurrent use.

package sidecar

import (
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// What every surface says of an automatic decision.
const SafetyAutoDecisionText = RecordAutoDecisionNote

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
	if SafetyReason(reason) == SafetyReasonClean {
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
