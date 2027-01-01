//go:build !ios_extension

// Kind 31 uses the common version-5 device action (§16.3, QD-1675).
// Each request names one failed delivery and one exact outward action. It
// cannot replace that action's own approval, spend or effect lookup.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The independent check's device action, never a model-callable tool.
const deliveryReviewTool = "delivery_review"

// The exact body in field 90. CallId is minted by the device, never taken
// from a provider's tool id. The original action stays in its own gate.
type DeliveryReviewApproval struct {
	RunId         Id            `json:"run_id"`
	CallId        Id            `json:"call_id"`
	CreatedMillis int64         `json:"created_millis"`
	ExpiresMillis int64         `json:"expires_millis"`
	ActionSha256  ProgramSha256 `json:"action_sha256"`
	Preview       string        `json:"preview"`
	Result        string        `json:"result"`
	Review        HarnessReview `json:"review"`
}

// The ordinary gate verifies the signer, signatures, auth pin, requester,
// payload and quorum. Only an approval-capable device, the person's
// presence key or the unlock of the asking computer may answer a delivery
// review, once.
func deliveryReviewPerson(decision *StoredApprovalDecision) bool {
	if decision == nil || decision.Decision == nil || decision.Decision.GetUses() > 1 {
		return false
	}
	return approvalPersonChannel(protocol.ApprovalChannel(decision.Decision.GetChannel()))
}

// Render the same lines on both devices. Every string in a line is shown
// as untrusted text by the compute renderer.
func (self *DeliveryReviewApproval) deviceAction() (*protocol.DeviceActionFields, error) {
	settings := DefaultDeliveryReviewSettings()
	if self == nil || self.RunId == (Id{}) || self.CallId == (Id{}) || self.ActionSha256 == (ProgramSha256{}) ||
		self.CreatedMillis <= 0 || self.ExpiresMillis <= self.CreatedMillis ||
		self.ExpiresMillis-self.CreatedMillis > settings.DeliveryReviewTimeout.Milliseconds() ||
		strings.TrimSpace(self.Preview) == "" || strings.TrimSpace(self.Result) == "" ||
		strings.TrimSpace(self.Review.Model) == "" || self.Review.Verdict.Pass {
		return nil, ErrCanonicalActionInvalid
	}
	raw, err := json.Marshal(self.Review.Verdict)
	if err != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if _, err := ParseHarnessReviewVerdict(raw, settings); err != nil {
		return nil, ErrCanonicalActionInvalid
	}
	body, err := programActionCanonical(self)
	if err != nil {
		return nil, ErrCanonicalActionInvalid
	}
	action := deliveryReviewPreviewLines(self.Preview)
	// set in, so that no line of a mail's text passes for the result or the reviewer's reading below it
	lines := append([]string{"Run " + self.RunId.String(), "Action: " + action[0]}, deliveryReviewSetIn(action[1:])...)
	lines = append(lines, "Result: "+self.Result,
		"The reviewer's reading of the result: "+self.Review.Model+" · "+self.Review.Verdict.Severity)
	for _, reason := range self.Review.Verdict.Reasons {
		lines = append(lines, reason.Criterion+" — "+reason.Finding+" ("+reason.Evidence+")")
	}
	lines = append(lines, "Drop if unanswered by "+time.UnixMilli(self.ExpiresMillis).UTC().Format(time.RFC3339))
	hash := sha256.Sum256(body)
	return &protocol.DeviceActionFields{Tool: deliveryReviewTool, Target: self.RunId.String(), Title: "Review didn't pass", Lines: lines, Body: body, BodySha256: hash[:]}, nil
}

// Build an approval that cannot be applied to a different action, result,
// preview, reason or run. An oversized preview fails closed, never truncated.
func NewDeliveryReviewAction(approval *DeliveryReviewApproval) (*StoredCanonicalAction, error) {
	device, err := approval.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDeliveryReview), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Require exactly the same canonical bytes and every derived field. Refuse
// hidden or duplicated members, a forged title or a substituted preview.
func parseDeliveryReviewAction(action *protocol.DeviceActionFields) (*DeliveryReviewApproval, error) {
	var approval DeliveryReviewApproval
	if action == nil || action.GetTool() != deliveryReviewTool || programActionDecode(action.Body, &approval) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	expected, err := approval.deviceAction()
	if err != nil || !proto.Equal(action, expected) {
		return nil, fmt.Errorf("%w: invalid delivery review", ErrCanonicalActionInvalid)
	}
	return &approval, nil
}

// The continuation is bound to a single action and the original clock.
// A review answer is never authority for a newly built or changed delivery.
func (self *DeliveryReviewApproval) covers(action *StoredCanonicalAction, runId Id, callId Id, now time.Time) bool {
	if self == nil || action == nil || self.RunId != runId || self.CallId != callId ||
		now.UnixMilli() < self.CreatedMillis || self.ExpiresMillis <= now.UnixMilli() {
		return false
	}
	stored, err := ParseStoredCanonicalAction(action.Bytes)
	if err != nil || !proto.Equal(stored.Action, action.Action) || SidecarActionKind(stored.Action.GetKind()) == SidecarActionDeliveryReview {
		return false
	}
	hash := stored.PayloadSha256()
	return bytes.Equal(hash[:], self.ActionSha256[:])
}
