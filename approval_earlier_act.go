//go:build !ios_extension

// An act that a run began, and that may already have been done (DESIGN-COMPUTE §7.10, §24.7): the run asks for an act of the same kind
// again, and nobody knows how the first one ended. The gate lets the new one go on a person's answer alone, given to a request that names
// the earlier act. No standing grant, schedule, automatic decision or evidence of the harness's own counts for it, and neither does an
// approval of the same action that a person gave without having seen this.

package sidecar

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What the person is told of the earlier act. The run keeps no text of it, so it is an act of the same kind, and the same act only where
// Same says so.
type ApprovalEarlierAct struct {
	// the device that began it, or may have; the zero Id for the device that asks
	SidecarId Id
	// when it began, the zero time where only the device is known
	Began    time.Time
	Evidence protocol.ApprovalEarlierEvidence
	// it is the request's action to the byte
	Same bool

	// the approval that it was reserved under, the zero Id for none: its use answers a retry of the same action, as ever
	approvalId Id
}

func (self *ApprovalEarlierAct) proto(sidecarId Id) *protocol.ApprovalEarlierAct {
	if self.SidecarId != (Id{}) {
		sidecarId = self.SidecarId
	}
	earlier := &protocol.ApprovalEarlierAct{SidecarId: sidecarId.Bytes(), Evidence: uint32(self.Evidence), Same: self.Same}
	if !self.Began.IsZero() {
		earlier.BeganMillis = self.Began.UnixMilli()
	}
	return earlier
}

// Whether request asked the person about this same earlier act. Same is the request's own: a template is no single act.
func (self *ApprovalEarlierAct) isNamedBy(request *protocol.ApprovalRequest, sidecarId Id) bool {
	named, want := request.GetEarlier(), self.proto(sidecarId)
	return named != nil && bytes.Equal(named.GetSidecarId(), want.GetSidecarId()) && named.GetBeganMillis() == want.GetBeganMillis() &&
		named.GetEvidence() == want.GetEvidence()
}

// The earlier act of a request that parsed, nil for none.
func approvalEarlierActOf(request *protocol.ApprovalRequest) *ApprovalEarlierAct {
	named := request.GetEarlier()
	if named == nil {
		return nil
	}
	earlier := &ApprovalEarlierAct{SidecarId: recordIdOf(named.GetSidecarId()), Evidence: protocol.ApprovalEarlierEvidence(named.GetEvidence()),
		Same: named.GetSame()}
	if 0 < named.GetBeganMillis() {
		earlier.Began = time.UnixMilli(named.GetBeganMillis())
	}
	return earlier
}

// Whether a decision on request may be spent on action, as far as an earlier act goes: the request named it; or it is the one that the
// earlier act itself was done under, and this is the same action, whose use then answers with the first one's outcome.
func approvalAnswersEarlier(action *SidecarAction, request *StoredApprovalRequest, sidecarId Id) bool {
	earlier := action.earlier
	if earlier == nil || earlier.Same && earlier.approvalId == request.ApprovalId() {
		return true
	}
	return earlier.isNamedBy(request.Request, sidecarId)
}

// Whether a person decided, on a device or with a presence key.
func approvalPersonDecided(decision *StoredApprovalDecision) bool {
	switch protocol.ApprovalChannel(decision.Decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		return true
	}
	return false
}

// An earlier act as an event carries it: ids and values, which an app words itself.
type ApprovalEarlierActView struct {
	SidecarId Id `json:"sidecarId"`
	// 0 where only the device is known
	BeganMillis int64 `json:"beganMillis,omitempty"`
	// no_result, uncertain, device_away or done
	Evidence string `json:"evidence"`
	Same     bool   `json:"same,omitempty"`
}

func (self *ApprovalEarlierAct) view() *ApprovalEarlierActView {
	view := &ApprovalEarlierActView{SidecarId: self.SidecarId, Same: self.Same,
		Evidence: strings.ToLower(strings.TrimPrefix(self.Evidence.String(), "APPROVAL_EARLIER_EVIDENCE_"))}
	if !self.Began.IsZero() {
		view.BeganMillis = self.Began.UnixMilli()
	}
	return view
}

// It as a note of the page, whose sentence is the line that ur approve prints.
func (self *ApprovalEarlierAct) note(kind string) *ApprovalNote {
	id, similar := ApprovalNoteActUnconfirmed, ApprovalNoteActUnconfirmedSimilar
	switch self.Evidence {
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY:
		id, similar = ApprovalNoteActOffline, ApprovalNoteActOffline
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN:
		id, similar = ApprovalNoteActUncertain, ApprovalNoteActUncertainSimilar
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE:
		id, similar = ApprovalNoteActDone, ApprovalNoteActDoneSimilar
	}
	if !self.Same {
		id = similar
	}
	values := []*ApprovalNoteValue{{Id: "device", Kind: ApprovalValueDevice, Text: self.SidecarId.String()}}
	if !self.Began.IsZero() {
		values = append(values, &ApprovalNoteValue{Id: "time", Kind: ApprovalValueTime, Number: self.Began.UnixMilli()})
	}
	return approvalNoteSaying(id, "it may already have been done: "+self.text(kind), values...)
}

// What the line says of it.
func (self *ApprovalEarlierAct) text(kind string) string {
	what := "an act of the same kind (" + kind + ")"
	if self.Same {
		what = "this same act"
	}
	switch self.Evidence {
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY:
		return fmt.Sprintf("sidecar %s was offline when this session went on here, and may have done this already", self.SidecarId)
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN:
		return fmt.Sprintf("sidecar %s tried %s at %s, and it isn't certain whether it was done", self.SidecarId, what, self.Began.UTC().Format(time.RFC3339))
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE:
		return fmt.Sprintf("sidecar %s did %s at %s, before this session went on here", self.SidecarId, what, self.Began.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("sidecar %s began %s at %s, and its result isn't in the record, so it may have been done", self.SidecarId, what, self.Began.UTC().Format(time.RFC3339))
}
