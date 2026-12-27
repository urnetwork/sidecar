//go:build !ios_extension && !sidecar_http && !js

// The wire of where a device stands with its network's log, over ur daemon (daemon_network_waiting.go; identity_waiting.go):
// for the page of a computer that waits to be let in. Ids, times and public numbers, no secret.

package sidecar

import (
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Says where the call's network's device stands. SidecarEventWaiting says that the answer is another one now.
const DaemonMethodNetworkWaiting = "network.waiting"

// network.waiting's params. Each of the three asks something of the server first, for a person who looks at the page, and
// changes nothing by itself.
type DaemonNetworkWaitingParams struct {
	DaemonRecoveryScope
	// Has the follower ask for the log now, where it waits for its next turn (AskNetworkLog).
	Ask bool `json:"ask,omitempty"`
	// Posts again what this device signed and has no answer for (PostPendingStatements).
	Post bool `json:"post,omitempty"`
	// Reads the log to its end before the answer (ReadNetworkLog). Where it couldn't be read the call is refused.
	Read bool `json:"read,omitempty"`
}

// network.waiting's reply: SidecarWaiting, and what its page shows beside it.
type DaemonNetworkWaitingReply struct {
	State string `json:"state,omitempty"`
	// The device can't tell yet where it stands (StandingUnread).
	Unread    bool                   `json:"unread,omitempty"`
	Admission *DaemonDeviceAdmission `json:"admission,omitempty"`
	Recovery  *DaemonWaitingRecovery `json:"recovery,omitempty"`
	Activator string                 `json:"activator,omitempty"`
	// When the request runs out, 0 for none.
	RequestEndsMs int64 `json:"request_ends_ms,omitempty"`
	// With State waiting: the device, and the number its person compares with the admitting device's; "" for none yet.
	SidecarId    string `json:"sidecar_id,omitempty"`
	SafetyNumber string `json:"safety_number,omitempty"`
	// With State waiting: a start over kept an old device here.
	KeepsOldDevice bool `json:"keeps_old_device,omitempty"`
	// SidecarWaiting.KeyRefused.
	KeyRefused bool `json:"key_refused,omitempty"`
}

// SidecarStartOverAdmission: who can let a device in.
type DaemonDeviceAdmission struct {
	By         string `json:"by,omitempty"`
	Code       bool   `json:"code,omitempty"`
	CodeNeeded bool   `json:"code_needed,omitempty"`
	CodeWaitMs int64  `json:"code_wait_ms,omitempty"`
}

// What a page needs of a SidecarRecovery that waits.
type DaemonWaitingRecovery struct {
	Phase    string `json:"phase"`
	Ended    string `json:"ended,omitempty"`
	Proposal bool   `json:"proposal,omitempty"`
	// The bridge.ProposalKind.
	ProposalKind     int32 `json:"proposal_kind,omitempty"`
	ActivatesAfterMs int64 `json:"activates_after_ms,omitempty"`
	// SidecarRecovery's.
	Alone          bool `json:"alone,omitempty"`
	NeedsSignature bool `json:"needs_signature,omitempty"`
	// Unix milliseconds, 0 for none.
	AgainMs int64 `json:"again_ms,omitempty"`
}

// nil for nil.
func newDaemonDeviceAdmission(admission *SidecarStartOverAdmission) *DaemonDeviceAdmission {
	if admission == nil {
		return nil
	}
	return &DaemonDeviceAdmission{
		By: string(admission.By), Code: admission.Code, CodeNeeded: admission.CodeNeeded, CodeWaitMs: admission.CodeWait.Milliseconds(),
	}
}

// The admission as the core has it, nil for nil.
func (self *DaemonDeviceAdmission) Admission() *SidecarStartOverAdmission {
	if self == nil {
		return nil
	}
	return &SidecarStartOverAdmission{
		By: SidecarAdmitter(self.By), Code: self.Code, CodeNeeded: self.CodeNeeded, CodeWait: time.Duration(self.CodeWaitMs) * time.Millisecond,
	}
}

// The wire form of what a device waits on, with times in milliseconds.
func newDaemonNetworkWaitingReply(waiting SidecarWaiting) *DaemonNetworkWaitingReply {
	reply := &DaemonNetworkWaitingReply{
		State: string(waiting.State), Admission: newDaemonDeviceAdmission(waiting.Admission), Activator: string(waiting.Activator),
		KeyRefused: waiting.KeyRefused,
	}
	if !waiting.RequestEnds.IsZero() {
		reply.RequestEndsMs = waiting.RequestEnds.UnixMilli()
	}
	if recovery := waiting.Recovery; recovery != nil {
		reply.Recovery = &DaemonWaitingRecovery{
			Phase: string(recovery.Phase), Ended: string(recovery.Ended), Proposal: recovery.Proposal, ProposalKind: int32(recovery.ProposalKind),
			Alone: recovery.Alone, NeedsSignature: recovery.NeedsSignature,
		}
		if !recovery.ActivatesAfter.IsZero() {
			reply.Recovery.ActivatesAfterMs = recovery.ActivatesAfter.UnixMilli()
		}
		if !recovery.Again.IsZero() {
			reply.Recovery.AgainMs = recovery.Again.UnixMilli()
		}
	}
	return reply
}

// What the reply says, as the core has it, for an app that reads both alike.
func (self *DaemonNetworkWaitingReply) Waiting() SidecarWaiting {
	waiting := SidecarWaiting{State: SidecarWaitState(self.State), Admission: self.Admission.Admission(), Activator: SidecarWaitActivator(self.Activator), KeyRefused: self.KeyRefused}
	if self.RequestEndsMs != 0 {
		waiting.RequestEnds = time.UnixMilli(self.RequestEndsMs)
	}
	if recovery := self.Recovery; recovery != nil {
		waiting.Recovery = &SidecarRecovery{
			Phase: SidecarRecoveryPhase(recovery.Phase), Ended: SidecarRecoveryEnd(recovery.Ended),
			Proposal: recovery.Proposal, ProposalKind: bridge.ProposalKind(recovery.ProposalKind),
			Alone: recovery.Alone, NeedsSignature: recovery.NeedsSignature,
		}
		if recovery.ActivatesAfterMs != 0 {
			waiting.Recovery.ActivatesAfter = time.UnixMilli(recovery.ActivatesAfterMs)
		}
		if recovery.AgainMs != 0 {
			waiting.Recovery.Again = time.UnixMilli(recovery.AgainMs)
		}
	}
	return waiting
}
