//go:build !ios_extension && !sidecar_http

// An authenticated status reports only the number of actions waiting for its member and when
// the oldest of each agent's waits began (QD-1862). Only the original request can supply a
// target, contents or authority. The existing schedule reader contributes a pause separately.
package sidecar

import (
	jsonv2 "encoding/json/v2"
	"math"
	"time"
)

// A display hint. Deliberately cannot hold an approval, a request id, a label or a prompt.
type AgentStatusWait struct {
	Kind AgentWorkAttentionKind `json:"kind"`
	At   time.Time              `json:"at"`
}

// One agent's outstanding waits in one run. Only positive counts have an oldest wait.
type AgentStatusWaits struct {
	NeedsYou uint16           `json:"needs_you"`
	Oldest   *AgentStatusWait `json:"oldest"`
}

// Read an exact hint. Never accept ids, unknown fields or duplicate values in this small projection.
func (self *AgentStatusWait) UnmarshalJSON(data []byte) error {
	type statusHint AgentStatusWait
	hint := statusHint{}
	if jsonv2.Unmarshal(data, &hint, jsonv2.RejectUnknownMembers(true)) != nil || !(*AgentStatusWait)(&hint).valid() {
		return ErrAgentStatusInvalid
	}
	*self = AgentStatusWait(hint)
	return nil
}

// An unplanned wait has exactly the same two fields as a plan's summary.
func (self *AgentStatusWaits) UnmarshalJSON(data []byte) error {
	type summary AgentStatusWaits
	waits := summary{}
	if jsonv2.Unmarshal(data, &waits, jsonv2.RejectUnknownMembers(true)) != nil || !(*AgentStatusWaits)(&waits).valid() {
		return ErrAgentStatusInvalid
	}
	*self = AgentStatusWaits(waits)
	return nil
}

// A count and the oldest kind and time stand or fall together. A schedule is a program-level
// observation. An agent's status can never add one to the count.
func (self *AgentStatusWaits) valid() bool {
	return self != nil && self.NeedsYou != 0 && self.Oldest.valid()
}

// The native producers use the same clock and closed vocabulary.
func (self *AgentStatusWait) valid() bool {
	if self == nil || self.At.IsZero() || self.At.Location() != time.UTC {
		return false
	}
	switch self.Kind {
	case AgentWorkAttentionApproval, AgentWorkAttentionQuestion, AgentWorkAttentionPlanLimit, AgentWorkAttentionHarnessPrompt, AgentWorkAttentionSettings:
		return true
	}
	return false
}

// Reads a detached summary with no aliases to the plan's clock or to the live request.
func (self *AgentStatusWaits) copy() *AgentStatusWaits {
	if !self.valid() {
		return nil
	}
	oldest := *self.Oldest
	return &AgentStatusWaits{NeedsYou: self.NeedsYou, Oldest: &oldest}
}

// Deduplicate the same target observed from two overlapping operations before dropping its id.
// A count outside the wire type is omitted rather than wrapped or replaced with a guess.
func agentStatusObservedWaits(member *AgentWorkMember) *AgentStatusWaits {
	targets := agentWorkAttentionSet{}
	targets.add(member.Attention)
	if len(targets) == 0 || len(targets) > math.MaxUint16 {
		return nil
	}
	for _, target := range targets {
		if !(&AgentStatusWait{Kind: target.Kind, At: target.At.UTC()}).valid() {
			return nil
		}
	}
	first := targets.oldest()
	return &AgentStatusWaits{NeedsYou: uint16(len(targets)), Oldest: &AgentStatusWait{Kind: first.Kind, At: first.At.UTC()}}
}

// The sealed plan carries the summary alongside progress. An absent pair is the old status.
func (self *agentWorkSnapshot) statusWaits() *AgentStatusWaits {
	if self == nil || self.NeedsYou == 0 && self.Oldest == nil {
		return nil
	}
	return &AgentStatusWaits{NeedsYou: self.NeedsYou, Oldest: self.Oldest}
}

// Keep only waits proven for the current registered agent. A status from before a name was
// reassigned cannot supply a new agent's wait. The existing trust test still applies to text.
func (self *AgentStatus) checkWaitWriter(card *AgentCard, provenance *EvsPushProvenance) {
	if provenance != nil && provenance.State == EvsProvenanceVerified && provenance.AgentId != nil &&
		card.AgentId != (Id{}) && *provenance.AgentId == card.AgentId {
		return
	}
	self.WorkWaits = nil
	if self.Work != nil {
		self.Work.NeedsYou, self.Work.Oldest = 0, nil
	}
}
