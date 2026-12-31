//go:build !ios_extension && !sidecar_http

// What a run did so far, in plain numbers, for the views of a run that reports no plan (DESIGN-COMPUTE.md §34.12; CO-289;
// DESIGN-UI.md's progress table). The Harness counts them itself (harness_run_counts.go): no model reports anything.
//
//	files      the distinct files that were read and written, and those open at this moment. Absent, and never a zero, where
//	           files can't be counted, as beside a shell that isn't sidecar's
//	calls      the tool calls that were made, refused ones too
//	approvals  how many wait, and how many the person gave and refused
//
// Numbers alone leave the device: no name of a file, of a tool or of an approval. So a tainted run's counts are shown as
// any other's.

package sidecar

import (
	"encoding/json"
)

// What the counts mean. A reader takes no others: a later version may count something else under the same name.
const AgentWorkCountsVersion = 1

// The counts of one run: an entry agent's with those of its sub-agents.
type AgentWorkCounts struct {
	V int `json:"v"`
	// Nil where the files of the run can't be counted.
	Files            *AgentWorkFileCounts `json:"files,omitempty"`
	ToolCalls        int64                `json:"tool_calls,omitempty"`
	ApprovalsWaiting int64                `json:"approvals_waiting,omitempty"`
	ApprovalsGiven   int64                `json:"approvals_given,omitempty"`
	ApprovalsRefused int64                `json:"approvals_refused,omitempty"`
}

// The files of a run, each counted once however often it was read or written.
type AgentWorkFileCounts struct {
	Read    int64 `json:"read,omitempty"`
	Written int64 `json:"written,omitempty"`
	Open    int64 `json:"open,omitempty"`
}

// Whether the counts are ones that this version knows, none of them negative.
func (self *AgentWorkCounts) valid() bool {
	if self == nil || self.V != AgentWorkCountsVersion || self.ToolCalls < 0 || self.ApprovalsWaiting < 0 || self.ApprovalsGiven < 0 || self.ApprovalsRefused < 0 {
		return false
	}
	return self.Files == nil || 0 <= self.Files.Read && 0 <= self.Files.Written && 0 <= self.Files.Open
}

// The counts of a status's member, nil for none and for any that this version doesn't know: a status stands without them.
func readAgentWorkCounts(data []byte) *AgentWorkCounts {
	counts := &AgentWorkCounts{}
	if len(data) == 0 || json.Unmarshal(data, counts) != nil || !counts.valid() {
		return nil
	}
	return counts
}

// A copy that shares nothing with it.
func (self *AgentWorkCounts) copy() *AgentWorkCounts {
	if self == nil {
		return nil
	}
	copied := *self
	if self.Files != nil {
		files := *self.Files
		copied.Files = &files
	}
	return &copied
}
