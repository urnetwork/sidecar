//go:build !ios_extension && !sidecar_http

// Shared control and app choices for T18. The draft is the same one
// accepted on the page. Only Core may add the manifest, model disclosures,
// predecessor, member, approval and effective budget to the sheet.
package sidecar

import (
	jsonv2 "encoding/json/v2"
)

// Network-scoped operations for a person's program.
const (
	DaemonMethodProgramScheduleReview = "program.schedule.review"
	DaemonMethodProgramSchedule       = "program.schedule"
	DaemonMethodProgramUnschedule     = "program.unschedule"
)

// Choices for a standing approval. The daemon can choose itself when
// invoked locally without an explicit runner.
type DaemonProgramScheduleReviewParams struct {
	Network  string                      `json:"network,omitempty"`
	Program  string                      `json:"program"`
	Schedule *ProgramPageScheduleRequest `json:"schedule"`
	// The caller shows no choice of tools, so the program's own are asked for (ProgramSchedules.ReviewOwn).
	Own bool `json:"own,omitempty"`
}

// A single reference to the exact choices the person saw.
type DaemonProgramScheduleParams struct {
	Network string `json:"network,omitempty"`
	Review  string `json:"review"`
}

// The one program whose current schedule the person wants to turn off.
type DaemonProgramUnscheduleParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
}

// The version now off, including an idempotent retry.
type ProgramUnscheduleResult struct {
	ScheduleId      Id `json:"schedule_id"`
	ScheduleEntryId Id `json:"schedule_entry_id"`
}

// Decode one unambiguous draft before either SDK backend sees it.
// In particular a second budget, a supplied approval or an unrecognized
// scope is never silently discarded.
func ParseProgramScheduleDraft(data []byte) (*ProgramPageScheduleRequest, error) {
	var draft *ProgramPageScheduleRequest
	if err := jsonv2.Unmarshal(data, &draft, jsonv2.RejectUnknownMembers(true)); err != nil || draft == nil || draft.Trigger == "" || draft.Zone == "" || draft.Runner == "" {
		return nil, ErrProgramStandingInvalid
	}
	return draft, nil
}
