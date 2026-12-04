//go:build !ios_extension && !sidecar_http

package sidecar

import "time"

// Limits for a program's definition, archive, schedules and reviews (DESIGN-COMPUTE §29).
type ProgramSettings struct {
	// Name characters. Zero allows no name.
	NameMaxCharCount int
	// Description and role characters. Zero requires the corresponding text to be empty.
	DescriptionMaxCharCount int
	RoleMaxCharCount        int
	// Agents, edges and inputs per definition. Zero allows none of that type.
	AgentMaxCount int
	EdgeMaxCount  int
	InputMaxCount int
	// Age a program can appear in Recent. Zero disables Recent.
	RecentWindow time.Duration
	// Bytes in an archive before and after expansion. Zero allows no archive data.
	CompressedMaxByteCount int64
	ExpandedMaxByteCount   int64
	// Entries per archive. Zero allows none.
	EntryMaxCount int
	// Bytes per archive path. Zero allows no path.
	NameMaxByteCount int
	// Schedules per member and runs per schedule per day. Zero allows none.
	ScheduleMaxCount       int
	ScheduleRunDayMaxCount int
	// Whole-hour bounds for an "every" trigger. Zero is an excluded interval.
	EveryMinHours int
	EveryMaxHours int
	// Catch-up age, including the default. A zero window skips missed runs.
	CatchUpDefault time.Duration
	CatchUpMin     time.Duration
	CatchUpMax     time.Duration
	// Approval pause duration, including the default. The permitted range excludes zero.
	PauseLimitDefault time.Duration
	PauseLimitMin     time.Duration
	PauseLimitMax     time.Duration
	// Random bytes per share id and base32 characters per host hash. The format requires both.
	ShareIdByteCount  int
	HostHashCharCount int
	// Proposals per editor review. Zero allows none.
	EditorProposalMaxCount int
	// Lifetime of a review. Zero expires it at once.
	ReviewTtl time.Duration
	// Age after which live status is stale. Zero makes it stale immediately.
	StatusStaleAfter time.Duration
}

// A fresh set of §29's defaults.
func DefaultProgramSettings() *ProgramSettings {
	return &ProgramSettings{
		NameMaxCharCount:        80,
		DescriptionMaxCharCount: 2000,
		RoleMaxCharCount:        200,
		AgentMaxCount:           64,
		EdgeMaxCount:            512,
		InputMaxCount:           16,
		RecentWindow:            30 * 24 * time.Hour,
		CompressedMaxByteCount:  64 * 1024 * 1024,
		ExpandedMaxByteCount:    512 * 1024 * 1024,
		EntryMaxCount:           10_000,
		NameMaxByteCount:        255,
		ScheduleMaxCount:        20,
		ScheduleRunDayMaxCount:  24,
		EveryMinHours:           1,
		EveryMaxHours:           24,
		CatchUpDefault:          6 * time.Hour,
		CatchUpMin:              0,
		CatchUpMax:              24 * time.Hour,
		PauseLimitDefault:       24 * time.Hour,
		PauseLimitMin:           time.Hour,
		PauseLimitMax:           72 * time.Hour,
		ShareIdByteCount:        16,
		HostHashCharCount:       8,
		EditorProposalMaxCount:  3,
		ReviewTtl:               30 * time.Minute,
		StatusStaleAfter:        15 * time.Minute,
	}
}
