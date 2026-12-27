//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package main

import (
	"time"

	"github.com/urnetwork/sidecar"
)

// What a check counts, how long it waits and how it estimates. The design's numbers (DESIGN-THIRD-PASS entry 3, §54.4)
// are the defaults.
type openingSettings struct {
	// The runs of one request on one pair: 3.
	RunCount int
	// The model's turns in one run: 10. The next one is refused, and the run ends there.
	TurnCount int
	// How many of each kind of request an area skill has in each half of a real check: 2 that need it and 1 near miss.
	NeedCount     int
	NearMissCount int
	// The goal on the judging half: opened in at least 0.8 of the runs that need the skill, and at most 0.2 of the near
	// misses.
	NeedGoal     float64
	NearMissGoal float64
	// The largest request, in characters, and the most files beside it with all their bytes.
	RequestCharCount int
	FileCount        int
	FileByteCount    int
	// The longest id.
	IdCharCount int

	// How long one run may take: 10 minutes. A run past it is ended and "not known".
	RunTimeout time.Duration
	// How long a harness has to end by itself once its run was stopped: 20 seconds, for the last lines of its record.
	StopTimeout time.Duration
	// How long the install and a version question may take: 5 minutes. The install waits for the disk after each file, which
	// is slow on a busy one.
	InstallTimeout time.Duration
	// How many runs are in flight at once: 3. Each may hold back the most its next call can cost, so more of them reach
	// the limit of money sooner.
	ParallelCount int
	// The most bytes of one request to a model and of one answer: 32 MiB, past any harness's.
	RequestByteCount int64
	// The most bytes of a harness's own output that a run's record keeps: 256 KiB, the end kept.
	OutputByteCount int

	// The estimate, before anything was measured. The bytes of a request that make one token: 3.0, low for English and
	// JSON on current models, so the estimate errs high.
	BytesPerToken float64
	// The turns of a run that opens its skill, and of one that doesn't: 3 and 6.
	OpenedTurnCount   int
	UnopenedTurnCount int
	// The tokens a model writes in one turn, thinking included, and those a tool's answer adds: 700 and 900.
	TurnOutputTokenCount int64
	TurnAnswerTokenCount int64
	// The highest estimate: every run takes all its turns, and each writes and reads this many times the above.
	HighFactor int64

	// The part of the answers of our tools that may be errors: half. A run with more of them is "not known", since the
	// tools' failure and not the skills' descriptions may be what its model went by.
	ToolErrorPart float64
	// After how many such runs a check stops, since each is paid for and says nothing: 3.
	BrokenRunCount int

	// How much of a skill's text must arrive.
	Opening *sidecar.SkillOpeningSettings
}

// The design's numbers.
func defaultOpeningSettings() *openingSettings {
	return &openingSettings{
		RunCount:             3,
		TurnCount:            10,
		NeedCount:            2,
		NearMissCount:        1,
		NeedGoal:             0.8,
		NearMissGoal:         0.2,
		RequestCharCount:     1000,
		FileCount:            8,
		FileByteCount:        16 * 1024,
		IdCharCount:          40,
		RunTimeout:           10 * time.Minute,
		StopTimeout:          20 * time.Second,
		InstallTimeout:       5 * time.Minute,
		ParallelCount:        3,
		RequestByteCount:     32 * 1024 * 1024,
		OutputByteCount:      256 * 1024,
		BytesPerToken:        3.0,
		OpenedTurnCount:      3,
		UnopenedTurnCount:    6,
		TurnOutputTokenCount: 700,
		TurnAnswerTokenCount: 900,
		HighFactor:           3,
		ToolErrorPart:        0.5,
		BrokenRunCount:       3,
		Opening:              sidecar.DefaultSkillOpeningSettings(),
	}
}
