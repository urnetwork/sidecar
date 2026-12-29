//go:build !ios_extension && !sidecar_http

// The bounds of an evaluation in the agents' enclave (DESIGN-COMPUTE §41.19).
package sidecar

import (
	"crypto/sha256"
	"time"
)

// What one evaluation may read, run and spend beside the approval's own budget.
type ProgramTemplateEvalSettings struct {
	// Merged pull requests that become tasks. What the person names comes beside them.
	TaskMaxCount int
	// How far back from the default branch's tip merged pull requests are read. Zero reads all the history settings allow.
	HistoryMaxAge time.Duration `settings:"zero"`
	// Rules and skills measured by one program, in their paths' order.
	RuleMaxCount int
	// Characters of a pull request's description as a task, and the least that says what to do.
	TaskMaxCharCount int
	TaskMinCharCount int
	// Runs at work at once, each in a room of its own.
	ParallelCount int
	// How long one proof of the run's approval, runner and enrollment holds for the steps inside the enclave's rooms.
	// What is kept or proposed is proved again whatever its age. Zero proves every step.
	ProofMaxAge time.Duration `settings:"zero"`
	// The longest one agent works, and its turns.
	RunTimeout      time.Duration
	RunTurnMaxCount int
	// The longest one command of a draft works, which is run once before the draft is measured.
	DraftCommandTimeout time.Duration
	// How often one agent is started where the store that keeps its run is behind, or where the batch's other agents wrote
	// over what its start was reading. Each start waits as long as a claim on the run may take, and nothing of a model or a
	// room is used before it.
	RunStartMaxCount int
	// What one run is expected to read and write, for its price before it starts. A run is stopped at that price and the
	// worst case of one more call.
	RunInputTokenCount  int64
	RunOutputTokenCount int64
	// The power of a model on the person's own device, the tokens it reads and writes in a second, and the price of its
	// electricity. An arm's cost there comes from its tokens, which other work on the device doesn't change.
	LocalWatts                 int64
	LocalInputTokensPerSecond  int64
	LocalOutputTokensPerSecond int64
	KwhNanoUsd                 int64
	// The longest a whole evaluation takes where its schedule has no window of its own.
	Timeout time.Duration
	// The first user id of the rooms in the agents' container, which no account there has. Zero opens no room.
	RoomUserId int
	// What of the checkout's home a room gets no copy of, by its path there: what the suites built of the merged commits,
	// whose changes the agents are measured on.
	RoomHomeLeftOut []string
	// Practice tasks drafted beside those a skill lacks, since some fall at a gate (§60.5). Zero drafts what it lacks alone.
	PracticeSpareTaskCount int `settings:"zero"`
	// One practice task: the files it starts from, and as many in its wrong result and in its solution, and the bytes and
	// lines of its own file, which a person reads before they merge it.
	PracticeFileMaxCount     int
	PracticeTaskMaxByteCount int
	PracticeTaskMaxLineCount int
	// Bytes of one stored report, and of the reports a pull request's description quotes.
	ReportMaxByteCount int
	QuoteMaxByteCount  int
}

// The defaults: a year of history, eight agents at once for 20 minutes and 60 turns each, and half a day for all.
func DefaultProgramTemplateEvalSettings() *ProgramTemplateEvalSettings {
	return &ProgramTemplateEvalSettings{
		TaskMaxCount:               40,
		HistoryMaxAge:              365 * 24 * time.Hour,
		RuleMaxCount:               24,
		TaskMaxCharCount:           8000,
		TaskMinCharCount:           20,
		ParallelCount:              8,
		ProofMaxAge:                10 * time.Second,
		RunTimeout:                 20 * time.Minute,
		RunTurnMaxCount:            60,
		DraftCommandTimeout:        5 * time.Minute,
		RunStartMaxCount:           6,
		RunInputTokenCount:         300_000,
		RunOutputTokenCount:        10_000,
		LocalWatts:                 60,
		LocalInputTokensPerSecond:  500,
		LocalOutputTokensPerSecond: 30,
		KwhNanoUsd:                 170_000_000,
		Timeout:                    12 * time.Hour,
		RoomUserId:                 52_000,
		RoomHomeLeftOut:            []string{".cache/go-build", ".gradle/caches/build-cache-1", ".cache/sccache", ".cache/ccache"},
		PracticeSpareTaskCount:     3,
		PracticeFileMaxCount:       20,
		PracticeTaskMaxByteCount:   64 * 1024,
		PracticeTaskMaxLineCount:   400,
		ReportMaxByteCount:         4 * 1024 * 1024,
		QuoteMaxByteCount:          40_000,
	}
}

// The evaluation's bounds, the defaults where the owner set none.
func (self *ProgramSettings) templateEval() *ProgramTemplateEvalSettings {
	if self.TemplateEval == nil {
		return DefaultProgramTemplateEvalSettings()
	}
	return self.TemplateEval
}

// The digest reports of the same bounds share. Two reports with different ones are not compared with each other.
func templateEvalSettingsSha256(settings []byte) ProgramSha256 {
	return sha256.Sum256(settings)
}
