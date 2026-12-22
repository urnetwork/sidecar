//go:build !ios_extension && !sidecar_http

// Limits for work reported by native Harness agents (DESIGN-UI, Q-UI-85, Q-UI-93 and Q-UI-106).

package sidecar

import "time"

// Bounds for validating reported work and projecting it for Harness views.
type AgentWorkSettings struct {
	TitleCharCount int
	NoteCharCount  int
	IdCharCount    int
	StepCount      int
	// The most cores one step may say it keeps busy.
	StepWidth             int
	ItemUpdateCount       int
	StepItemCount         int
	ToolArgumentByteCount int

	// The intent note's bounds (DESIGN-COMPUTE §33.6): ask and done, in characters.
	IntentTextCharCount int
	// Each question or request in the prompt, up to ten of 200 characters (§36.6).
	IntentAskCount     int
	IntentAskCharCount int
	// A goal that carries intent fields, in characters, even where TitleCharCount allows a plain goal more.
	IntentGoalCharCount int
	// Each also entry, and each unclear issue with its default or question together, in characters.
	IntentItemCharCount int
	// How many also entries one plan may carry.
	IntentAlsoCount int
	// Ranked, private first-pass and later items (§35.6).
	FirstPassCount int
	LaterCount     int
	// How many unclear entries one plan may carry.
	IntentUnclearCount int

	FinishedStepWindow   time.Duration
	StatusByteCount      int
	ItemPreviewCount     int
	ItemPageCount        int
	EarlierGoalPageCount int
}

// The reporting limits and the bounds for views of a run's work.
func DefaultAgentWorkSettings() *AgentWorkSettings {
	return &AgentWorkSettings{
		TitleCharCount:        120,
		NoteCharCount:         200,
		IdCharCount:           120,
		StepCount:             100,
		StepWidth:             4096,
		ItemUpdateCount:       500,
		StepItemCount:         10000,
		ToolArgumentByteCount: 4 * 1024 * 1024,
		IntentTextCharCount:   300,
		IntentAskCount:        10,
		IntentAskCharCount:    200,
		IntentGoalCharCount:   120,
		IntentItemCharCount:   120,
		IntentAlsoCount:       5, FirstPassCount: 10, LaterCount: 20,
		IntentUnclearCount:   3,
		FinishedStepWindow:   24 * time.Hour,
		StatusByteCount:      32 * 1024,
		ItemPreviewCount:     20,
		ItemPageCount:        100,
		EarlierGoalPageCount: 20,
	}
}
