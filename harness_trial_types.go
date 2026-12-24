//go:build !ios_extension && !sidecar_http

// What a trial of the Harness takes and gives (harness_trial.go). Every build has these: an app shows a tuning that a
// computer runs, and can't run one itself.

package sidecar

import (
	"context"
	"time"
)

// How a trial ended.
type HarnessTrialEnd string

const (
	// The model said it was done.
	HarnessTrialDone HarnessTrialEnd = "done"
	// Its turns or its time ran out, or the loop stopped it for repeating itself. A failed task.
	HarnessTrialTurns HarnessTrialEnd = "turns"
	HarnessTrialTime  HarnessTrialEnd = "time"
	HarnessTrialLoop  HarnessTrialEnd = "loop"
	// No model answered: Failure says why. The task wasn't judged, and is no failure of the settings.
	HarnessTrialModel HarnessTrialEnd = "model"
	// Admit refused the next call.
	HarnessTrialLimit HarnessTrialEnd = "limit"
	// The caller's context ended.
	HarnessTrialStopped HarnessTrialEnd = "stopped"
)

// What a trial runs on.
type HarnessTrialArgs struct {
	// The model's full name, its effort included, so nothing the person set can move it.
	Model string
	// Over the release's settings; the zero value measures the release's own.
	Settings HarnessTunedSettings
	Prompt   string
	// The folder at the start, by slash-separated relative name.
	Files map[string][]byte
	// An existing directory the throwaway folder is made in.
	Parent string
	// The most the folder may hold.
	ByteCount    int64
	MaxTurnCount int
	Timeout      time.Duration
	// Asked before each call with the most it can cost in nano-USD, 0 where nothing is charged. It may wait, and the
	// wait is no part of the trial's time. An error refuses the call and ends the trial. settle takes what the call
	// used once it is over, nil where no usage came, and is called once.
	Admit func(ctx context.Context, worstNanoUsd uint64) (settle func(usage *InferUsage), err error)
}

// What a trial used, over all its calls.
type HarnessTrialUsage struct {
	Calls            int    `json:"calls"`
	InputTokens      uint64 `json:"input"`
	CachedTokens     uint64 `json:"cached"`
	CacheWriteTokens uint64 `json:"cache_write"`
	OutputTokens     uint64 `json:"output"`
	ChargeNanoUsd    uint64 `json:"charge_nano_usd"`
	// Calls that ended without a usage, whose real cost isn't known.
	UnknownCalls int `json:"unknown_calls,omitempty"`
}

// Adds one call's usage.
func (self *HarnessTrialUsage) add(usage *InferUsage) {
	self.Calls++
	if usage == nil {
		self.UnknownCalls++
		return
	}
	self.InputTokens += usage.InputTokens
	self.CachedTokens += usage.CachedTokens
	self.CacheWriteTokens += usage.CacheWriteTokens
	self.OutputTokens += usage.OutputTokens
	self.ChargeNanoUsd += usage.ChargeNanoUsd
}

// What a trial came to.
type HarnessTrialResult struct {
	End HarnessTrialEnd
	// The folder as the run left it. An entry that is no regular file has nil bytes.
	Files   map[string][]byte
	Turns   int
	Elapsed time.Duration
	Usage   HarnessTrialUsage
	// Why no model answered, for HarnessTrialModel.
	Failure *InferError
	// The last call failed and may have been paid (InferError.MaybeCharged), so only the person has it made again.
	Lost bool
}
