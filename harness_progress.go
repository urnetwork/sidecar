//go:build !ios_extension && !sidecar_http

// The per-prompt backstops and the limits on the turn's meter (§42.11). A prompt's turn worker alone
// updates progress, in journal order even for concurrent tools. Provider call ids and meter text never
// count as new work.

package sidecar

import (
	"context"
	"crypto/sha256"
	"math"
)

const (
	// The model did not produce a new file change, result or check within the measured limit.
	HarnessStopNoProgress = "no_progress"
	// The strong model reached the cost stop selected on the bench.
	HarnessStopCost = "cost_stop"
)

// Only result digests are retained. A person's choice to continue removes the optional cost stop for
// this prompt. The device and broker budgets and the turn cap are unchanged.
type harnessProgress struct {
	seen      map[[sha256.Size]byte]bool
	stalled   int
	changed   bool
	continued bool
}

// Capture every result, including one earlier in a batch than the meter. A changed file may have the
// same status text as another write of the same length. Include its arguments in the digest.
func (self *harnessProgress) observe(result *harnessCallResult, history int) {
	if result.isError {
		return
	}
	name := result.toolCall.Name
	if result.commandTool != "" {
		name = result.commandTool
	}
	hash := sha256.New()
	hash.Write([]byte(name))
	hash.Write([]byte{0})
	hash.Write([]byte(result.text))
	switch name {
	case "write", "edit", "apply_patch", "evs_write":
		hash.Write([]byte{0})
		hash.Write(result.toolCall.Arguments)
	}
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	if self.seen[digest] {
		return
	}
	self.changed = true
	if self.seen == nil || len(self.seen) >= history {
		self.seen = map[[sha256.Size]byte]bool{}
	}
	self.seen[digest] = true
}

// Settle exactly once at the last tool in a turn. A pause in the middle of a batch keeps the flag.
func (self *harnessProgress) settle() {
	if self.changed {
		self.stalled = 0
	} else {
		self.stalled++
	}
	self.changed = false
}

// Never shorten a weak run below the weak backstop, even if an earlier release's signed threshold
// was measured before the model changed strength.
func (self *harnessAgent) noProgressLimit() int {
	settings := self.harness.settings
	measured := int(min(self.controls.NoProgressTurns, int64(math.MaxInt)))
	if self.weakHarness() {
		return max(settings.WeakNoProgressTurnCount, measured)
	}
	if measured > 0 {
		return measured
	}
	return settings.NoProgressTurnCount
}

// The optional measured cost stop applies only to priced turns in a strong harness.
func (self *harnessAgent) costStop(billing string) uint64 {
	if billing != harnessMeterCompute || self.weakHarness() || self.progress.continued {
		return 0
	}
	return self.controls.CostStopNanoUsd
}

// Consult the exact limits journaled with the final tool result before starting another turn.
func (self *harnessAgent) checkProgress(ctx context.Context, reviews *harnessStepReviews, meter *HarnessTurnMeter) *harnessRunEnd {
	if meter == nil {
		return nil
	}
	var reason, explanation string
	switch {
	case meter.CostLimitNanoUsd > 0 && meter.CostLimitNanoUsd <= meter.RunNanoUsd:
		reason, explanation = HarnessStopCost, "The run reached its measured cost stop."
	case meter.StallLimit > 0 && meter.StallLimit <= meter.Stalled:
		reason, explanation = HarnessStopNoProgress, "The run reached its limit of turns without progress."
	default:
		return nil
	}
	// the question names the stop's own reason, as guardStop's does: no engine failed
	retry, end := self.failureChoice(ctx, &InferError{Code: InferErrorCode(reason), Model: self.currentModel(), Message: explanation})
	if retry {
		self.progress.stalled = 0
		if reason == HarnessStopCost {
			self.progress.continued = true
		} else {
			reviews.consult(self, explanation+" Suggest a different approach.")
		}
		return nil
	}
	if end != nil && end.aborted {
		return end
	}
	return &harnessRunEnd{stopReason: reason, errorMessage: explanation}
}
