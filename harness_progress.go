//go:build !ios_extension && !sidecar_http

// The per-prompt backstops and the limits on the turn's meter (§42.11). A prompt's turn worker alone
// updates progress, in journal order even for concurrent tools. Provider call ids and meter text never
// count as new work.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

const (
	// The model did not produce a new file change, result or check within the measured limit.
	HarnessStopNoProgress = "no_progress"
	// The strong model reached the cost stop selected on the bench.
	HarnessStopCost = "cost_stop"
)

// What the calls of a prompt came to, for the turns that bring nothing. Progress is a change by the session's own record of
// what it changed (harness_outcome_written.go), of a file of the workspace too, or an answer that the prompt hasn't had. A
// refusal, a failure, a question that nobody answered and the Harness's own notice of repeated calls are none, and don't set
// the count back.
//
// Only result digests are retained. A person's choice to continue removes the optional cost stop for
// this prompt. The device and broker budgets and the turn cap are unchanged.
type harnessProgress struct {
	seen    map[[sha256.Size]byte]bool
	stalled int
	// What the turn's results so far came to: an answer that is new, a change, and a call with an answer that is new
	// together, since the same change again is no work.
	news, changed, fresh bool
	// The record's changes that were counted already.
	changes   uint64
	continued bool
	// What the calls of the turns that stalled came to, in the order of the first of each.
	idle []harnessIdleCalls
}

// Calls to one tool that brought nothing, for one reason.
type harnessIdleCalls struct {
	kind   string
	tool   string
	digest [sha256.Size]byte
	count  int
}

// Why a call brought nothing, as the status line's counters keep it.
const (
	harnessStallRefused    = "refused"
	harnessStallFailed     = "failed"
	harnessStallUnanswered = "unanswered"
	harnessStallSame       = "same"
)

// The tools that change something and may answer it in the same words each time, so a call with other arguments is work.
// What a script changed is in the record.
var harnessSilentChanges = map[string]bool{
	"write": true, "edit": true, "apply_patch": true, HarnessToolEvsWrite: true, HarnessToolEvsDelete: true,
	HarnessToolGit: true, HarnessToolJj: true, HarnessToolFolderWrite: true, HarnessToolFolderDelete: true,
}

// The count of a new prompt, held against the changes that the record has already.
func newHarnessProgress(changes uint64) harnessProgress {
	return harnessProgress{changes: changes}
}

func (self *harnessAgent) newProgress() harnessProgress {
	changes, _ := self.written.changes()
	return newHarnessProgress(changes)
}

// The tool's name, a script's command by its own.
func (self *harnessCallResult) toolName() string {
	return cmp.Or(self.commandTool, self.toolCall.Name)
}

// What a command or a script answered, false for another tool's result.
func (self *harnessCallResult) shellResult() (*harnessShellResult, bool) {
	if self.toolCall.Name != HarnessToolUrBash && self.toolCall.Name != harnessToolBash || len(self.details) == 0 {
		return nil, false
	}
	shell := &harnessShellResult{}
	return shell, json.Unmarshal(self.details, shell) == nil
}

// Why the result can't be an answer that the run hasn't had, empty for one that can.
func (self *harnessCallResult) stall() string {
	switch {
	case self.refused != "":
		return harnessStallRefused
	case self.isError:
		return harnessStallFailed
	}
	// a search that found nothing and is told what is near got an answer
	if shell, ok := self.shellResult(); ok && (shell.ExitCode != 0 || shell.TimedOut) && strings.TrimSpace(shell.Stdout+shell.Near) == "" {
		return harnessStallFailed
	}
	if self.toolCall.Name == HarnessToolAskPerson {
		answer := &HarnessQuestionResolution{}
		if json.Unmarshal(self.details, answer) == nil && (answer.Source == HarnessQuestionUnattended || answer.Source == HarnessQuestionTimeout) {
			return harnessStallUnanswered
		}
	}
	return ""
}

// Whether the call changed something that no record names and its answer may not say: a tool of that kind, or a command that
// passed without a word.
func (self *harnessCallResult) changesInSilence() bool {
	if self.readResult || self.isReceipt {
		return false
	}
	if harnessSilentChanges[self.toolName()] {
		return true
	}
	shell, ok := self.shellResult()
	return ok && self.toolCall.Name == harnessToolBash && shell.ExitCode == 0 && !shell.TimedOut && shell.Stdout+shell.Stderr == ""
}

// Capture every result, including one earlier in a batch than the meter. changes is how many changes the session's record
// has now.
func (self *harnessProgress) observe(result *harnessCallResult, changes uint64, history int) {
	if self.changes != changes {
		self.changes = changes
		self.changed = true
	}
	name := result.toolName()
	answer := harnessResultDigest(name, result.text)
	if !self.sees(harnessResultDigest(name, result.text, string(result.toolCall.Arguments)), history) {
		self.fresh = true
	}
	kind := result.stall()
	if kind == "" {
		self.changed = self.changed || result.changesInSilence()
		if !self.sees(answer, history) {
			self.news = true
			return
		}
		kind = harnessStallSame
	}
	if kind == harnessStallUnanswered {
		answer = [sha256.Size]byte{}
	}
	at := slices.IndexFunc(self.idle, func(calls harnessIdleCalls) bool {
		return calls.kind == kind && calls.tool == name && calls.digest == answer
	})
	if at < 0 {
		if history <= len(self.idle) {
			return
		}
		at = len(self.idle)
		self.idle = append(self.idle, harnessIdleCalls{kind: kind, tool: name, digest: answer})
	}
	self.idle[at].count += 1
}

// The digest of parts that can't be taken for others that join to the same text.
func harnessResultDigest(parts ...string) (digest [sha256.Size]byte) {
	hash := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(hash, "%d:%s", len(part), part)
	}
	hash.Sum(digest[:0])
	return digest
}

// Whether the prompt had digest before, which it has from now on.
func (self *harnessProgress) sees(digest [sha256.Size]byte, history int) bool {
	if self.seen[digest] {
		return true
	}
	if self.seen == nil || history <= len(self.seen) {
		self.seen = map[[sha256.Size]byte]bool{}
	}
	self.seen[digest] = true
	return false
}

// Settle exactly once at the last tool in a turn. A pause in the middle of a batch keeps what came before it.
func (self *harnessProgress) settle() {
	if self.news || self.changed && self.fresh {
		self.stalled, self.idle = 0, nil
	} else {
		self.stalled++
	}
	self.news, self.changed, self.fresh = false, false, false
}

// The person or the mentor sent the run on, so its count starts again.
func (self *harnessProgress) goOn() {
	self.stalled, self.idle = 0, nil
}

// What most of the calls came to in the turns that stalled, nil where none of it came twice.
func (self *harnessProgress) stallCause() *harnessIdleCalls {
	var most *harnessIdleCalls
	for i := range self.idle {
		if calls := &self.idle[i]; 1 < calls.count && (most == nil || most.count < calls.count) {
			most = calls
		}
	}
	return most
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
		self.progress.goOn()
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
