//go:build !ios_extension && !sidecar_http

// Prompt-local guardrails (§31.5). Only the turn loop mutates the history, including
// across a foreground pause. A reset branches the journal without undoing effects,
// spending, approvals or taint. Tool call ids are never evidence of progress.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// A point on the active journal path before any of a turn's calls or results.
type harnessTurnPoint struct {
	leaf   string
	system string
	nodes  []*harnessContextNode
}

// Snapshots the path, not the contents of the record.
func (self *harnessAgent) turnPoint() *harnessTurnPoint {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &harnessTurnPoint{leaf: self.leafNodeId, system: self.systemNodeId, nodes: slices.Clone(self.contextNodes)}
}

// One entry in a bounded sliding window. Sibling calls share their starting point.
type harnessRepeatedCall struct {
	name   string
	digest [sha256.Size]byte
	point  *harnessTurnPoint
}

// The state of one prompt, retained across foreground pauses.
type harnessAmplifier struct {
	rotation      harnessRotation
	parallel      []HarnessAttempt
	effort        InferEffort
	policy        InferAmplifiers
	start         *harnessTurnPoint
	turn          *harnessTurnPoint
	calls         []harnessRepeatedCall
	detections    int
	firstLoop     *harnessTurnPoint
	continuations int
	attempts      int
	repairing     bool
	fallback      bool
	files         map[string]bool
	commands      map[[sha256.Size]byte]bool
	checks        harnessOutcome
	pages         map[string]string
	pageBytes     int
	results       map[[sha256.Size]byte]bool
	stalled       int
}

// A new prompt starts a fresh check, even when it was queued as a follow-up.
func (self *harnessAgent) startAmplifier() {
	self.amplifier = harnessAmplifier{start: self.turnPoint(), attempts: 1, files: map[string]bool{}, commands: map[[sha256.Size]byte]bool{}, results: map[[sha256.Size]byte]bool{}}
}

// Journals a trusted steer on the active path, or on a branch at point. Do not
// restore an obsolete system declaration across a policy or model change.
func (self *harnessAgent) steerAmplifier(ctx context.Context, point *harnessTurnPoint, text string, messages *[]*HarnessPiMessage) error {
	active := self.turnPoint()
	if point == nil || point.system != active.system {
		point = active
	}
	const kind = "ur-harness-guard"
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), point.leaf, self.harness.clock.Now(), kind, text, false)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return err
	}
	node := &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.leafNodeId = entry.Id()
		self.contextNodes = append(slices.Clone(point.nodes), node)
	}()
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(kind, text, false, nil, entry.Timestamp().UnixMilli()), messages)
	return nil
}

// Compare decoded objects so whitespace, ordering and call ids cannot hide a loop.
// Keep numbers as written to avoid rounding a large integer to a different argument.
func harnessCallDigest(call *HarnessPiToolCall) [sha256.Size]byte {
	data := call.Arguments
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) == nil {
		if encoded, err := json.Marshal(value); err == nil {
			data = encoded
		}
	}
	return sha256.Sum256(data)
}

// Records this turn in call order, then detects the shortest repeated suffix at
// each boundary. One response can advance at most one stage of the guard.
func (self *harnessAgent) detectLoop(calls []*HarnessPiToolCall) []harnessRepeatedCall {
	settings := self.harness.settings
	repeats := settings.LoopRepeatCount
	if !self.controls.Guards.enabled(!self.weakHarness()) {
		repeats = settings.WeakLoopRepeatCount
	}
	if repeats < 2 || settings.LoopCycleCount < 1 {
		return nil
	}
	guard := &self.amplifier
	for _, call := range calls {
		guard.calls = append(guard.calls, harnessRepeatedCall{name: call.Name, digest: harnessCallDigest(call), point: guard.turn})
		if len(guard.calls) > repeats*settings.LoopCycleCount {
			guard.calls = slices.Delete(guard.calls, 0, 1)
		}
		for width := 1; width <= len(guard.calls)/repeats; width++ {
			sequence := guard.calls[len(guard.calls)-width*repeats:]
			if slices.EqualFunc(sequence[width:], sequence[:len(sequence)-width], func(a, b harnessRepeatedCall) bool {
				return a.name == b.name && a.digest == b.digest
			}) {
				guard.calls = nil
				return sequence[:width]
			}
		}
	}
	return nil
}

// Offers the normal model failure choice. No attached person means no retry.
func (self *harnessAgent) guardStop(ctx context.Context, reason, explanation string) *harnessRunEnd {
	retry, end := self.failureChoice(ctx, &InferError{Code: InferErrorEngineFailed, Model: self.currentModel(), Message: explanation})
	if retry {
		self.amplifier.stalled = 0
		self.amplifier.calls = nil
		self.amplifier.firstLoop = nil
		self.amplifier.detections = 0
		return nil
	}
	if end != nil && end.aborted {
		return end
	}
	return &harnessRunEnd{stopReason: reason, errorMessage: explanation}
}

// Detect stuck work only after the results were journaled. A later identical
// response gets a new turn and still spends the usual budget.
func (self *harnessAgent) checkLoop(ctx context.Context, message *HarnessPiMessage, results []*HarnessPiMessage, messages *[]*HarnessPiMessage) *harnessRunEnd {
	guard := &self.amplifier
	settings := self.harness.settings
	calls := message.ToolCalls()
	guard.stalled++
	for _, result := range results {
		digest := sha256.Sum256([]byte(result.ToolName() + "\x00" + result.Text()))
		if !guard.results[digest] {
			guard.stalled = 0
			if len(guard.results) < settings.ProgressHistoryCount {
				guard.results[digest] = true
			}
		}
	}
	if cycle := self.detectLoop(calls); len(cycle) > 0 {
		guard.stalled = 0
		guard.detections++
		names := make([]string, len(cycle))
		for index, call := range cycle {
			names[index] = call.name
		}
		stage := "note"
		if !self.controls.Guards.enabled(!self.weakHarness()) || guard.detections >= 3 {
			stage = "stop"
		} else if guard.detections == 2 {
			stage = "reset"
		}
		self.emit(newHarnessEventOf(HarnessEventLoop, "stage", stage, "tools", names))
		text := fmt.Sprintf("Repeated calls to %s with the same arguments. The same call will get the same answer. Try another approach.", strings.Join(names, ", "))
		var point *harnessTurnPoint
		switch stage {
		case "stop":
			return self.guardStop(ctx, HarnessStopLoop, text)
		case "note":
			guard.firstLoop = cycle[0].point
		case "reset":
			point = guard.firstLoop
			guard.firstLoop = nil
			text = "Context restored before the loop. " + text
		}
		for _, result := range slices.Backward(results) {
			if result.IsError() {
				text += "\n" + HarnessUntrustedText("last tool error", harnessEvidence(settings, result.Text()))
				break
			}
		}
		text = self.stuckAdvice(ctx, text)
		if err := self.steerAmplifier(ctx, point, text, messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	}
	limit := self.noProgressLimit()
	if cost := self.controls.CostStopNanoUsd; !self.weakHarness() && cost > 0 {
		if spent := self.runCharge(); spent > cost {
			return self.guardStop(ctx, HarnessStopNoProgress, "The run passed its typical cost limit.")
		}
	}
	if 0 < limit && limit <= guard.stalled {
		return self.guardStop(ctx, HarnessStopNoProgress, "The run stopped making progress.")
	}
	return nil
}

// Bound model-facing diagnostics and never cut a multi-byte character in half.
func harnessEvidence(settings *HarnessSettings, text string) string {
	return strings.ToValidUTF8(text[:min(len(text), max(0, settings.CheckEvidenceByteCount))], "")
}

// The meter and the stop share the same limit, measured where available.
func (self *harnessAgent) noProgressLimit() int {
	if limit := self.controls.NoProgressTurns; limit > 0 {
		return int(min(limit, int64(^uint(0)>>1)))
	}
	if self.weakHarness() {
		return self.harness.settings.WeakNoProgressTurnCount
	}
	return self.harness.settings.NoProgressTurnCount
}
