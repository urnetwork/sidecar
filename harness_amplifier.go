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
	readback      harnessReadback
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
	// The files a write or an edit was refused for, since they would not have parsed, until a write of theirs lands. The
	// first pass still lacks them in a follow-up or after a wake, so only a new request (resetDelivery) forgets them.
	unparsed map[string]bool
	// By such a file, the digest of the one that stood there when its last change was refused, none where there was none.
	unparsedOver  map[string]string
	rubricSources map[string]string
	commands      map[[sha256.Size]byte]bool
	checks        harnessOutcome
	pages         map[string]string
	repeats       harnessRepeats
	pageBytes     int
}

// A new prompt starts a fresh check, even when it was queued as a follow-up. What the run finished before it starts no
// fresh session, which would leave the prompt itself behind.
func (self *harnessAgent) startAmplifier() {
	rotation := harnessRotation{revision: self.amplifier.rotation.revision}
	if status, completed := self.handoffStatus(&rotation, true); status != nil {
		rotation.completed = completed
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.lastCheck = harnessOutcome{}
	}()
	self.amplifier = harnessAmplifier{start: self.turnPoint(), rotation: rotation, attempts: 1, files: map[string]bool{},
		unparsed: self.amplifier.unparsed, unparsedOver: self.amplifier.unparsedOver, commands: map[[sha256.Size]byte]bool{}}
	if self.delivery.laterActive == 0 {
		// an item changes the first pass, and the end check after it answers for all of it
		self.delivery.firstInHand = false
	}
}

// Journals a trusted steer on the active path, or on a branch at point. Do not
// restore an obsolete system declaration across a policy or model change.
func (self *harnessAgent) steerAmplifier(ctx context.Context, point *harnessTurnPoint, text string, messages *[]*HarnessPiMessage) error {
	active := self.turnPoint()
	if point == nil || point.system != active.system {
		point = active
	}
	const kind = harnessGuardCustomType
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
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(kind, text, false, nil, entry.Timestamp().UnixMilli()).journaledAs(entry, false), messages)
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
	// the question names the stop's own reason: no engine failed
	retry, end := self.failureChoice(ctx, &InferError{Code: InferErrorCode(reason), Model: self.currentModel(), Message: explanation})
	if retry {
		self.progress.goOn()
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
func (self *harnessAgent) checkLoop(ctx context.Context, reviews *harnessStepReviews, message *HarnessPiMessage, results []*HarnessPiMessage, messages *[]*HarnessPiMessage) *harnessRunEnd {
	guard := &self.amplifier
	settings := self.harness.settings
	calls := message.ToolCalls()
	if cycle := self.detectLoop(calls); len(cycle) > 0 {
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
				last := harnessEvidence(settings, result.Text())
				if result.entryUntrusted {
					text += "\n" + HarnessUntrustedText("last tool error", last)
				} else {
					// the Harness's own refusal, and a tool's own words, were read as such in the result too
					text += "\nThe last answer was: " + last
				}
				break
			}
		}
		reviews.consult(self, text)
		if err := self.steerAmplifier(ctx, point, "[sidecar] "+text, messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	}
	return nil
}

// Bound model-facing diagnostics and never cut a multi-byte character in half.
func harnessEvidence(settings *HarnessSettings, text string) string {
	return strings.ToValidUTF8(text[:min(len(text), max(0, settings.CheckEvidenceByteCount))], "")
}
