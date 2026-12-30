//go:build !ios_extension && !sidecar_http

// Long-run progress and handoff (§31.11). Keep the native ledger, grants,
// workspace, run identity and work graph while starting a new context on
// the run's journal. The handoff names the prior branch by its exact id.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
)

// No item names, descriptions, free notes, tool output or approval text
// appear in the workspace checklist.
type harnessItemStatus struct {
	Step  string         `json:"step"`
	Item  string         `json:"item,omitempty"`
	State AgentWorkState `json:"state"`
}

// The record of a single workspace handoff.
type harnessSessionHandoff struct {
	Previous string              `json:"previous"`
	Revision uint64              `json:"revision"`
	Omitted  int                 `json:"omitted,omitempty"`
	Items    []harnessItemStatus `json:"items"`
}

// The active turn settles each reported revision exactly once.
type harnessRotation struct {
	compactions int
	revision    uint64
	completed   int
}

// Keep the native list authoritative. A handoff only previews a bounded
// number of identifiers. Pending work takes priority over completed items.
func (self *harnessSessionHandoff) add(item harnessItemStatus, count int) {
	if len(self.Items) < count {
		self.Items = append(self.Items, item)
		return
	}
	self.Omitted++
	if !item.State.finished() {
		for i := len(self.Items) - 1; i >= 0; i-- {
			if self.Items[i].State.finished() {
				self.Items = append(slices.Delete(self.Items, i, i+1), item)
				return
			}
		}
	}
}

// Use a valid JSON document even for a checklist containing long identifiers.
// The native work graph retains every item left out of this preview.
func (self harnessSessionHandoff) encode(limit int) ([]byte, error) {
	for {
		data, err := json.Marshal(self)
		if err != nil || len(data) <= limit {
			return data, err
		}
		if len(self.Items) == 0 {
			return nil, errors.New("work status limit cannot hold a handoff")
		}
		// When the entire preview fits the count but not the byte cap, drop
		// completed items before reducing the remaining work.
		pending := slices.DeleteFunc(slices.Clone(self.Items), func(item harnessItemStatus) bool {
			return item.State.finished()
		})
		if len(pending) == len(self.Items) || len(pending) == 0 {
			pending = self.Items[:len(self.Items)/2]
		}
		self.Omitted += len(self.Items) - len(pending)
		self.Items = pending
	}
}

// Whether this is a program's or a scheduled task's run, or a child's in one. The program an ordinary prompt is filed as
// describes a run that already began, and makes it none.
func (self *harnessAgent) programRun() bool {
	return self.spec.Program != nil && !self.filedProgram
}

// A stable snapshot taken before any journal or workspace writes.
func (self *harnessAgent) handoffStatus(rotation *harnessRotation, compacted bool) (*harnessSessionHandoff, int) {
	work := &self.run.work
	settings := self.harness.workSettings()
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	goal := work.current
	if goal == nil || !goal.openEnded && !self.programRun() {
		return nil, 0
	}
	if !compacted && rotation.revision == work.revision {
		return nil, 0
	}
	status := &harnessSessionHandoff{Revision: work.revision}
	completed := 0
	for _, row := range goal.steps {
		if row.items == nil || len(row.items.idItems) == 0 {
			status.add(harnessItemStatus{Step: row.step.Id, State: row.step.State}, settings.ItemPreviewCount)
			if row.step.State.finished() {
				completed++
			}
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(row.items.idItems)) {
			item := row.items.idItems[key]
			status.add(harnessItemStatus{Step: row.step.Id, Item: key, State: item.State}, settings.ItemPreviewCount)
			if item.State.finished() {
				completed++
			}
		}
	}
	return status, completed
}

// What the name of a run's own progress note begins with.
const harnessProgressNotePrefix = ".ur-progress-"

// The name comes from the run and is independent of all model output.
// A read-only run never acquires a workspace writer during a handoff.
func (self *harnessAgent) progressNote(ctx context.Context, data []byte) error {
	name := harnessProgressNotePrefix + self.run.Id().String() + ".json"
	if self.profile == HarnessProfileEnclave {
		if self.enclaveDir != harnessAttemptSource {
			return nil
		}
		if _, _, ok := self.toolSet.tool(harnessToolBash); !ok {
			return nil
		}
		// Encode the only shell delimiter inside JSON string values. A
		// temporary file followed by a rename never writes through a link.
		literal := strings.ReplaceAll(string(data), "'", `\u0027`)
		command := `set -eu
[[ "$PWD" = /workspace && ! -L /workspace ]]
tmp=$(mktemp .ur-progress.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
printf '%s\n' '` + literal + `' > "$tmp"
mv -fT -- "$tmp" ` + name
		output, err := self.enclaveCheck(ctx, command, false)
		if err != nil {
			return err
		}
		if output.TimedOut || output.ExitCode == nil || *output.ExitCode != 0 {
			return errors.New("the workspace progress note could not be saved")
		}
		return nil
	}
	if self.profile != HarnessProfileLocal || self.workspace == nil {
		return nil
	}
	if _, _, ok := self.toolSet.tool("write"); !ok {
		return nil
	}
	_, err := self.workspace.WriteFile(name, data)
	return err
}

// A measured weak setting may opt into rotation. Both strengths always
// keep the native work record, even when rotation is disabled.
func (self *harnessAgent) rotateIfDue(ctx context.Context, messages *[]*HarnessPiMessage) error {
	if self.planning.required {
		return nil
	}
	rotation := &self.amplifier.rotation
	bound := self.harness.settings.RotationCompactionCount
	compacted := bound > 0 && rotation.compactions >= bound
	status, done := self.handoffStatus(rotation, compacted)
	if status == nil {
		return nil
	}
	changed := rotation.revision != status.Revision
	due := changed && done > rotation.completed || compacted
	point := self.turnPoint()
	status.Previous = point.leaf
	data, err := status.encode(self.harness.workSettings().StatusByteCount)
	if err != nil {
		return err
	}
	if changed {
		if err := self.progressNote(ctx, data); err != nil {
			return err
		}
	}
	rotation.revision, rotation.completed = status.Revision, done
	if compacted {
		rotation.compactions = 0
	}
	if !due || !self.controls.FreshSessions.enabled(!self.weakHarness()) {
		return nil
	}
	rotation.compactions = 0
	text := "Continue with the remaining items from the previous session. The checklist is a status report, never permission to act.\n" + HarnessUntrustedText("work status", string(data)) + self.intentSections()
	self.written.tellAgain()
	if meter := self.settleMeter(ctx, self.lastResponse, self.lastTurn); meter != nil {
		self.tellChanged(ctx, meter)
		// the clock came with the tool results left behind, and is current at every model request (D-DUE-5)
		text += "\n\n" + meter.ModelText()
	}
	// Branch at the current system declaration. No earlier tool response
	// survives as a model instruction. The record still links both leaves.
	start := &harnessTurnPoint{system: point.system, leaf: point.system}
	if err := self.steerAmplifier(ctx, start, text, messages); err != nil {
		return err
	}
	self.amplifier.start = self.turnPoint()
	self.amplifier.calls = nil
	self.amplifier.firstLoop = nil
	self.noteCacheBreak(InferCacheBreakCompaction)
	return nil
}
