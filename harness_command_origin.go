//go:build !ios_extension && !sidecar_http

// A terminal invocation (§15.1) is not a new agent or a new run. It reads the nearest bound run's
// identity and propagates each taint or mark to every bound run before any reply can leave.

package sidecar

import (
	"context"
	"slices"
)

// The terminal has an empty list only after a verified ancestry lookup found no harnesses.
type harnessCommandRuns struct {
	HarnessRunStore
	ids []Id
	// The runs above the caller in the daemon's other networks, an outer harness's: what reaches the command reaches them.
	beside []*harnessCommandRun
}

// A run in its own network's store.
type harnessCommandRun struct {
	store HarnessRunStore
	id    Id
}

// Every bound run, the nearest of this network's first.
func (self *harnessCommandRuns) bound() []*harnessCommandRun {
	bound := []*harnessCommandRun{}
	for _, id := range self.ids {
		bound = append(bound, &harnessCommandRun{store: self.HarnessRunStore, id: id})
	}
	return append(bound, self.beside...)
}

// Persist the reason for each bound run before returning an untrusted answer.
func (self *harnessCommandRuns) Taint(ctx context.Context, _ Id, reason RunTaintReason) error {
	for _, run := range self.bound() {
		if err := run.store.Taint(ctx, run.id, reason); err != nil {
			return err
		}
	}
	return nil
}

// Any bound run's taint governs the whole call.
func (self *harnessCommandRuns) Tainted(_ Id) bool {
	return slices.ContainsFunc(self.bound(), func(run *harnessCommandRun) bool { return run.store.Tainted(run.id) })
}

// Each reason once, in order of the nearest bound run first.
func (self *harnessCommandRuns) TaintReasons(_ Id) []RunTaintReason {
	var out []RunTaintReason
	for _, run := range self.bound() {
		for _, reason := range run.store.TaintReasons(run.id) {
			if !slices.Contains(out, reason) {
				out = append(out, reason)
			}
		}
	}
	return out
}

// Propagate a source's use restriction before any caller can consume its bytes.
func (self *harnessCommandRuns) Mark(ctx context.Context, _ Id, mark string) error {
	for _, run := range self.bound() {
		if err := run.store.Mark(ctx, run.id, mark); err != nil {
			return err
		}
	}
	return nil
}

// Take the union of the callers' restrictions, failing closed on a read error.
func (self *harnessCommandRuns) Marks(_ Id) ([]string, error) {
	var out []string
	for _, run := range self.bound() {
		marks, err := run.store.Marks(run.id)
		if err != nil {
			return nil, err
		}
		for _, mark := range marks {
			if !slices.Contains(out, mark) {
				out = append(out, mark)
			}
		}
	}
	return out, nil
}

// Only the terminal bridge constructs this overlay. An agent cannot request one in tool arguments.
func (self *HarnessRun) terminalCommand() bool {
	_, terminal := self.runs.(*harnessCommandRuns)
	return terminal
}

// Use a nil origin for a person's own terminal action. Never seal a fabricated zero run or agent id.
func (self *HarnessRun) commandOrigin() (*Id, *Id) {
	run, agent := self.runId, self.agentId
	if self.terminalCommand() {
		if run == (Id{}) {
			return nil, nil
		}
		if agent == (Id{}) {
			return &run, nil
		}
	}
	return &run, &agent
}

// Minimum single-byte edits to a built-in's ASCII spelling. Memory is bounded by the command name
// in the release table. Refusals print only that spelling and never the supplied words.
func harnessCommandDistance(input, name string) int {
	row := make([]int, len(name)+1)
	for i := range row {
		row[i] = i
	}
	for i := 0; i < len(input); i++ {
		previous := row[0]
		row[0] = i + 1
		for j := 0; j < len(name); j++ {
			cost := 0
			if input[i] != name[j] {
				cost = 1
			}
			previous, row[j+1] = row[j+1], min(row[j]+1, row[j+1]+1, previous+cost)
		}
	}
	return row[len(name)]
}
