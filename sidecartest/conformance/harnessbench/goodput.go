// Reconstruct the calls retained in a successful result without discounting failed attempts.
package harnessbench

import (
	"errors"
	"math"

	"github.com/urnetwork/sidecar"
)

// Each dependency in the bench record refers to an earlier
// recorded call whose output the current read or kept change actually used.
type RecordedCall struct {
	Id        string
	Depends   []string
	Usage     sidecar.PickerUsage
	Excess    sidecar.PickerClasses
	ToolMs    int64
	Mentor    bool
	Check     bool
	Consult   bool
	Question  bool
	Discarded bool
}

// The checker alone names surviving writes and answer calls.
type RecordedRun struct {
	Calls     []RecordedCall
	Kept      []string
	ElapsedMs int64
	Passed    bool
}

// Check every sum before a count can enter the signed results.
func addUsage(dest *sidecar.PickerUsage, delta sidecar.PickerUsage) bool {
	if !delta.Tokens.Valid() || delta.ActiveMs < 0 {
		return false
	}
	if dest.Tokens.Fresh > math.MaxInt64-delta.Tokens.Fresh ||
		dest.Tokens.Read > math.MaxInt64-delta.Tokens.Read ||
		dest.Tokens.Write > math.MaxInt64-delta.Tokens.Write ||
		dest.Tokens.Output > math.MaxInt64-delta.Tokens.Output ||
		dest.ActiveMs > math.MaxInt64-delta.ActiveMs {
		return false
	}
	dest.Tokens.Fresh += delta.Tokens.Fresh
	dest.Tokens.Read += delta.Tokens.Read
	dest.Tokens.Write += delta.Tokens.Write
	dest.Tokens.Output += delta.Tokens.Output
	dest.ActiveMs += delta.ActiveMs
	return true
}

// Follow derivations backward once. All calls are charged, including unused reads,
// failed attempts, loops, protocol and context past the worker's budget.
func (self RecordedRun) Attribute() (sidecar.PickerCounts, error) {
	counts := sidecar.PickerCounts{ElapsedMs: self.ElapsedMs, Passed: self.Passed}
	seen := map[string]bool{}
	for _, call := range self.Calls {
		for _, id := range call.Depends {
			if !seen[id] {
				return sidecar.PickerCounts{}, errors.New("missing or forward derivation dependency")
			}
		}
		usage := &counts.Worker
		if call.Mentor {
			usage = &counts.Mentor
		}
		if call.Id == "" || seen[call.Id] || !addUsage(usage, call.Usage) || call.ToolMs < 0 || !call.Excess.Valid() ||
			call.Excess.Fresh > call.Usage.Tokens.Fresh || call.Excess.Read > call.Usage.Tokens.Read ||
			call.Excess.Write > call.Usage.Tokens.Write || call.Excess.Output > call.Usage.Tokens.Output {
			return sidecar.PickerCounts{}, errors.New("invalid benchmark call")
		}
		seen[call.Id] = true
	}
	keep := map[string]bool{}
	for _, id := range self.Kept {
		if !seen[id] {
			return sidecar.PickerCounts{}, errors.New("missing retained call")
		}
		keep[id] = self.Passed
	}
	var credit sidecar.PickerUsage
	for i := len(self.Calls) - 1; i >= 0; i-- {
		call := self.Calls[i]
		if !keep[call.Id] || call.Discarded || call.Check || call.Consult || call.Question {
			continue
		}
		for _, id := range call.Depends {
			keep[id] = true
		}
		useful := call.Usage
		useful.Tokens.Fresh -= call.Excess.Fresh
		useful.Tokens.Read -= call.Excess.Read
		useful.Tokens.Write -= call.Excess.Write
		useful.Tokens.Output -= call.Excess.Output
		if !addUsage(&credit, useful) || counts.Useful.ToolMs > math.MaxInt64-call.ToolMs {
			return sidecar.PickerCounts{}, errors.New("benchmark credit overflow")
		}
		counts.Useful.Calls++
		counts.Useful.ToolMs += call.ToolMs
	}
	counts.Useful.Tokens = credit.Tokens
	counts.Useful.ActiveMs = credit.ActiveMs
	if !counts.Valid() || (self.Passed && counts.Useful.Calls == 0) {
		return sidecar.PickerCounts{}, errors.New("invalid counts or no derivation for a pass")
	}
	return counts, nil
}

// Compute both behavioral and release-weighted figures over all attempts in a cell.
func Goodput(rates sidecar.PickerRates, worker sidecar.PickerPrice, mentor sidecar.PickerPrice, runs []RecordedRun) (sidecar.PickerMetrics, error) {
	counts := make([]sidecar.PickerCounts, 0, len(runs))
	for _, run := range runs {
		count, err := run.Attribute()
		if err != nil {
			return sidecar.PickerMetrics{}, err
		}
		counts = append(counts, count)
	}
	return rates.Score(worker, mentor, counts)
}
