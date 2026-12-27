//go:build !ios_extension && !sidecar_http

package tuning

import (
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// One set of settings on trial: an effort, and the switches that lie over the release's.
type Arm struct {
	Effort   sidecar.InferEffort          `json:"effort"`
	Settings sidecar.HarnessTunedSettings `json:"settings"`
}

// A run's place in a tuning. A run of the same place is never played twice.
type Key struct {
	Arm   Arm    `json:"arm"`
	Task  string `json:"task"`
	Round int    `json:"round"`
}

// One judged run.
type Run struct {
	Key
	Passed bool `json:"passed"`
	// What the checker said, empty where the run hit a limit first.
	Check bench.Check             `json:"check,omitempty"`
	End   sidecar.HarnessTrialEnd `json:"end"`
	Turns int                     `json:"turns"`
	// Milliseconds.
	ElapsedMs int64                     `json:"elapsed_ms"`
	Usage     sidecar.HarnessTrialUsage `json:"usage"`
	// What it counts as in the comparison, in the subject's counting.
	Cost uint64 `json:"cost"`
}

// The credit for a solved task: the same for each, since only the two sides' ratio counts. The time is far below what
// a run takes, so a faster run is always worth more.
const (
	solvedNanoUsd = 1_000_000_000
	solvedTime    = time.Second
)

// The run as the comparison counts it.
func (self *Run) paired() paired.Run {
	run := paired.Run{Passed: self.Passed, Capped: self.End != sidecar.HarnessTrialDone, SpentNanoUsd: self.Cost, Elapsed: time.Duration(self.ElapsedMs) * time.Millisecond}
	if self.Passed {
		run.UsefulNanoUsd, run.UsefulTime = solvedNanoUsd, solvedTime
	}
	return run
}

// Judges what a trial left. Only a run that ended by itself can pass.
func judge(subject *Subject, key Key, task *bench.Task, result *sidecar.HarnessTrialResult) *Run {
	run := &Run{Key: key, End: result.End, Turns: result.Turns, ElapsedMs: max(result.Elapsed.Milliseconds(), 1), Usage: result.Usage,
		Cost: subject.cost(&result.Usage, result.Elapsed)}
	if result.End == sidecar.HarnessTrialDone {
		run.Check = task.Check(result.Files)
		run.Passed = run.Check == bench.CheckPassed
	}
	return run
}

// The arm's switches in words of the code, for a list: the effort, then each switch turned.
func (self Arm) String() string {
	parts := []string{string(self.Effort)}
	for _, name := range self.Settings.Fields() {
		on, _ := (sidecar.HarnessTunedSettings{}).With(name, true)
		sign := "-"
		if self.Settings.Join(on) == self.Settings {
			sign = "+"
		}
		parts = append(parts, sign+name)
	}
	return strings.Join(parts, " ")
}

// The order runs are listed in.
func compareKeys(a Key, b Key) int {
	return slices.Compare([]string{a.Arm.String(), a.Task}, []string{b.Arm.String(), b.Task})*2 + min(max(a.Round-b.Round, -1), 1)
}
