// Package paired compares two arms of runs on the same tasks (DESIGN-COMPUTE §42.9, §40.5). The bench decides a signed
// setting with it and a person's tuning decides theirs, so both read one rule. It knows no model, price or task.
package paired

import (
	"context"
	"errors"
	"math"
	"math/big"
	"math/rand/v2"
	"slices"
	"time"
)

// Runs whose numbers contradict each other, or can't be compared.
var ErrEvidence = errors.New("invalid cost, time or useful work in calibration evidence")

// One run as the comparison counts it. Useful work and useful time are credited only to a run that passed.
type Run struct {
	Passed bool
	// The run hit one of its limits.
	Capped        bool
	SpentNanoUsd  uint64
	UsefulNanoUsd uint64
	UsefulTime    time.Duration
	Elapsed       time.Duration
}

// The matched runs of one task: every round of both arms.
type Task struct {
	Off, On []Run
}

// Totals over runs. A failed run adds only to spend and time.
type Totals struct {
	Passed, Runs, Capped        int
	SpentNanoUsd, UsefulNanoUsd uint64
	Elapsed, UsefulTime         time.Duration
}

// Adds a run, refusing invented usefulness, contradictory caps, and totals that can't be represented.
func (self *Totals) Add(run Run) error {
	if run.UsefulTime < 0 || run.Elapsed <= 0 || !run.Passed && (run.UsefulNanoUsd != 0 || run.UsefulTime != 0) || run.Passed && run.Capped {
		return ErrEvidence
	}
	if math.MaxUint64-self.SpentNanoUsd < run.SpentNanoUsd || math.MaxUint64-self.UsefulNanoUsd < run.UsefulNanoUsd ||
		time.Duration(math.MaxInt64)-self.Elapsed < run.Elapsed || time.Duration(math.MaxInt64)-self.UsefulTime < run.UsefulTime {
		return errors.New("calibration totals overflow")
	}
	if run.Passed {
		self.Passed++
	}
	if run.Capped {
		self.Capped++
	}
	self.Runs++
	self.SpentNanoUsd += run.SpentNanoUsd
	self.UsefulNanoUsd += run.UsefulNanoUsd
	self.Elapsed += run.Elapsed
	self.UsefulTime += run.UsefulTime
	return nil
}

// Goodput: useful work per dollar, times useful time per unit of time, the useful time capped at the time taken (§40.5).
// It is a ratio of totals, never a mean of ratios.
func (self *Totals) Goodput() (*big.Rat, error) {
	if self.Runs == 0 || self.Elapsed <= 0 || self.SpentNanoUsd == 0 {
		return nil, errors.New("missing calibration denominator")
	}
	work := new(big.Rat).SetFrac(new(big.Int).SetUint64(self.UsefulNanoUsd), new(big.Int).SetUint64(self.SpentNanoUsd))
	return work.Mul(work, big.NewRat(int64(min(self.Elapsed, self.UsefulTime)), int64(self.Elapsed))), nil
}

// The totals of each arm over tasks.
func Sum(tasks []Task) (Totals, Totals, error) {
	off, on := Totals{}, Totals{}
	for _, task := range tasks {
		for _, run := range task.Off {
			if err := off.Add(run); err != nil {
				return Totals{}, Totals{}, err
			}
		}
		for _, run := range task.On {
			if err := on.Add(run); err != nil {
				return Totals{}, Totals{}, err
			}
		}
	}
	return off, on, nil
}

// An interval's two ends.
type Interval struct {
	Lower float64 `json:"lower"`
	Upper float64 `json:"upper"`
}

// The intervals of what the second arm changed: goodput's difference, that difference as a part of the first arm's
// goodput, and the difference in the part of runs that passed.
type Intervals struct {
	Goodput  Interval `json:"goodput"`
	Relative Interval `json:"relative"`
	Success  Interval `json:"success"`
}

// The central percent intervals over draws resamplings of whole tasks, which keeps each task's rounds and arms together.
// The seed is fixed so a published report can be worked out again from its runs. It must never seed anything else.
func Resample(ctx context.Context, tasks []Task, draws int, percent int) (*Intervals, error) {
	if len(tasks) == 0 || draws <= 0 || percent <= 0 || 100 <= percent {
		return nil, errors.New("nothing to resample")
	}
	// each task's own totals, so a draw adds totals and never walks its runs again
	type arms struct{ off, on Totals }
	sums := make([]arms, len(tasks))
	for i, task := range tasks {
		off, on, err := Sum([]Task{task})
		if err != nil {
			return nil, err
		}
		sums[i] = arms{off, on}
	}
	source := rand.New(rand.NewPCG(42, 9))
	goodputs, relatives, successes := make([]float64, draws), make([]float64, draws), make([]float64, draws)
	for i := range draws {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		off, on := Totals{}, Totals{}
		for range tasks {
			sum := &sums[source.IntN(len(tasks))]
			if err := errors.Join(off.join(&sum.off), on.join(&sum.on)); err != nil {
				return nil, err
			}
		}
		a, b, err := rates(&off, &on)
		if err != nil {
			return nil, err
		}
		goodputs[i] = b - a
		relatives[i] = relative(a, b)
		successes[i] = float64(on.Passed-off.Passed) / float64(off.Runs)
	}
	interval := func(values []float64) Interval {
		slices.Sort(values)
		tail := draws * (100 - percent) / 200
		return Interval{Lower: values[tail], Upper: values[draws-tail-1]}
	}
	return &Intervals{Goodput: interval(goodputs), Relative: interval(relatives), Success: interval(successes)}, nil
}

// The two arms' goodput as numbers.
func rates(off *Totals, on *Totals) (float64, float64, error) {
	a, err := off.Goodput()
	if err != nil {
		return 0, 0, err
	}
	b, err := on.Goodput()
	if err != nil {
		return 0, 0, err
	}
	first, _ := a.Float64()
	second, _ := b.Float64()
	return first, second, nil
}

// b's gain over a as a part of a. From nothing, any gain is whole and none is none.
func relative(a float64, b float64) float64 {
	if a == 0 {
		if b == 0 {
			return 0
		}
		return 1
	}
	return b/a - 1
}

// Joins another task's totals.
func (self *Totals) join(other *Totals) error {
	if math.MaxUint64-self.SpentNanoUsd < other.SpentNanoUsd || math.MaxUint64-self.UsefulNanoUsd < other.UsefulNanoUsd ||
		time.Duration(math.MaxInt64)-self.Elapsed < other.Elapsed || time.Duration(math.MaxInt64)-self.UsefulTime < other.UsefulTime {
		return errors.New("calibration totals overflow")
	}
	self.Passed += other.Passed
	self.Runs += other.Runs
	self.Capped += other.Capped
	self.SpentNanoUsd += other.SpentNanoUsd
	self.UsefulNanoUsd += other.UsefulNanoUsd
	self.Elapsed += other.Elapsed
	self.UsefulTime += other.UsefulTime
	return nil
}

// What a comparison came to.
type Verdict string

const (
	// The second arm is better.
	Better Verdict = "better"
	// It isn't, and more rounds would hardly change that.
	NoBetter Verdict = "no_better"
	// The runs so far don't say.
	CantTell Verdict = "cant_tell"
)

// Which part of the rule decided.
type Reason string

const (
	ReasonGain    Reason = "gain"
	ReasonNoGain  Reason = "no_gain"
	ReasonSuccess Reason = "success"
	ReasonUnclear Reason = "unclear"
)

// The rule's numbers. A success margin is a part of the runs, negative for a loss that is still taken.
type Rule struct {
	// The interval of the change in success must lie at or above this for the second arm to be better.
	SuccessLower float64
	// The change that was measured must be at least this too. A whole loss, -1, asks nothing.
	SuccessMeasured float64
	// An interval of success that lies below this ends the comparison.
	SuccessLost float64
	// A gain in goodput no larger than this isn't worth having: an interval that lies at or below it ends the comparison.
	SmallestGain float64
}

// Applies the rule. success is the change in the part of runs that passed, as measured.
func (self *Rule) Decide(intervals *Intervals, success float64) (Verdict, Reason) {
	switch {
	case 0 < intervals.Relative.Lower && self.SuccessLower <= intervals.Success.Lower && self.SuccessMeasured <= success:
		return Better, ReasonGain
	case intervals.Relative.Upper <= self.SmallestGain:
		return NoBetter, ReasonNoGain
	case intervals.Success.Upper < self.SuccessLost:
		return NoBetter, ReasonSuccess
	}
	return CantTell, ReasonUnclear
}
