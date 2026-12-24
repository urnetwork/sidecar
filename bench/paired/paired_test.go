package paired

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// Made-up runs of tasks, the second arm's cost and time a part of the first's and its passes fewer by loss.
func testTasks(count int, rounds int, cost float64, loss float64) []Task {
	source := rand.New(rand.NewPCG(1, 1))
	tasks := make([]Task, count)
	run := func(factor float64, chance float64) Run {
		spread := factor * math.Exp(.3*source.NormFloat64())
		run := Run{SpentNanoUsd: uint64(1e8 * spread), Elapsed: time.Duration(60e9 * spread)}
		if source.Float64() < chance {
			run.Passed, run.UsefulNanoUsd, run.UsefulTime = true, 1e8, 20*time.Second
		}
		return run
	}
	for i := range tasks {
		for range rounds {
			tasks[i].Off = append(tasks[i].Off, run(1, .97))
			tasks[i].On = append(tasks[i].On, run(cost, .97-loss))
		}
	}
	return tasks
}

// The bench's own resampling before it moved here: every draw sums its tasks' runs again.
func testOldIntervals(t *testing.T, tasks []Task, draws int, percent int) (Interval, Interval) {
	t.Helper()
	source := rand.New(rand.NewPCG(42, 9))
	sample := make([]Task, len(tasks))
	gains, deltas := make([]float64, draws), make([]float64, draws)
	for i := range draws {
		for j := range sample {
			sample[j] = tasks[source.IntN(len(tasks))]
		}
		off, on, err := Sum(sample)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := off.Goodput()
		b, _ := on.Goodput()
		first, _ := a.Float64()
		second, _ := b.Float64()
		gains[i] = second - first
		deltas[i] = float64(on.Passed-off.Passed) / float64(off.Runs)
	}
	slices.Sort(gains)
	slices.Sort(deltas)
	tail := draws * (100 - percent) / 200
	return Interval{gains[tail], gains[draws-tail-1]}, Interval{deltas[tail], deltas[draws-tail-1]}
}

// TUNE-9. The shared resampling answers what the bench's own did, to the bit.
func TestResampleIsTheBenchs(t *testing.T) {
	tasks := testTasks(20, 3, .8, .02)
	got, err := Resample(t.Context(), tasks, 500, 90)
	if err != nil {
		t.Fatal(err)
	}
	if goodput, success := testOldIntervals(t, tasks, 500, 90); got.Goodput != goodput || got.Success != success {
		t.Fatalf("got %+v, want %+v and %+v", got, goodput, success)
	}
	if got.Relative.Lower <= 0 || 1 < got.Relative.Upper-got.Relative.Lower {
		t.Fatalf("a second arm at 80%% of the cost gains %+v", got.Relative)
	}
}

// Each end of the rule, and the bench's numbers among them.
func TestRuleDecides(t *testing.T) {
	bench := &Rule{SuccessLower: -.03, SuccessMeasured: -1, SuccessLost: -.03}
	wide := &Rule{SuccessLower: -.1, SuccessMeasured: -.03, SuccessLost: -.03, SmallestGain: .05}
	for _, c := range []struct {
		name     string
		rule     *Rule
		gain     Interval
		success  Interval
		measured float64
		verdict  Verdict
		reason   Reason
	}{
		{"a gain", bench, Interval{.1, .4}, Interval{-.03, .02}, 0, Better, ReasonGain},
		{"a gain with too wide a success", bench, Interval{.1, .4}, Interval{-.04, .02}, 0, CantTell, ReasonUnclear},
		{"no gain", bench, Interval{-.2, 0}, Interval{-.01, .01}, 0, NoBetter, ReasonNoGain},
		{"a small gain", bench, Interval{-.2, .04}, Interval{-.01, .01}, 0, CantTell, ReasonUnclear},
		{"fewer solved", bench, Interval{.1, .4}, Interval{-.2, -.04}, -.1, NoBetter, ReasonSuccess},
		{"a wide success", wide, Interval{.1, .4}, Interval{-.04, .02}, 0, Better, ReasonGain},
		{"a wide success and a measured loss", wide, Interval{.1, .4}, Interval{-.09, .02}, -.04, CantTell, ReasonUnclear},
		{"not worth having", wide, Interval{-.2, .04}, Interval{-.01, .01}, 0, NoBetter, ReasonNoGain},
	} {
		if verdict, reason := c.rule.Decide(&Intervals{Relative: c.gain, Success: c.success}, c.measured); verdict != c.verdict || reason != c.reason {
			t.Errorf("%s: %s, %s", c.name, verdict, reason)
		}
	}
}

// Invented usefulness, a time that isn't one and a total past what is counted are refused.
func TestTotalsRefuse(t *testing.T) {
	for _, run := range []Run{{}, {Elapsed: -1}, {Elapsed: 1, UsefulNanoUsd: 1}, {Elapsed: 1, Passed: true, Capped: true}} {
		if err := new(Totals).Add(run); !errors.Is(err, ErrEvidence) {
			t.Errorf("%+v: %v", run, err)
		}
	}
	totals := &Totals{SpentNanoUsd: math.MaxUint64}
	if totals.Add(Run{Elapsed: 1, SpentNanoUsd: 1}) == nil || totals.Runs != 0 {
		t.Error("the spend wrapped")
	}
	if _, err := Resample(t.Context(), nil, 10, 90); err == nil {
		t.Error("nothing was resampled")
	}
}
