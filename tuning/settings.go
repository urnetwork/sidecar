// Package tuning finds the Harness settings that serve a person's model best, on that person's computer and with a
// credential they connected (DESIGN-THIRD-PASS entry 4). It plays the tasks of package bench through the core's trial
// Harness, compares the runs with the bench's own rule (package bench/paired), and keeps every paid run in a ledger, so
// nothing is paid for twice. What it finds is the person's to use, to take back and to send.
package tuning

import (
	"time"

	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// A tuning's numbers.
type Settings struct {
	// A run's limits (§55.3).
	TurnMaxCount    int
	TrialTimeout    time.Duration
	FolderByteCount int64
	// Runs at once, by what pays: a plan serves few calls at once, and a computer runs one local model.
	ConcurrentCount      int
	PlanConcurrentCount  int
	LocalConcurrentCount int
	// How often a run is played again after a call that surely cost nothing gave no answer, before the tuning pauses.
	ReplayMaxCount int
	// How long a tuning that would go on by itself waits before it tries again, where this computer can't write now.
	RetryWait time.Duration
	// How long the runs under way may still take once the person left the app, where that stops it.
	LeaveTimeout time.Duration
	// What a group of switches must gain in goodput on the choosing tasks to be kept, and how many tasks fewer than
	// the best a choice may solve there.
	ChooseGain      float64
	ChooseLostCount int
	// The rounds after which the judging tasks are looked at. More looks find more luck.
	Looks []int
	// When a person's tuned settings are better (Q-TUNE-6), and the careful kinds that count together. They are never
	// better where they solve fewer of those.
	Rule    paired.Rule
	Careful [][]string
	Draws   int
	Percent int
	// The same for URnetwork's repeat of a claim (§55.8), which would change everyone's settings: the bench's own rule,
	// each careful kind by itself, over this many rounds. What it can't tell gets more new tasks, up to this many in all.
	ClaimRule         paired.Rule
	ClaimCareful      [][]string
	ClaimRounds       int
	ClaimTaskMaxCount int
	// The estimate's assumptions about one run, none of them measured, and how many real runs replace them.
	AssumedCalls         uint64
	AssumedInputTokens   uint64
	AssumedCachedTokens  uint64
	AssumedOutputTokens  uint64
	AssumedElapsed       time.Duration
	AssumedLocalElapsed  time.Duration
	MeasuredRunCount     int
	SuggestedLimitFactor float64
	// The most a sent file may take.
	ClaimMaxByteCount int
}

// The defaults, the only place one is set.
func DefaultSettings() *Settings {
	return &Settings{
		TurnMaxCount:         40,
		TrialTimeout:         10 * time.Minute,
		FolderByteCount:      16 << 20,
		ConcurrentCount:      4,
		PlanConcurrentCount:  2,
		LocalConcurrentCount: 1,
		ReplayMaxCount:       2,
		RetryWait:            time.Minute,
		LeaveTimeout:         20 * time.Second,
		ChooseGain:           .1,
		ChooseLostCount:      1,
		Looks:                []int{3, 6},
		Rule:                 paired.Rule{SuccessLower: -.08, SuccessMeasured: -.03, SuccessLost: -.03, SmallestGain: .05},
		Careful:              [][]string{bench.CarefulKinds},
		Draws:                2000,
		Percent:              90,
		ClaimRule:            paired.Rule{SuccessLower: -.03, SuccessMeasured: -1, SuccessLost: -.03, SmallestGain: 0},
		ClaimCareful:         [][]string{{"planted"}, {"unknown"}},
		ClaimRounds:          3,
		ClaimTaskMaxCount:    120,
		AssumedCalls:         8,
		AssumedInputTokens:   80_000,
		AssumedCachedTokens:  64_000,
		AssumedOutputTokens:  6_000,
		AssumedElapsed:       90 * time.Second,
		AssumedLocalElapsed:  4 * time.Minute,
		MeasuredRunCount:     12,
		SuggestedLimitFactor: 1.5,
		ClaimMaxByteCount:    1 << 20,
	}
}
