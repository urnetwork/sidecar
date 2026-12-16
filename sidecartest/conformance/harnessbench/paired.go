// The paired-task comparison and report in DESIGN-COMPUTE §31.4.

package harnessbench

import (
	"fmt"
	"math/big"
	"math/bits"
)

// The lean-minus-guided difference and the 90% percentile endpoints share the denominator of tasks times
// paired rounds. The interval describes one completed look.
type PairedInterval struct {
	Difference  int
	Lower       int
	Upper       int
	Denominator int
}

// Exact counts of passes and total opportunities for tasks or trials.
type PairedPassCount struct {
	Passed int
	Total  int
}

// Pass3 counts tasks passed in all three initial rounds. The size groups count trials across the accepted prefix.
type PairedArmReport struct {
	Pass3  PairedPassCount
	Small  PairedPassCount
	Medium PairedPassCount
	Large  PairedPassCount
}

// The exact scores and task counts for a validated paired look. Comparable cost requires complete metered charges
// and at least one solved trial in each mode.
type PairedReport struct {
	Provenance     Provenance
	RoundCount     int
	Guided         Score
	Lean           Score
	GuidedTasks    PairedArmReport
	LeanTasks      PairedArmReport
	Interval       PairedInterval
	ComparableCost bool
}

// One task's passing trials in an arm.
type pairedTaskPasses struct {
	firstThree int
	total      int
}

// A complete paired prefix and its decision. The zero value gives a guided fallback and no report.
type PairedComparison struct {
	provenance     Provenance
	roundCount     int
	guided         Score
	lean           Score
	guidedReport   PairedArmReport
	leanReport     PairedArmReport
	interval       PairedInterval
	comparableCost bool
	leanEligible   bool
	nextRound      int
}

// The selected mode for a terminal comparison, or guided while the comparison is undecided or unavailable.
func (self PairedComparison) Mode() Mode {
	if self.leanEligible {
		return ModeLean
	}
	return ModeGuided
}

// The next required pair when the interval remains undecided. Zero means no further pair is requested.
func (self PairedComparison) NextRound() int {
	return self.nextRound
}

// A copy of the report after coverage has been checked, including at a look that requests another pair.
func (self PairedComparison) Report() (PairedReport, bool) {
	if self.roundCount == 0 {
		return PairedReport{}, false
	}
	return PairedReport{
		Provenance:     self.provenance,
		RoundCount:     self.roundCount,
		Guided:         self.guided,
		Lean:           self.lean,
		GuidedTasks:    self.guidedReport,
		LeanTasks:      self.leanReport,
		Interval:       self.interval,
		ComparableCost: self.comparableCost,
	}, true
}

// One matched round in its canonical position.
type pairedRound struct {
	guided *Round
	lean   *Round
}

// Validates both modes and evaluates each completed look in order. Invalid evidence returns the zero
// comparison and an error. A later round requires a threshold-spanning interval at the previous look.
// The caller authenticates the independently pinned provenance and trial evidence before scoring.
func ComparePaired(expected Provenance, rounds []Round) (PairedComparison, error) {
	return defaultScoreSettings().comparePaired(expected, rounds)
}

// Uses one scoring contract for coverage, task limits, each stopping decision and the final report.
func (self scoreSettings) comparePaired(expected Provenance, rounds []Round) (PairedComparison, error) {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) {
		return PairedComparison{}, fmt.Errorf("harness paired bench: expected Harness, model and fixture pins are required")
	}
	if expected.Billing != BillingMetered && expected.Billing != BillingPlan && expected.Billing != BillingLocal {
		return PairedComparison{}, fmt.Errorf("harness paired bench: unknown billing %q", expected.Billing)
	}
	tasks := taskDefinitions(expected.Milestone)
	if len(tasks) == 0 {
		return PairedComparison{}, fmt.Errorf("harness paired bench: unknown milestone %q", expected.Milestone)
	}
	pairs, err := self.orderPairedRounds(expected, rounds)
	if err != nil {
		return PairedComparison{}, err
	}

	expectedTasks := make(map[string]expectedTask, len(tasks))
	taskIndexes := make(map[string]int, len(tasks))
	for index, task := range tasks {
		limit := self.runLimit(task.size, expected.Billing)
		if limit == (RunLimit{}) {
			return PairedComparison{}, fmt.Errorf("harness paired bench: task %s has no limit for billing %q", task.id, expected.Billing)
		}
		expectedTasks[task.id] = expectedTask{limit: limit, requiredProfile: task.requiredProfile}
		taskIndexes[task.id] = index
	}
	differences := make([]int, len(tasks))
	guidedPasses := make([]pairedTaskPasses, len(tasks))
	leanPasses := make([]pairedTaskPasses, len(tasks))
	seenRunIds := make(map[RunId]bool, len(rounds)*len(tasks))
	taskProfiles := make(map[string]taskProfile, len(tasks))
	guided := Score{ChargeMeasured: true}
	lean := Score{ChargeMeasured: true}

	var comparison PairedComparison
	for index, pair := range pairs {
		for _, round := range []*Round{pair.guided, pair.lean} {
			if len(round.Tasks) != len(tasks) {
				return PairedComparison{}, fmt.Errorf("harness paired bench: %s round %d covers %d tasks, need %d",
					round.Mode, round.Number, len(round.Tasks), len(tasks))
			}
			score, passes, difference := &guided, guidedPasses, -1
			if round.Mode == ModeLean {
				score, passes, difference = &lean, leanPasses, 1
			}
			if err := scoreRound(score, round.Tasks, expectedTasks, seenRunIds, taskProfiles); err != nil {
				return PairedComparison{}, fmt.Errorf("harness paired bench: %s round %d: %w", round.Mode, round.Number, err)
			}
			for _, task := range round.Tasks {
				if task.Checker == CheckerPass && task.Record == RecordClean {
					taskIndex := taskIndexes[task.TaskId]
					differences[taskIndex] += difference
					passes[taskIndex].total++
					if round.Number <= self.RoundCount {
						passes[taskIndex].firstThree++
					}
				}
			}
		}
		roundCount := index + 1
		if roundCount < self.RoundCount {
			continue
		}
		comparison = self.comparePairedLook(expected.Billing, roundCount, differences, guided, lean)
		if comparison.nextRound == 0 && roundCount < len(pairs) {
			return PairedComparison{}, fmt.Errorf("harness paired bench: comparison already stopped after round %d", roundCount)
		}
	}
	comparison.provenance = expected
	comparison.guidedReport = self.summarizePairedArm(tasks, guidedPasses, comparison.roundCount)
	comparison.leanReport = self.summarizePairedArm(tasks, leanPasses, comparison.roundCount)
	return comparison, nil
}

// Summarizes a validated look in the pinned task order and size tiers.
func (self scoreSettings) summarizePairedArm(tasks []taskDefinition, passes []pairedTaskPasses, roundCount int) PairedArmReport {
	pass3 := PairedPassCount{Total: len(tasks)}
	bySize := make(map[taskSize]PairedPassCount, 3)
	for index, task := range tasks {
		if passes[index].firstThree == self.RoundCount {
			pass3.Passed++
		}
		count := bySize[task.size]
		count.Passed += passes[index].total
		count.Total += roundCount
		bySize[task.size] = count
	}
	return PairedArmReport{
		Pass3:  pass3,
		Small:  bySize[taskSizeSmall],
		Medium: bySize[taskSizeMedium],
		Large:  bySize[taskSizeLarge],
	}
}

// Groups complete pairs by round number before the chronological walk.
func (self scoreSettings) orderPairedRounds(expected Provenance, rounds []Round) ([]pairedRound, error) {
	if len(rounds)%2 != 0 || len(rounds) < 2*self.RoundCount || 2*self.MaxPairedRoundCount < len(rounds) {
		return nil, fmt.Errorf("harness paired bench: got %d mode rounds, need %d to %d complete pairs", len(rounds), self.RoundCount, self.MaxPairedRoundCount)
	}
	pairs := make([]pairedRound, len(rounds)/2)
	for index := range rounds {
		round := &rounds[index]
		if round.Number < 1 || len(pairs) < round.Number {
			return nil, fmt.Errorf("harness paired bench: unexpected round %q %d", round.Mode, round.Number)
		}
		if round.Provenance != expected {
			return nil, fmt.Errorf("harness paired bench: %s round %d provenance differs from expected pins", round.Mode, round.Number)
		}
		pair := &pairs[round.Number-1]
		var arm **Round
		switch round.Mode {
		case ModeGuided:
			arm = &pair.guided
		case ModeLean:
			arm = &pair.lean
		default:
			return nil, fmt.Errorf("harness paired bench: unknown mode %q", round.Mode)
		}
		if *arm != nil {
			return nil, fmt.Errorf("harness paired bench: duplicate round %q %d", round.Mode, round.Number)
		}
		*arm = round
	}
	// The exact input count fills the two slots of every pair after rejecting invalid and duplicate positions.
	return pairs, nil
}

// Applies the stop rule to one prefix. A lower endpoint exactly at the margin is still undecided.
func (self scoreSettings) comparePairedLook(billing Billing, roundCount int, differences []int, guided Score, lean Score) PairedComparison {
	interval := self.pairedBootstrapInterval(differences, roundCount)
	if !guided.ChargeMeasured {
		guided.TotalChargeNanoUsd = 0
	}
	if !lean.ChargeMeasured {
		lean.TotalChargeNanoUsd = 0
	}
	comparison := PairedComparison{
		roundCount: roundCount,
		guided:     guided,
		lean:       lean,
		interval:   interval,
		comparableCost: billing == BillingMetered && guided.ChargeMeasured && lean.ChargeMeasured &&
			guided.PassedRunCount > 0 && lean.PassedRunCount > 0,
	}
	threshold := self.MinPairedScorePercentagePoints * interval.Denominator
	switch {
	case 100*interval.Lower > threshold:
		comparison.leanEligible = comparison.comparableCost && pairedCostPerSolvedLess(lean, guided)
	case 100*interval.Upper >= threshold && roundCount < self.MaxPairedRoundCount:
		comparison.nextRound = roundCount + 1
	}
	return comparison
}

// Compares charge per solved trial exactly, for arms with positive solved counts.
func pairedCostPerSolvedLess(lean Score, guided Score) bool {
	leanHigh, leanLow := bits.Mul64(lean.TotalChargeNanoUsd, uint64(guided.PassedRunCount))
	guidedHigh, guidedLow := bits.Mul64(guided.TotalChargeNanoUsd, uint64(lean.PassedRunCount))
	return leanHigh < guidedHigh || (leanHigh == guidedHigh && leanLow < guidedLow)
}

// Computes the central inverse-CDF interval from the exact bootstrap masses.
func (self scoreSettings) pairedBootstrapInterval(differences []int, roundCount int) PairedInterval {
	denominator := len(differences) * roundCount
	interval := PairedInterval{Denominator: denominator}
	for _, difference := range differences {
		interval.Difference += difference
	}

	masses := pairedBootstrapMasses(differences, roundCount)
	taskCount := big.NewInt(int64(len(differences)))
	var total, lowerCutoff, upperCutoff big.Int
	total.Exp(taskCount, taskCount, nil)
	// Splitting the two tails equally gives endpoints (100 ± confidence) / 200.
	lowerCutoff.Mul(&total, big.NewInt(int64(100-self.PairedConfidencePercent)))
	upperCutoff.Mul(&total, big.NewInt(int64(100+self.PairedConfidencePercent)))
	scale := big.NewInt(200)
	var cumulative, scaledCumulative big.Int
	lowerFound := false
	for index := range masses {
		cumulative.Add(&cumulative, &masses[index])
		scaledCumulative.Mul(&cumulative, scale)
		sum := index - denominator
		if !lowerFound && scaledCumulative.Cmp(&lowerCutoff) >= 0 {
			interval.Lower = sum
			lowerFound = true
		}
		if scaledCumulative.Cmp(&upperCutoff) >= 0 {
			interval.Upper = sum
			break
		}
	}
	return interval
}

// Counts ordered draws of whole tasks with replacement. After k draws, mass index i stands for sum i-k*roundCount.
func pairedBootstrapMasses(differences []int, roundCount int) []big.Int {
	counts := make([]uint64, 2*roundCount+1)
	for _, difference := range differences {
		counts[difference+roundCount]++
	}
	weights := make([]big.Int, len(counts))
	for index, count := range counts {
		weights[index].SetUint64(count)
	}
	masses := make([]big.Int, 1)
	masses[0].SetUint64(1)
	var weighted big.Int
	for range differences {
		next := make([]big.Int, len(masses)+2*roundCount)
		for sumIndex := range masses {
			if masses[sumIndex].Sign() == 0 {
				continue
			}
			for weightIndex := range weights {
				if weights[weightIndex].Sign() == 0 {
					continue
				}
				weighted.Mul(&masses[sumIndex], &weights[weightIndex])
				target := &next[sumIndex+weightIndex]
				target.Add(target, &weighted)
			}
		}
		masses = next
	}
	return masses
}
