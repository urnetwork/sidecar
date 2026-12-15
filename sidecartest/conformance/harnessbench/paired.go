// The paired-task decision in DESIGN-COMPUTE §31.4, evaluated over synthetic benchmark evidence.

package harnessbench

import (
	"fmt"
	"math/big"
	"math/bits"
)

const (
	pairedInitialRounds      = 3
	pairedMaximumRounds      = 6
	pairedMinimumScorePoints = -3
)

// The lean-minus-guided difference and central percentile endpoints share the denominator NumTasks * NumRounds.
// The nominal interval describes a single completed look.
type pairedInterval struct {
	difference  int
	lower       int
	upper       int
	denominator int
}

// Exact counts of passes and total opportunities for tasks or trials.
type pairedPassCount struct {
	passed int
	total  int
}

// pass3 counts tasks passed in all three initial rounds. The size groups count trials across the accepted prefix.
type pairedArmReport struct {
	pass3  pairedPassCount
	small  pairedPassCount
	medium pairedPassCount
	large  pairedPassCount
}

// One task's passing trials in an arm.
type pairedTaskPasses struct {
	firstThree int
	total      int
}

// A complete paired prefix. When lean is ineligible, the fallback is guided. A positive nextRound means the
// interval remains undecided and another complete pair can enter the calculation.
type pairedComparison struct {
	roundCount     int
	guided         Score
	lean           Score
	guidedReport   pairedArmReport
	leanReport     pairedArmReport
	interval       pairedInterval
	comparableCost bool
	leanEligible   bool
	nextRound      int
}

// One matched round in its canonical position.
type pairedRound struct {
	guided *Round
	lean   *Round
}

// Validates the two arms and evaluates each completed look in order. Any invalid evidence returns the zero
// comparison. A supplied later round needs a threshold-spanning interval at the previous look.
func comparePaired(expected Provenance, rounds []Round) (pairedComparison, error) {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) {
		return pairedComparison{}, fmt.Errorf("harness paired bench: expected Harness, model and fixture pins are required")
	}
	if expected.Billing != BillingMetered && expected.Billing != BillingPlan && expected.Billing != BillingLocal {
		return pairedComparison{}, fmt.Errorf("harness paired bench: unknown billing %q", expected.Billing)
	}
	tasks := taskDefinitions(expected.Milestone)
	if len(tasks) == 0 {
		return pairedComparison{}, fmt.Errorf("harness paired bench: unknown milestone %q", expected.Milestone)
	}
	pairs, err := orderPairedRounds(expected, rounds)
	if err != nil {
		return pairedComparison{}, err
	}

	settings := defaultScoreSettings()
	expectedTasks := make(map[string]expectedTask, len(tasks))
	taskIndexes := make(map[string]int, len(tasks))
	for index, task := range tasks {
		limit := settings.runLimit(task.size, expected.Billing)
		if limit == (RunLimit{}) {
			return pairedComparison{}, fmt.Errorf("harness paired bench: task %s has no limit for billing %q", task.id, expected.Billing)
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

	var comparison pairedComparison
	for index, pair := range pairs {
		for _, round := range []*Round{pair.guided, pair.lean} {
			if len(round.Tasks) != len(tasks) {
				return pairedComparison{}, fmt.Errorf("harness paired bench: %s round %d covers %d tasks, need %d",
					round.Mode, round.Number, len(round.Tasks), len(tasks))
			}
			score, passes, difference := &guided, guidedPasses, -1
			if round.Mode == ModeLean {
				score, passes, difference = &lean, leanPasses, 1
			}
			if err := scoreRound(score, round.Tasks, expectedTasks, seenRunIds, taskProfiles); err != nil {
				return pairedComparison{}, fmt.Errorf("harness paired bench: %s round %d: %w", round.Mode, round.Number, err)
			}
			for _, task := range round.Tasks {
				if task.Checker == CheckerPass && task.Record == RecordClean {
					taskIndex := taskIndexes[task.TaskId]
					differences[taskIndex] += difference
					passes[taskIndex].total++
					if round.Number <= pairedInitialRounds {
						passes[taskIndex].firstThree++
					}
				}
			}
		}
		roundCount := index + 1
		if roundCount < pairedInitialRounds {
			continue
		}
		comparison = comparePairedLook(expected.Billing, roundCount, differences, guided, lean)
		if comparison.nextRound == 0 && roundCount < len(pairs) {
			return pairedComparison{}, fmt.Errorf("harness paired bench: comparison already stopped after round %d", roundCount)
		}
	}
	comparison.guidedReport = summarizePairedArm(tasks, guidedPasses, comparison.roundCount)
	comparison.leanReport = summarizePairedArm(tasks, leanPasses, comparison.roundCount)
	return comparison, nil
}

// Summarizes a validated look in the pinned task order and size tiers.
func summarizePairedArm(tasks []taskDefinition, passes []pairedTaskPasses, roundCount int) pairedArmReport {
	pass3 := pairedPassCount{total: len(tasks)}
	bySize := make(map[taskSize]pairedPassCount, 3)
	for index, task := range tasks {
		if passes[index].firstThree == pairedInitialRounds {
			pass3.passed++
		}
		count := bySize[task.size]
		count.passed += passes[index].total
		count.total += roundCount
		bySize[task.size] = count
	}
	return pairedArmReport{
		pass3:  pass3,
		small:  bySize[taskSizeSmall],
		medium: bySize[taskSizeMedium],
		large:  bySize[taskSizeLarge],
	}
}

// Groups complete pairs by round number before the chronological walk.
func orderPairedRounds(expected Provenance, rounds []Round) ([]pairedRound, error) {
	if len(rounds)%2 != 0 || len(rounds) < 2*pairedInitialRounds || 2*pairedMaximumRounds < len(rounds) {
		return nil, fmt.Errorf("harness paired bench: got %d mode rounds, need three to six complete pairs", len(rounds))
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
func comparePairedLook(billing Billing, roundCount int, differences []int, guided Score, lean Score) pairedComparison {
	interval := pairedBootstrapInterval(differences, roundCount)
	if !guided.ChargeMeasured {
		guided.TotalChargeNanoUsd = 0
	}
	if !lean.ChargeMeasured {
		lean.TotalChargeNanoUsd = 0
	}
	comparison := pairedComparison{
		roundCount: roundCount,
		guided:     guided,
		lean:       lean,
		interval:   interval,
		comparableCost: billing == BillingMetered && guided.ChargeMeasured && lean.ChargeMeasured &&
			guided.PassedRunCount > 0 && lean.PassedRunCount > 0,
	}
	threshold := pairedMinimumScorePoints * interval.denominator
	switch {
	case 100*interval.lower > threshold:
		comparison.leanEligible = comparison.comparableCost && pairedCostPerSolvedLess(lean, guided)
	case 100*interval.upper >= threshold && roundCount < pairedMaximumRounds:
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

// Computes the central 90 percent inverse-CDF interval from the exact bootstrap masses.
func pairedBootstrapInterval(differences []int, roundCount int) pairedInterval {
	denominator := len(differences) * roundCount
	interval := pairedInterval{denominator: denominator}
	for _, difference := range differences {
		interval.difference += difference
	}

	masses := pairedBootstrapMasses(differences, roundCount)
	taskCount := big.NewInt(int64(len(differences)))
	var total, upperCutoff big.Int
	total.Exp(taskCount, taskCount, nil)
	upperCutoff.Mul(&total, big.NewInt(19))
	twenty := big.NewInt(20)
	var cumulative, scaledCumulative big.Int
	lowerFound := false
	for index := range masses {
		cumulative.Add(&cumulative, &masses[index])
		scaledCumulative.Mul(&cumulative, twenty)
		sum := index - denominator
		if !lowerFound && scaledCumulative.Cmp(&total) >= 0 {
			interval.lower = sum
			lowerFound = true
		}
		if scaledCumulative.Cmp(&upperCutoff) >= 0 {
			interval.upper = sum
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
