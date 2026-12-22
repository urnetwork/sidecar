// Admission is a paired measurement on a separately pinned reserve set (§31.14.1). The proposing
// model cannot admit its own change. Only the runner with record-derived usage and checker verdicts
// supplies rows. The release's policy builder signs the eventual decision separately.

package harnessbench

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
)

// The bench assigns the reserve ids before the pass, independently of the ordinary task catalog.
// Tier names are those of the calibrated comparison.
type ImprovementReserve struct {
	TaskId  string
	Tier    string
	Profile Profile
}

// A verified pair with its exact release and test policy identity.
type ImprovementPair struct {
	Round     int
	Change    [sha256.Size]byte
	Base      CalibrationObservation
	Candidate CalibrationObservation
}

// A previously measured alternative. The reference is descriptive only. It can never change which
// arm the held-out comparison prefers.
type ParallelReference struct {
	Provenance       Provenance
	Attempts         int
	MeanSpendNanoUsd uint64
	Goodput          float64
}

// The decision and the noise floor of the repeated unchanged harness. A missing alternative has a
// reason, so it can't silently look like zero goodput.
type ImprovementAdmission struct {
	Provenance       Provenance
	Change           [sha256.Size]byte
	Decision         *SettingDecision
	BaseGoodput      []float64
	NoiseFloor       float64
	WithinNoise      bool
	Parallel         *ParallelReference
	NoParallelReason string
}

// The exact bytes able to run under the test policy, including every unchanged surface file. No
// proposer notes, dropped code or optional name can affect this digest.
func (self *ImprovementSurface) ChangeHash(edits []ImprovementEdit) ([sha256.Size]byte, error) {
	checked, err := self.Check(edits)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if len(checked.Changes) == 0 {
		return [sha256.Size]byte{}, errors.New("unchanged surface")
	}
	content := PinnedSurfaceHash(checked.Files)
	return sha256.Sum256(append(slices.Clone(self.ReleaseHash[:]), content[:]...)), nil
}

// Require exactly one complete, fresh pair per reserved task and round. Reject missing or reused
// evidence before the paired test, even if a proposer claims a successful probe.
func (self *ModelCalibration) CompareImprovement(ctx context.Context, change [sha256.Size]byte, tasks []ImprovementReserve, pairs []ImprovementPair, reference *ParallelReference) (*ImprovementAdmission, error) {
	config := defaultImprovementSettings()
	if self == nil || self.selectedEffort == "" || change == ([sha256.Size]byte{}) || len(tasks) != config.heldOutTaskCount || len(pairs) != len(tasks)*config.admissionRounds {
		return nil, errors.New("incomplete improvement comparison")
	}
	expected, err := self.improvementLimits(tasks)
	if err != nil {
		return nil, err
	}
	positions := map[string]int{}
	rows := make([]settingTask, len(tasks))
	for index, task := range tasks {
		positions[task.TaskId] = index
		rows[index] = settingTask{off: make([]CalibrationObservation, config.admissionRounds), on: make([]CalibrationObservation, config.admissionRounds)}
	}
	seen := maps.Clone(self.runIds)
	profiles := map[string]taskProfile{}
	unchanged := make([]settingTotals, config.admissionRounds)
	for _, pair := range pairs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key := pair.Base.Run.TaskId
		slot, ok := positions[key]
		if !ok || pair.Change != change || pair.Round < 1 || pair.Round > config.admissionRounds || pair.Candidate.Run.TaskId != key {
			return nil, errors.New("improvement evidence belongs to another comparison")
		}
		index := pair.Round - 1
		if rows[slot].off[index].Run.RunId != (RunId{}) {
			return nil, errors.New("duplicate improvement pair")
		}
		request := CalibrationRequest{Provenance: self.pins, TaskId: key, Strength: self.defaultStrength, Effort: self.selectedEffort, Limit: expected[key].limit}
		if pair.Base.Request != request || pair.Candidate.Request != request {
			return nil, fmt.Errorf("the measured settings changed on %s", key)
		}
		for _, observation := range []CalibrationObservation{pair.Base, pair.Candidate} {
			if err := scoreRound(&Score{ChargeMeasured: true}, []TaskRun{observation.Run}, expected, seen, profiles); err != nil {
				return nil, err
			}
		}
		if err := unchanged[index].add(pair.Base); err != nil {
			return nil, err
		}
		rows[slot].off[index], rows[slot].on[index] = pair.Base, pair.Candidate
	}
	decision, err := self.settings.decideSetting(ctx, "improvement", false, rows, defaultModelCalibrationSettings().BootstrapDrawCount)
	if err != nil {
		return nil, err
	}
	report := &ImprovementAdmission{Provenance: self.pins, Change: change, Decision: decision, NoParallelReason: "parallel attempts not measured"}
	for _, totals := range unchanged {
		round, _, err := totals.report("unchanged")
		if err != nil {
			return nil, err
		}
		report.BaseGoodput = append(report.BaseGoodput, round.Goodput)
	}
	report.NoiseFloor = slices.Max(report.BaseGoodput) - slices.Min(report.BaseGoodput)
	gain := decision.On.Goodput - decision.Off.Goodput
	report.WithinNoise = gain > 0 && gain <= report.NoiseFloor
	if reference != nil {
		if reference.Provenance != self.pins || reference.Attempts < 2 || reference.MeanSpendNanoUsd == 0 || reference.Goodput < 0 || math.IsNaN(reference.Goodput) || math.IsInf(reference.Goodput, 0) {
			return nil, errors.New("invalid parallel attempt reference")
		}
		copy := *reference
		report.Parallel = &copy
		report.NoParallelReason = ""
	}
	return report, nil
}

// Resolve all run limits before the first held-out trial. This is also the check for previously
// collected pairs, so replay cannot substitute a training task or switch deployment profiles.
func (self *ModelCalibration) improvementLimits(tasks []ImprovementReserve) (map[string]expectedTask, error) {
	expected := map[string]expectedTask{}
	for _, task := range tasks {
		_, known := expected[task.TaskId]
		_, used := self.profiles[task.TaskId]
		_, tier := self.settings.TaskTiers[taskSize(task.Tier)]
		if !hasPin(task.TaskId) || known || used || !tier || task.Profile != ProfileLocal && task.Profile != ProfileEnclave {
			return nil, errors.New("invalid or previously exposed reserve task")
		}
		expected[task.TaskId] = expectedTask{limit: self.settings.runLimit(taskSize(task.Tier), self.pins.Billing), requiredProfile: task.Profile}
	}
	return expected, nil
}
