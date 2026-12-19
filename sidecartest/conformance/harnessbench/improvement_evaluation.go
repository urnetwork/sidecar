// Run the consolidated change only on the reserved comparison (§31.14.1). The runner receives
// fresh manifests and returns records in the same format as the settings calibration.
package harnessbench

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
)

// The unchanged and changed arms share the same budget, deployment, model and fixture pin.
type ImprovementTrial struct {
	Request      CalibrationRequest
	Profile      Profile
	Round        int
	Candidate    bool
	Change       [sha256.Size]byte
	Manifest     map[string]string
	LimitNanoUsd uint64
}

// The release runner supplies a checked snapshot and a pre-reserved budget. The trial receives
// no proposer rationale, run history, training verdicts or answer keys.
type ImprovementComparison struct {
	Provenance Provenance
	Surface    *ImprovementSurface
	Tripwire   *EvidenceTripwire
	Plan       *ImprovementPlan
	Change     *ImprovementChange
	Tasks      []ImprovementReserve
	Parallel   *ParallelReference
	Run        func(context.Context, ImprovementTrial) (CalibrationObservation, error)
}

// The price and all completed pairs survive an interrupted measurement, without a release decision.
type ImprovementMeasurement struct {
	Pairs        []ImprovementPair
	SpentNanoUsd uint64
	Admission    *ImprovementAdmission
}

// Validate all twenty identities before spending any of their reserved allowance. Every comparison
// task must have been behind the evidence tripwire in each session from the outset.
func (self *ModelCalibration) MeasureImprovement(ctx context.Context, args *ImprovementComparison) (*ImprovementMeasurement, error) {
	cfg := defaultImprovementSettings()
	runs := cfg.heldOutTaskCount * cfg.admissionRounds * 2
	if self == nil || self.selectedEffort == "" || args == nil || args.Provenance != self.pins || args.Plan == nil || args.Plan.AdmissionRuns != runs || args.Plan.ReservedNanoUsd == 0 || args.Plan.ReservedNanoUsd%uint64(runs) != 0 || args.Surface == nil || args.Change == nil || args.Change.Stop != "" || args.Tripwire == nil || args.Run == nil || len(args.Tasks) != cfg.heldOutTaskCount || len(args.Tripwire.heldOut) != cfg.heldOutTaskCount {
		return nil, errors.New("missing release, measured settings, admitted change or reserve budget")
	}
	tasks := slices.Clone(args.Tasks)
	limits, err := self.improvementLimits(tasks)
	if err != nil {
		return nil, err
	}
	price := args.Plan.ReservedNanoUsd / uint64(runs)
	ids := maps.Clone(args.Tripwire.heldOut)
	for _, task := range tasks {
		key := evidenceWords(task.TaskId)
		if !ids[key] || limits[task.TaskId].limit.BudgetNanoUsd > price {
			return nil, errors.New("held-out set or run price differs from the search reservation")
		}
		delete(ids, key)
	}
	checked, err := args.Surface.Check(args.Change.Edits)
	if err != nil {
		return nil, err
	}
	if len(checked.Dropped) > 0 || !slices.Equal(checked.Changes, args.Change.Edits) {
		return nil, errors.New("proposed comparison includes untested edits")
	}
	change, err := args.Surface.ChangeHash(checked.Changes)
	if err != nil {
		return nil, err
	}
	base := maps.Clone(args.Surface.Base)
	report := &ImprovementMeasurement{}
	before := PinnedSurfaceHash(base)
	for round := 1; round <= cfg.admissionRounds; round++ {
		for _, task := range tasks {
			request := CalibrationRequest{Provenance: self.pins, TaskId: task.TaskId, Strength: self.defaultStrength, Effort: self.selectedEffort, Limit: limits[task.TaskId].limit}
			pair := ImprovementPair{Round: round, Change: change}
			for _, candidate := range []bool{false, true} {
				if err := ctx.Err(); err != nil {
					return report, err
				}
				if err := args.Surface.validate(); err != nil {
					return report, err
				}
				files := base
				if candidate {
					files = checked.Files
				}
				observation, err := args.Run(ctx, ImprovementTrial{Request: request, Profile: task.Profile, Round: round, Candidate: candidate, Change: change, Manifest: maps.Clone(files), LimitNanoUsd: price})
				if err != nil {
					return report, err
				}
				if observation.SpentNanoUsd > price {
					return report, errors.New("held-out run exceeded its reservation")
				}
				report.SpentNanoUsd += observation.SpentNanoUsd
				if observation.Request != request || observation.Run.TaskId != task.TaskId || observation.Run.Profile != task.Profile {
					return report, errors.New("held-out runner changed the task or serving")
				}
				if candidate {
					pair.Candidate = observation
				} else {
					pair.Base = observation
				}
			}
			report.Pairs = append(report.Pairs, pair)
		}
	}
	after, err := args.Surface.ChangeHash(args.Change.Edits)
	if err != nil || after != change || before != PinnedSurfaceHash(args.Surface.Base) {
		return report, errors.New("release changed during the comparison")
	}
	report.Admission, err = self.CompareImprovement(ctx, change, tasks, report.Pairs, args.Parallel)
	return report, err
}
