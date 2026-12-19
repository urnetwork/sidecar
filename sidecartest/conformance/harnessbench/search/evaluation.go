//go:build !ios_extension && !sidecar_http

// A pass becomes eligible for a policy update only after an independent paired measurement.
// No live signing key, account or private task lives in this package.
package search

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// The private runner supplies only a pinned model and held-out checkers. None of these checker
// calls go to an improver or accept a candidate from the model.
type Evaluation struct {
	Provenance  harnessbench.Provenance
	Calibration *harnessbench.ModelCalibration
	Reserve     []harnessbench.ImprovementReserve
	Parallel    *harnessbench.ParallelReference
	Check       func(context.Context, SignedTrial) (harnessbench.CalibrationObservation, error)
}

// The test policy binds the exact model and test fixture as well as the trial's entire manifest.
type SignedTrial struct {
	Pass      string
	Release   [sha256.Size]byte
	Mode      sidecar.EnclaveEgressMode
	Trial     harnessbench.ImprovementTrial
	Signature []byte
}

// A new digest is computed by the verifier to catch any change to the trial after signing.
func (self SignedTrial) digest() [sha256.Size]byte {
	self.Signature = nil
	data, _ := json.Marshal(self)
	return sha256.Sum256(data)
}

// Only the bench's signer can admit a manifest to a trial. A released client has no such issuer.
func (self SignedTrial) Verify(ctx context.Context, authority Authority) bool {
	return authority != nil && self.Mode == sidecar.EnclaveEgressNone && len(self.Signature) > 0 && authority.Verify(ctx, self.digest(), slices.Clone(self.Signature))
}

// Use the exact plan and tripwire from this pass. Keeping the base spends no admission budget.
// A report returned with an error records partial work and carries no release authorization.
func (self *Pass) Evaluate(ctx context.Context, fixtures []Fixture, eval Evaluation) (*Report, error) {
	if eval.Calibration == nil || eval.Check == nil {
		return nil, errors.New("incomplete held-out fixture runner")
	}
	report, err := self.Run(ctx, fixtures)
	if err != nil || report.Change == nil || len(report.Change.Edits) == 0 {
		return report, err
	}
	report.Measurement, err = eval.Calibration.MeasureImprovement(ctx, &harnessbench.ImprovementComparison{
		Provenance: eval.Provenance, Surface: self.Surface, Tripwire: self.Tripwire, Plan: report.Plan, Change: report.Change, Tasks: eval.Reserve, Parallel: eval.Parallel,
		Run: func(ctx context.Context, trial harnessbench.ImprovementTrial) (harnessbench.CalibrationObservation, error) {
			signed := SignedTrial{Pass: self.Id, Release: self.Surface.ReleaseHash, Mode: sidecar.EnclaveEgressNone, Trial: trial}
			signature, err := self.Authority.Sign(ctx, signed.digest())
			if err != nil {
				return harnessbench.CalibrationObservation{}, err
			}
			signed.Signature = signature
			if !signed.Verify(ctx, self.Authority) {
				return harnessbench.CalibrationObservation{}, errors.New("invalid held-out policy signature")
			}
			return eval.Check(ctx, signed)
		},
	})
	return report, err
}
