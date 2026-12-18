// Synthetic operator sitting. Barriers order changes to the stop without elapsed-time assumptions.
package computeservice_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

// The primary can change while the signer prepares, waits for finality or records a step.
type testGammaSitting struct {
	paused       bool
	unreadable   bool
	waiting      model.ComputeGammaOpKind
	signed       model.ComputeGammaOpKind
	prepareCount int
	signatures   []model.ComputeGammaOpKind
	records      []model.ComputeGammaOpKind
	change       func(*computeservice.GammaPreparedStep)
}

// A failed read has no opinion. The signer must refuse anyway.
func (self *testGammaSitting) Standing(ctx context.Context) (bool, error) {
	if self.unreadable {
		return false, model.ErrComputeChainStopUnreadable
	}
	return self.paused, nil
}

// Simulate finality on the same call as signing, as a linked host does.
func (self *testGammaSitting) prepare(ctx context.Context, triple computeservice.GammaProviderTriple, amount int64, kind model.ComputeGammaOpKind) (*computeservice.GammaPreparedStep, error) {
	self.prepareCount++
	if self.waiting == kind {
		self.paused = true
	}
	step := &computeservice.GammaPreparedStep{
		Triple: triple,
		Kind:   kind,
		Quote:  &computeservice.GammaMintQuote{Head: 310, FeedBlock: 10, ImpactBasisPoints: 100},
		Spend:  &computeservice.GammaSpend{Netuid: triple.Netuid, Hotkey: triple.ApiKeyHotkey, Service: triple.ServiceHotkey, AmountUnits: 33},
		Sign: func(ctx context.Context) (*model.ComputeGammaOp, error) {
			self.signatures = append(self.signatures, kind)
			if self.signed == kind {
				self.paused = true
			}
			units := int64(33)
			return &model.ComputeGammaOp{Kind: kind, GammaUnits: &units}, nil
		},
	}
	if self.change != nil {
		self.change(step)
	}
	return step, nil
}

// No network or secret. The prepared steps use only the test configuration.
func (self *testGammaSitting) run(t *testing.T) error {
	t.Helper()
	return computeservice.GammaOperatorTopup(t.Context(), self, testGammaConfig(t), computeservice.DefaultGammaTreasurySettings(), computeservice.ComputeProviderIdEngy, 500, self.prepare, func(op *model.ComputeGammaOp) error {
		self.records = append(self.records, op.Kind)
		return nil
	})
}

// Every step already signed is recorded. A stop after signing cannot erase a spend.
func TestTopupStopsBetweenSteps(t *testing.T) {
	steps := []model.ComputeGammaOpKind{model.ComputeGammaOpBuy, model.ComputeGammaOpWithdrawal, model.ComputeGammaOpMint, model.ComputeGammaOpSpend}
	for i, kind := range steps {
		sitting := &testGammaSitting{signed: kind}
		err := sitting.run(t)
		if i+1 < len(steps) && !errors.Is(err, computeservice.ErrGammaPaymentPaused) || i+1 == len(steps) && err != nil {
			t.Fatalf("stop after %s: %v", kind, err)
		}
		if !slices.Equal(sitting.signatures, steps[:i+1]) || !slices.Equal(sitting.records, sitting.signatures) || sitting.prepareCount != i+1 {
			t.Fatalf("continued after %s: %+v", kind, sitting)
		}
	}
}

// Each of four independent preparation waits can outlast the primary decision.
func TestTopupChecksAfterAWait(t *testing.T) {
	for i, kind := range []model.ComputeGammaOpKind{model.ComputeGammaOpBuy, model.ComputeGammaOpWithdrawal, model.ComputeGammaOpMint, model.ComputeGammaOpSpend} {
		sitting := &testGammaSitting{waiting: kind}
		if err := sitting.run(t); !errors.Is(err, computeservice.ErrGammaPaymentPaused) || len(sitting.signatures) != i || !slices.Equal(sitting.records, sitting.signatures) {
			t.Fatalf("stop while preparing %s: %+v, %v", kind, sitting, err)
		}
	}
}

// A missing answer is never permission. The hotkey also checks after waiting for a finalized mint.
func TestSpendSignerRefusesWhileStopped(t *testing.T) {
	for _, sitting := range []*testGammaSitting{{paused: true}, {unreadable: true}} {
		if err := sitting.run(t); err == nil || sitting.prepareCount != 0 {
			t.Fatalf("started while stopped: %+v, %v", sitting, err)
		}
	}
	sitting := &testGammaSitting{}
	sitting.change = func(step *computeservice.GammaPreparedStep) {
		if step.Kind == model.ComputeGammaOpSpend {
			sitting.unreadable = true
		}
	}
	if err := sitting.run(t); !errors.Is(err, model.ErrComputeChainStopUnreadable) || len(sitting.signatures) != 3 {
		t.Fatalf("spent without checking: %+v, %v", sitting, err)
	}
}

// The chain's age and impact defaults are inclusive. Over either bound, another triple, or a partial
// spend refuses before the unsafe action.
func TestTopupRefusesUnsafeQuoteOrSpend(t *testing.T) {
	for _, change := range []func(*computeservice.GammaPreparedStep){
		func(step *computeservice.GammaPreparedStep) { step.Quote.FeedBlock-- },
		func(step *computeservice.GammaPreparedStep) { step.Quote.ImpactBasisPoints++ },
		func(step *computeservice.GammaPreparedStep) { step.Triple.Netuid++ },
		func(step *computeservice.GammaPreparedStep) { step.Spend.AmountUnits-- },
		func(step *computeservice.GammaPreparedStep) { step.Spend.Service[0]++ },
	} {
		sitting := &testGammaSitting{change: change}
		if err := sitting.run(t); err == nil || len(sitting.signatures) == sitting.prepareCount {
			t.Fatalf("signed despite changed terms: %+v, %v", sitting, err)
		}
	}
}
