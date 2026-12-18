// Synthetic operator sitting. Barriers order changes to the stop without elapsed-time assumptions.
package computeservice_test

import (
	"context"
	"errors"
	"slices"
	"strings"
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
	coldkey := testGammaAccount(1)
	step := &computeservice.GammaPreparedStep{
		MintColdkey: coldkey,
		Triple:      triple,
		Kind:        kind,
		Quote:       &computeservice.GammaMintQuote{Head: 310, FeedBlock: 10, ImpactBasisPoints: 100},
		Spend:       &computeservice.GammaSpend{Netuid: triple.Netuid, Hotkey: triple.ApiKeyHotkey, Service: triple.ServiceHotkey, AmountUnits: 33},
		Sign: func(ctx context.Context) (*model.ComputeGammaOp, error) {
			self.signatures = append(self.signatures, kind)
			if self.signed == kind {
				self.paused = true
			}
			units := int64(33)
			receipt := &model.ComputeGammaOp{Kind: kind, GammaUnits: &units}
			if kind == model.ComputeGammaOpWithdrawal || kind == model.ComputeGammaOpMint {
				receipt.Coldkey = coldkey[:]
			}
			return receipt, nil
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

// Neither an absent destination nor another account, including a provider's own hotkey, may
// receive the withdrawal or own the mint. Earlier signatures remain accounted for.
func TestGammaVenueWithdrawsOnlyToTheColdkey(t *testing.T) {
	steps := []model.ComputeGammaOpKind{model.ComputeGammaOpBuy, model.ComputeGammaOpWithdrawal, model.ComputeGammaOpMint, model.ComputeGammaOpSpend}
	for _, index := range []int{1, 2} {
		for _, destination := range []computeservice.GammaAccountId{{}, testGammaAccount(2), testGammaAccount(3), testGammaAccount(7)} {
			sitting := &testGammaSitting{change: func(step *computeservice.GammaPreparedStep) {
				if step.Kind == steps[index] {
					step.MintColdkey = destination
				}
			}}
			if err := sitting.run(t); err == nil || !slices.Equal(sitting.signatures, steps[:index]) || !slices.Equal(sitting.records, sitting.signatures) {
				t.Fatalf("unsafe %s, signed %v, recorded %v, error %v", steps[index], sitting.signatures, sitting.records, err)
			}
		}
	}
}

// A crossed receipt needs reconciliation even when preparation named the right account.
func TestTopupStopsOnAnotherColdkeyReceipt(t *testing.T) {
	steps := []model.ComputeGammaOpKind{model.ComputeGammaOpBuy, model.ComputeGammaOpWithdrawal, model.ComputeGammaOpMint, model.ComputeGammaOpSpend}
	for _, index := range []int{1, 2} {
		sitting := &testGammaSitting{change: func(step *computeservice.GammaPreparedStep) {
			if step.Kind == steps[index] {
				sign := step.Sign
				step.Sign = func(ctx context.Context) (*model.ComputeGammaOp, error) {
					receipt, err := sign(ctx)
					receipt.Coldkey[0]++
					return receipt, err
				}
			}
		}}
		if err := sitting.run(t); err == nil || !slices.Equal(sitting.records, steps[:index+1]) || !slices.Equal(sitting.signatures, sitting.records) {
			t.Fatalf("continued after a mismatched %s receipt, signed %v, recorded %v, error %v", steps[index], sitting.signatures, sitting.records, err)
		}
	}
}

// A zero address has a valid encoding but cannot authorize a missing destination.
func TestGammaVenueRejectsEmptyColdkey(t *testing.T) {
	text := strings.Replace(testGammaConfigText(), testGammaAccount(1).Ss58(), testGammaAccount(0).Ss58(), 1)
	config, err := computeservice.ParseGammaTreasuryConfig([]byte(text), nil)
	if err != nil {
		return
	}
	sitting := &testGammaSitting{}
	err = computeservice.GammaOperatorTopup(t.Context(), sitting, config, computeservice.DefaultGammaTreasurySettings(),
		computeservice.ComputeProviderIdEngy, 500, sitting.prepare, func(*model.ComputeGammaOp) error { return nil })
	if err == nil || sitting.prepareCount != 0 {
		t.Fatalf("empty account reached preparation %d times, error %v", sitting.prepareCount, err)
	}
}
