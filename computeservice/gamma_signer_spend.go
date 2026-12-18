// QD-1637 and QD-1738. A single operator sitting owns its signatures. There is no automatic spender.
// The host prepares one action, including all waits, and the primary is read again immediately before
// signing. A completed action is recorded even if a stop raced its signature.
package computeservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/model"
)

// A refused signature cannot be retried without reading the primary again.
var ErrGammaPaymentPaused = errors.New("payments paused")

// The only stop authority here is a fresh primary read.
type GammaPaymentStop interface {
	Standing(ctx context.Context) (bool, error)
}

// The venue and signer host returns a single prepared action. Sign must sign immediately, before
// waiting for acceptance or finality. A retry requires fresh preparation and a new stop check.
type GammaPreparedStep struct {
	Triple GammaProviderTriple
	Kind   model.ComputeGammaOpKind
	// The public destination of a prepared withdrawal or the account performing this mint.
	MintColdkey GammaAccountId
	// The simulation before buying or minting, measured at the same finalized block as the feed.
	Quote *GammaMintQuote
	Spend *GammaSpend
	Sign  func(ctx context.Context) (*model.ComputeGammaOp, error)
}

// A future or absent price and a price older than the configured chain bound are refused.
type GammaMintQuote struct {
	Head              uint64
	FeedBlock         uint64
	ImpactBasisPoints int64
}

// Only the linked operator host can prepare and sign. Neither the scheduler nor a broker owns this hook.
type GammaPrepareStep func(ctx context.Context, triple GammaProviderTriple, amountNanoUsd int64, kind model.ComputeGammaOpKind) (*GammaPreparedStep, error)

// Check even before accessing a signing host. A missing stop reader also refuses.
func GammaCheckPayment(ctx context.Context, stop GammaPaymentStop) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if stop == nil {
		return model.ErrComputeChainStopUnreadable
	}
	paused, err := stop.Standing(ctx)
	if err != nil {
		return fmt.Errorf("payment stop unavailable: %w", err)
	}
	if paused {
		return ErrGammaPaymentPaused
	}
	return ctx.Err()
}

// Sign exactly one prepared step. In particular a spend signed by K_P checks its own stop after
// waiting for the mint to finalize. Nothing else may wait between that check and signing.
func (self *GammaPreparedStep) sign(ctx context.Context, stop GammaPaymentStop, triple GammaProviderTriple, kind model.ComputeGammaOpKind, minted int64, settings *GammaTreasurySettings) (*model.ComputeGammaOp, error) {
	if self == nil || self.Kind != kind || self.Sign == nil || self.Triple != triple {
		return nil, errors.New("the prepared action does not match the operator top-up")
	}
	if kind == model.ComputeGammaOpSpend {
		spend := self.Spend
		if spend == nil || spend.Netuid != triple.Netuid || spend.Hotkey != triple.ApiKeyHotkey || spend.Service != triple.ServiceHotkey || minted <= 0 || spend.AmountUnits != uint64(minted) {
			return nil, errors.New("spend must empty this mint at the configured service")
		}
	}
	if kind == model.ComputeGammaOpBuy || kind == model.ComputeGammaOpMint {
		quote := self.Quote
		if quote == nil || quote.FeedBlock == 0 || quote.Head < quote.FeedBlock || quote.Head-quote.FeedBlock > settings.PriceFeedMaxAgeBlocks {
			return nil, errors.New("missing or stale TAO price")
		}
		if quote.ImpactBasisPoints < 0 || quote.ImpactBasisPoints > settings.MintImpactMaxBasisPoints {
			return nil, errors.New("mint price impact outside the configured bound")
		}
	}
	if err := GammaCheckPayment(ctx, stop); err != nil {
		return nil, err
	}
	op, err := self.Sign(ctx)
	if err != nil || op == nil || op.Kind != kind {
		return nil, errors.New("signature outcome uncertain, reconcile before another sitting")
	}
	return op, nil
}

// Each mint sets its cap as part of the mint. Spend empties this sitting's deposit. No step retries
// automatically, including after an uncertain write or a completed signature whose record failed.
func GammaOperatorTopup(ctx context.Context, stop GammaPaymentStop, config *GammaTreasuryConfig, settings *GammaTreasurySettings, provider ComputeProviderId, amountNanoUsd int64, prepare GammaPrepareStep, record func(*model.ComputeGammaOp) error) error {
	if err := GammaCheckPayment(ctx, stop); err != nil {
		return err
	}
	if config == nil || settings == nil || amountNanoUsd <= 0 || prepare == nil || record == nil {
		return errors.New("top-up requires a configured provider, amount and linked operator host")
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	triple, err := config.Triple(provider)
	if err != nil {
		return err
	}
	mintColdkey, ok := config.MintColdkey()
	if !ok || mintColdkey == (GammaAccountId{}) {
		return errors.New("a gamma top-up requires a configured mint coldkey")
	}
	var minted int64
	for _, kind := range []model.ComputeGammaOpKind{model.ComputeGammaOpBuy, model.ComputeGammaOpWithdrawal, model.ComputeGammaOpMint, model.ComputeGammaOpSpend} {
		if err := GammaCheckPayment(ctx, stop); err != nil {
			return fmt.Errorf("before %s: %w", kind, err)
		}
		step, err := prepare(ctx, *triple, amountNanoUsd, kind)
		if err != nil {
			return fmt.Errorf("%s could not be prepared", kind)
		}
		usesColdkey := kind == model.ComputeGammaOpWithdrawal || kind == model.ComputeGammaOpMint
		if usesColdkey && (step == nil || step.MintColdkey != mintColdkey) {
			return fmt.Errorf("%s requires the configured mint coldkey", kind)
		}
		op, err := step.sign(ctx, stop, *triple, kind, minted, settings)
		if err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		// A completed operation remains auditable even if its receipt differs from the prepared step.
		wrongAccount := usesColdkey && !bytes.Equal(op.Coldkey, mintColdkey[:])
		if err := record(op); err != nil {
			return fmt.Errorf("%s completed, check its record before another sitting: %w", kind, err)
		}
		if wrongAccount {
			return fmt.Errorf("%s receipt names a different account, reconcile before another sitting", kind)
		}
		if kind == model.ComputeGammaOpMint && op.GammaUnits != nil {
			minted = *op.GammaUnits
		}
	}
	return nil
}
