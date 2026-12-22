//go:build sidecar_testhooks

// The broker's adapter of a stand-in seller whose models speak Messages or Responses, the server half of
// infer_provider_form_testhooks.go's device half: no seller this build registers speaks either API until
// DESIGN-SECOND-PASS.md entry 20's frontier routes, and only those APIs report a cache write's lifetimes apart, which
// entry 25's charges are priced by (§50.11). It is engy's adapter, under engy's slug, but for two things: a model is
// signed for on its own API's path, one the policy lists, and a receipt on that path is read as the device's half reads
// it. The authorization, the settlement, its pricing and the ledger past it are the release's.

package computeservice

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/urnetwork/sidecar"
)

// What ComputeFormProviderForTest builds on.
type ComputeFormProviderTestArgs struct {
	// Each model's API by the model part of its canonical names: Messages or Responses. A model not here keeps Chat
	// Completions.
	Apis map[string]sidecar.InferApiForm
	// The key its receipts on those APIs are signed under.
	ReceiptKey ed25519.PublicKey
}

// The constructor of the stand-in's adapter, for ComputeEngineTestDeps.Adapters under engy's slug.
func ComputeFormProviderForTest(args *ComputeFormProviderTestArgs) (ComputeProviderConstructor, error) {
	if args == nil || len(args.Apis) == 0 || len(args.ReceiptKey) != ed25519.PublicKeySize {
		return nil, errors.New("form provider: its models' APIs and its receipt key")
	}
	paths := map[string]string{}
	for model, api := range args.Apis {
		switch {
		case model != "" && api == sidecar.InferApiMessages:
			paths[model] = "/v1/messages"
		case model != "" && api == sidecar.InferApiResponses:
			paths[model] = "/v1/responses"
		default:
			return nil, fmt.Errorf("form provider: model %q on %q", model, api)
		}
	}
	receiptKey := args.ReceiptKey
	return func(providerArgs *ComputeProviderArgs) (ComputeProvider, error) {
		engy, err := newEngyProvider(providerArgs, DefaultComputeEngySettings())
		if err != nil {
			return nil, err
		}
		return &computeFormProvider{engyProvider: engy, paths: maps.Clone(paths), receiptKey: receiptKey}, nil
	}, nil
}

// See the file header.
type computeFormProvider struct {
	*engyProvider
	paths      map[string]string
	receiptKey ed25519.PublicKey
}

// The policy's entry for modelId on its API's path.
func (self *computeFormProvider) DirectTarget(modelId string) (*ComputeDirectTarget, error) {
	path, ok := self.paths[modelId]
	if !ok {
		return self.engyProvider.DirectTarget(modelId)
	}
	return computeDirectTargetFromPolicy(self.args.Policy(), ComputeProviderIdEngy, modelId, http.MethodPost, path)
}

// The usage a receipt vouches for: a form receipt's, else engy's own.
func (self *computeFormProvider) VerifyReceipt(receipt []byte, bodyHash []byte) (*ComputeUsage, error) {
	parsed, counts, err := sidecar.InferFormReceiptReadForTest(receipt, self.receiptKey, bodyHash)
	if err != nil {
		usage, engyErr := self.engyProvider.VerifyReceipt(receipt, bodyHash)
		if engyErr != nil {
			return nil, errors.Join(err, engyErr)
		}
		return usage, nil
	}
	charge, err := sidecar.InferEngyNanoGamma(parsed.ChargedMicro, self.settings.Engy)
	if err != nil {
		return nil, fmt.Errorf("form provider: %w", err)
	}
	return &ComputeUsage{
		State: ComputeUsageFinished, ModelId: parsed.Model, ChargeNanoGamma: charge, ZeroRetention: parsed.Zdr, RequestId: parsed.RequestId,
		InputTokens: counts.InputTokens, OutputTokens: counts.OutputTokens, CachedInputTokens: counts.CachedTokens,
		ReasoningTokens: counts.ReasoningTokens, CacheWriteTokens: counts.CacheWriteTokens, CacheWriteLongTokens: counts.CacheWriteLongTokens,
	}, nil
}

// engy's lookup by nonce or hash, whose counts name one write lifetime: a finished call on one of the other two APIs is
// settled from its receipt alone, so its lookup errs, which leaves the call pending rather than priced at the wrong
// lifetime.
func (self *computeFormProvider) DirectUsage(ctx context.Context, nonce []byte, bodyHash []byte) (*ComputeUsage, error) {
	usage, err := self.engyProvider.DirectUsage(ctx, nonce, bodyHash)
	if err != nil || usage == nil || usage.State != ComputeUsageFinished {
		return usage, err
	}
	for model := range self.paths {
		if target, err := self.DirectTarget(model); err == nil && target.ProviderModelId == usage.ModelId {
			return nil, errors.New("form provider: the lookup states no write lifetimes")
		}
	}
	return usage, nil
}
