// QD-2125. An adapter supplies seller claims alongside its ordinary model read.
// Only the device can confirm a seller price or prove where a verified chip is.
package computeservice

import (
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Keep seller-supplied text out of the log.
const computeCatalogClaimsReason = "stale TEE seller claims"

// Omit malformed display text rather than rewriting a seller's claim.
func computeCatalogClaim(text string, limit int) string {
	if len(text) > limit || strings.TrimSpace(text) != text || !utf8.ValidString(text) || strings.IndexFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	return text
}

// Publish the interactive prices already determined for this version, including
// the confirmed cache price. Only a TEE offer may carry placement claims or batch.
func computeCatalogClaims(row *protocol.InferCatalogModel, offer *ComputeProviderModel, provider *sidecar.ComputePolicyProvider, gammaNanoUsd int64, args *computeCatalogBuildArgs) {
	row.Tiers = []*protocol.InferCatalogTier{{
		Name:                         "interactive",
		InputNanoUsdPerMillion:       row.GetInputNanoUsdPerMillion(),
		OutputNanoUsdPerMillion:      row.GetOutputNanoUsdPerMillion(),
		CachedInputNanoUsdPerMillion: row.GetCachedInputNanoUsdPerMillion(),
	}}
	if row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE || provider == nil || offer == nil {
		return
	}

	settings := args.InferSettings
	if settings == nil {
		settings = sidecar.DefaultInferSettings()
	}
	row.Region = computeCatalogClaim(offer.Region, settings.NameMaxByteCount)
	if offer.Holder != "" {
		row.Holder = "anonymous"
		if offer.Holder == "custodian" {
			if name := computeCatalogClaim(offer.Custodian, settings.NameMaxByteCount); name != "" {
				row.Holder = offer.Holder
				row.Custodian = name
			}
		}
	}

	// Never infer quantization from the model name, or substitute the policy's
	// weights for a missing or conflicting offer.
	pin := provider.Model(row.GetModel())
	if pin == nil || pin.ProviderModelId != offer.ModelId || pin.Weights == "" || pin.Weights != offer.Weights {
		return
	}
	row.Weights = offer.Weights
	batch := offer.Batch
	if batch == nil || batch.WindowSeconds <= 0 || batch.WindowSeconds > math.MaxInt64/int64(time.Second) ||
		batch.InputNanoGammaPerMillion == nil || batch.OutputNanoGammaPerMillion == nil || batch.CachedInputNanoGammaPerMillion == nil {
		return
	}
	prices := &ComputeProviderModel{
		InputNanoGammaPerMillion:       *batch.InputNanoGammaPerMillion,
		OutputNanoGammaPerMillion:      *batch.OutputNanoGammaPerMillion,
		CachedInputNanoGammaPerMillion: *batch.CachedInputNanoGammaPerMillion,
	}
	input, output, cached, err := computeCatalogRetailPrices(prices, gammaNanoUsd, args.Settings.ledger())
	if err != nil {
		return
	}
	row.Tiers = append(row.Tiers, &protocol.InferCatalogTier{
		Name: "batch", WindowSeconds: batch.WindowSeconds,
		InputNanoUsdPerMillion:       input,
		OutputNanoUsdPerMillion:      output,
		CachedInputNanoUsdPerMillion: cached,
	})
}

// An hourly prune can remove stale seller claims, never add a new offer or
// reprice the existing version. An excluded place, the row's or the one the
// seller names now, stays on it: without a place the device would use it.
// Return nil when nothing needs to change.
func computeCatalogStaleClaims(row *protocol.InferCatalogModel, offer *ComputeProviderModel, provider *sidecar.ComputePolicyProvider, gammaNanoUsd int64, args *computeCatalogBuildArgs) *protocol.InferCatalogModel {
	if row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
		return nil
	}
	current := proto.Clone(row).(*protocol.InferCatalogModel)
	current.Weights, current.Holder, current.Custodian, current.Region = "", "", "", ""
	computeCatalogClaims(current, offer, provider, gammaNanoUsd, args)
	place := ""
	for _, claim := range []string{current.GetRegion(), row.GetRegion()} {
		if sidecar.InferTeePlaceExcluded(claim) {
			place = claim
		}
	}
	if place == "" && row.GetWeights() == "" && row.GetHolder() == "" && row.GetCustodian() == "" && row.GetRegion() == "" && len(row.GetTiers()) <= 1 ||
		proto.Equal(current, row) {
		return nil
	}
	current.Weights, current.Holder, current.Custodian, current.Region = "", "", "", place
	current.Tiers = current.Tiers[:1]
	if proto.Equal(current, row) {
		return nil
	}
	return current
}
