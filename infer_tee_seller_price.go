//go:build !ios_extension && !sidecar_http

// A seller's own price, read by the device (DESIGN-COMPUTE §5.4, §6.6.1; D-TEE-9, QD-2130; INTEGRATION's TEE-8). The
// catalog's prices come from the broker, so one that would change where a run starts is compared with the list its
// seller publishes at the address the signed policy pins, fetched over the device's own TLS session in the evidence
// tunnel. The broker sees that list's host, sizes and times, as for evidence.
//
// Each seller writes its list its own way, so each needs a reader of its own, approved with the seller. None is
// approved yet, and nothing here reads a price that a seller signs: no form for one is settled. Until a reader is
// registered no run leaves the seller its model names, and the picker shows no other seller's price.
package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// Finds one offer's price in its seller's list. It errs where the list doesn't name that offer exactly once.
type inferTeeSellerPriceReader func(list []byte, providerModelId string, offer inferTeeOffer) (InferOfferTier, error)

// The approved readers, by the seller's slug in the signed policy.
var inferTeeSellerPriceReaders = map[string]inferTeeSellerPriceReader{}

// The current verified policy.
type inferTeeSellerPolicy interface {
	PolicyCurrent() (*ComputePolicy, error)
}

// The sellers' own prices, as this device reads them.
type inferTeeSellerPrices struct {
	settings *InferTeeSettings
	policy   inferTeeSellerPolicy
	dialer   attestTlsDialer
	readers  map[string]inferTeeSellerPriceReader
}

// The price source over readers; nil where there are none, so nothing is ever compared.
func newInferTeeSellerPrice(settings *InferTeeSettings, policy inferTeeSellerPolicy, dialer attestTlsDialer, readers map[string]inferTeeSellerPriceReader) inferTeeSellerPrice {
	if settings == nil || policy == nil || dialer == nil || len(readers) == 0 {
		return nil
	}
	prices := &inferTeeSellerPrices{settings: settings, policy: policy, dialer: dialer, readers: readers}
	return prices.read
}

// See inferTeeSellerPrice. The address is the current policy's, never the catalog's.
func (self *inferTeeSellerPrices) read(ctx context.Context, offer inferTeeOffer) (InferOfferTier, error) {
	policy, err := self.policy.PolicyCurrent()
	if err != nil {
		return InferOfferTier{}, err
	}
	seller := policy.Provider(offer.provider)
	reader := self.readers[offer.provider]
	if seller == nil || seller.PriceList == nil || reader == nil {
		return InferOfferTier{}, fmt.Errorf("the policy and this build name no price list to read for %q", offer.provider)
	}
	model := seller.Model(offer.model)
	if model == nil || model.Weights != offer.weights {
		return InferOfferTier{}, errors.New("the policy no longer pins this offer")
	}
	list, err := attestTunnelGet(ctx, self.dialer, "https://"+seller.PriceList.Host+seller.PriceList.Path,
		self.settings.SellerPriceTimeout, self.settings.SellerPriceMaxByteCount)
	if err != nil {
		return InferOfferTier{}, err
	}
	return reader(list, model.ProviderModelId, offer)
}
