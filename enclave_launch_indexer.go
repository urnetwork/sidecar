//go:build !ios_extension && !sidecar_http

// The setup sheet and a brokered indexer create share the same verified
// mailbox count, room selection, role checks and reserve arithmetic.
package sidecar

import "context"

// A local provider of network mail estimates. The app cannot supply the count.
type EnclaveIndexerQuoteHost interface {
	QuoteIndexer(ctx context.Context, networkId Id, reserveMonth bool) (EnclaveIndexerQuote, error)
}

// Resolve the current room on the member's device. An unreadable existing
// designation cannot be mistaken for an empty network.
func (self *EnclaveLauncher) indexerOffer(ctx context.Context, review *EnclaveLaunchReview) (*EnclaveIndexerOffer, error) {
	host, ok := self.host.(EnclaveIndexerQuoteHost)
	if !ok {
		return nil, ErrEnclaveIndexerUnavailable
	}
	setup := &EnclaveIndexer{
		DeviceId: review.DeviceId, Clock: self.device.clock, State: self.state,
		Quote: func(ctx context.Context) (EnclaveIndexerQuote, error) {
			quote, err := host.QuoteIndexer(ctx, review.NetworkId, review.ReserveMonth)
			// the indexer of a network that keeps its own storage holds its store, on Pro without a compute plan
			// as on Community
			if limits, known := self.device.StorageLimits(); err == nil && known && limits.Tier == quote.Tier {
				quote.Tier = storageLimitsStoreTier(limits)
			}
			return quote, err
		},
	}
	if mail, ok := self.device.mail.Load().(*MailClient); ok {
		if binding, _, err := mail.bound(); err == nil {
			setup.Services = binding.IndexerServices
		}
	}
	offer, err := setup.offer(ctx, review.EnclaveId)
	if err != nil {
		return nil, err
	}
	if offer.NetworkId != review.NetworkId || offer.Quote.Provider != EnclaveProviderCathedral ||
		offer.Quote.ReserveOptOut == review.ReserveMonth {
		return nil, ErrEnclaveIndexerUnavailable
	}
	return offer, ctx.Err()
}

// Return only the verified brokered shape. A personal cloud has its own wizard.
func (self *EnclaveLauncher) IndexerShape(ctx context.Context) (string, error) {
	review := &EnclaveLaunchReview{EnclaveId: NewEnclaveId(), Role: "indexer", ReserveMonth: ComputeEnclaveReserveOn(nil, true, false)}
	if err := self.actor(review); err != nil {
		return "", err
	}
	if err := self.mailRole(review.Role); err != nil {
		return "", err
	}
	if err := self.mailReady(ctx, review); err != nil {
		return "", err
	}
	offer, err := self.indexerOffer(ctx, review)
	if err != nil {
		return "", err
	}
	return offer.Quote.Shape, nil
}
