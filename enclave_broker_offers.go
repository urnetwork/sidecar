//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the server sells for the source of a cloud computer (enclave_broker_source.go): the enclave_offers of its price
// list (GET /compute/tiers), which is absent or empty while no seller is on sale. The list is unsigned, so a row says what
// a room would cost and nothing about who could read it: the person's signed terms carry the seller, the shape and the
// price, which the broker holds the create to, and where a room runs and what it boots come from the signed policy alone
// (enclave_policy_line.go). No label and no CPU family is claimed for a room, since it shows no evidence of either
// (QD-1632).

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// One seller's row of the price list, as api writes it.
type enclaveRoomOffer struct {
	ShapeId        string `json:"shape_id"`
	Provider       string `json:"provider"`
	HourNanoUsd    int64  `json:"hour_nano_usd"`
	ReserveNanoUsd int64  `json:"reserve_nano_usd"`
}

// The machines the price list api answers now offers that this build may launch, in its order.
func (self *Sidecar) enclaveOffers(ctx context.Context) ([]*EnclaveShape, error) {
	compute, err := self.ComputeClient()
	if err != nil {
		return nil, err
	}
	tiers, err := compute.Tiers(ctx)
	if err != nil {
		return nil, err
	}
	offers, err := readEnclaveRoomOffers(tiers.PriceList)
	if err != nil {
		return nil, err
	}
	shapes := []*EnclaveShape{}
	for _, offer := range offers {
		shapes = append(shapes, &EnclaveShape{Provider: offer.Provider, ShapeId: offer.ShapeId, HourNanoUsd: offer.HourNanoUsd})
	}
	return shapes, nil
}

// The price list's enclave_offers. A seller this build doesn't know is left out; a row that doesn't read refuses the
// answer.
func readEnclaveRoomOffers(priceList json.RawMessage) ([]*enclaveRoomOffer, error) {
	list := struct {
		EnclaveOffers []*enclaveRoomOffer `json:"enclave_offers"`
	}{}
	if err := json.Unmarshal(priceList, &list); err != nil {
		return nil, ErrComputeServiceAnswer
	}
	offers := []*enclaveRoomOffer{}
	for _, offer := range list.EnclaveOffers {
		if offer == nil || !enclaveLaunchWord(offer.Provider) || !enclaveLaunchWord(offer.ShapeId) || offer.HourNanoUsd <= 0 ||
			slices.ContainsFunc(offers, func(prior *enclaveRoomOffer) bool {
				return prior.Provider == offer.Provider && prior.ShapeId == offer.ShapeId
			}) {
			return nil, ErrComputeServiceAnswer
		}
		if offer.Provider == EnclaveProviderCathedral {
			offers = append(offers, offer)
		}
	}
	return offers, nil
}

// What the network's balance has free for a month set aside now, in nano-USD, 0 for an account that can't pay.
func (self *Sidecar) enclaveBalanceAvailable(ctx context.Context) (int64, error) {
	compute, err := self.ComputeClient()
	if err != nil {
		return 0, err
	}
	balance, err := compute.Balance(ctx)
	if err != nil || !balance.State.CanPay() {
		return 0, err
	}
	return max(balance.AvailableNanoUsd, 0), nil
}
