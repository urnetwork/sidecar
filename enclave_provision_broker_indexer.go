//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A broker's room as the network's mail indexer (DESIGN-COMPUTE §11.10; owner decisions 1491 and 1499): the same rooms at
// the same price as for agents, in the size that the network's mailboxes need, with 30 days set aside in advance unless the
// person declines that. What else decides whether one is offered is the setup's (EnclaveIndexer.offer): the member's role,
// the plan, that no indexer stands yet, and who can read the mail there.

package sidecar

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var _ EnclaveIndexerQuoteHost = (*enclaveRoomHost)(nil)
var _ EnclaveIndexerKeyMinter = (*enclaveRoomHost)(nil)

// The price of a room for the network's mail now, from the same offers and pins as any other.
func (self *enclaveRoomHost) QuoteIndexer(ctx context.Context, networkId Id, reserveMonth bool) (EnclaveIndexerQuote, error) {
	none := EnclaveIndexerQuote{}
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return none, err
	}
	limits, known := self.device.StorageLimits()
	if !known || state.NetworkId() != networkId {
		return none, ErrEnclaveIndexerUnavailable
	}
	mailboxCount, err := enclaveIndexerMailboxCount(state)
	if err != nil {
		return none, err
	}
	shapes, err := self.EnclaveShapes(ctx)
	if err != nil {
		return none, err
	}
	quote, err := enclaveIndexerQuoteOf(shapes, mailboxCount, reserveMonth)
	if err != nil {
		return none, err
	}
	quote.Tier, quote.Disclosure = limits.Tier, self.device.enclaveDisclosureLine(quote.Provider)
	if !reserveMonth {
		return quote, nil
	}
	compute, err := self.device.ComputeClient()
	if err != nil {
		return none, err
	}
	balance, err := compute.Balance(ctx)
	if err != nil {
		return none, err
	}
	quote.ReserveFunded = balance.State.CanPay() && quote.ReserveNanoUsd <= uint64(max(balance.AvailableNanoUsd, 0))
	return quote, nil
}

// The room among shapes that mailboxCount mailboxes need, and what it costs. shapes are only those whose host the current
// policy pins (EnclaveShapes).
func enclaveIndexerQuoteOf(shapes []*EnclaveShape, mailboxCount int, reserveMonth bool) (EnclaveIndexerQuote, error) {
	none := EnclaveIndexerQuote{}
	if len(shapes) == 0 {
		return none, &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
	}
	shapeId := EnclaveIndexerShapeFor(nil, mailboxCount).ShapeId
	index := slices.IndexFunc(shapes, func(shape *EnclaveShape) bool {
		return shape.Provider == EnclaveProviderCathedral && shape.ShapeId == shapeId
	})
	if index < 0 {
		return none, ErrEnclaveShapeUnoffered
	}
	hourNanoUsd := shapes[index].HourNanoUsd
	monthNanoUsd, err := DefaultComputeEnclaveMonthSettings().Quote(hourNanoUsd)
	if err != nil || math.MaxInt64/cloudPriceMonthHours < hourNanoUsd {
		return none, ErrEnclaveIndexerUnavailable
	}
	quote := EnclaveIndexerQuote{
		Provider: EnclaveProviderCathedral, Shape: shapeId, MailboxCount: mailboxCount, PinnedHost: true,
		MonthlyNanoUsd: uint64(hourNanoUsd * cloudPriceMonthHours), HourNanoUsd: hourNanoUsd, ReserveOptOut: !reserveMonth,
	}
	if reserveMonth {
		quote.ReserveNanoUsd = uint64(monthNanoUsd)
	}
	return quote, nil
}

// The mailboxes that the network's log holds, which is what the indexer is sized for.
func enclaveIndexerMailboxCount(state *ConfigState) (int, error) {
	acl, err := state.Acl()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, repo := range acl.Rows().GetRepos() {
		if repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILBOX && mailRepoStands(repo) {
			count += 1
		}
	}
	return count, nil
}

// See EnclaveIndexerKeyMinter: this device's own proof, for the enclave it had approved.
func (self *enclaveRoomHost) MintIndexerKey(ctx context.Context, enclaveId Id, incarnation uint64, lifetime time.Duration) (*AuthKey, error) {
	return (&cloudDeviceInviteMinter{sidecar: self.device}).MintIndexerKey(ctx, enclaveId, incarnation, lifetime)
}
