//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The network's mail indexer in a cloud computer (DESIGN-COMPUTE §11.10, §11.7 step 7, §48.13, §48.14; owner decisions
// 700, 1491 and 1499): the same rooms at the same price as for agents.
//
//	who     an Owner's or Admin's device (the launcher's own rule). What else decides whether one is offered is the
//	        setup's (EnclaveIndexer.offer): the plan, that no indexer stands yet, and who can read the mail there
//	its key a single-use one that the device asks for with its own proof, by the enclave and the incarnation alone. The
//	        server finds for itself that the enclave was approved and that incarnation let in
//	size    the mailboxes the signed config names: one of each member, whose new mail the indexer receives whether they
//	        granted it anything or not, and each group's. Mail config that does not read gives no quote, since a count
//	        that is too low sells a room that cannot hold the mail. One that moved while it was read is read again
//	        (Sidecar.MailGroupInboxes)
//	price   the price list's hour for that room, its average month, and the 30 days it sets aside unless the person
//	        declines that, which the balance must hold
//	store   never. A Community network's indexer holds its store, on a volume that outlives the incarnation, and the
//	        signed policy pins none (§5.4, §11.9), so on Community the setup offers an always-on device
//
// Everything else of a launch is the agents' enclave's (enclave_broker_source.go).

package sidecar

import (
	"context"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var _ EnclaveIndexerKeyMinter = (*enclaveBrokerSource)(nil)

// ErrEnclaveIndexerUnavailable, with what stands in the way.
func enclaveIndexerRefusal(why string) error {
	return fmt.Errorf("%w: %s", ErrEnclaveIndexerUnavailable, why)
}

// Refuses an indexer this device could not finish: one that takes a store.
func (self *enclaveBrokerSource) indexerReady(store bool) error {
	if store {
		return enclaveIndexerRefusal("the network's store takes a volume that outlives its machine, and no pinned room has one")
	}
	return nil
}

// See EnclaveIndexerQuoteHost and the file header.
func (self *enclaveBrokerSource) QuoteIndexer(ctx context.Context, networkId Id, reserveMonth bool) (EnclaveIndexerQuote, error) {
	none := EnclaveIndexerQuote{}
	tier, err := self.tier(ctx)
	if err != nil {
		return none, fmt.Errorf("%w: the network's plan: %w", ErrEnclaveIndexerUnavailable, err)
	}
	if err := self.indexerReady(tier == storageTierCommunity); err != nil {
		return none, err
	}
	if tier != enclaveTierPro && tier != enclaveTierTeam {
		return none, enclaveIndexerRefusal("the network's plan is not known yet")
	}
	state, err := self.state()
	if err != nil {
		return none, err
	}
	if state.NetworkId() != networkId {
		return none, ErrEnclaveIndexerUnavailable
	}
	mailboxCount, err := self.mailboxCount(ctx, state)
	if err != nil {
		return none, fmt.Errorf("%w: %w", ErrEnclaveIndexerUnavailable, err)
	}
	shapes, err := self.EnclaveShapes(ctx)
	if err != nil {
		return none, err
	}
	quote, err := enclaveIndexerQuoteOf(shapes, mailboxCount, reserveMonth)
	if err != nil {
		return none, err
	}
	quote.Tier, quote.Disclosure = tier, self.device.enclaveDisclosureLine(quote.Provider)
	if reserveMonth {
		available, err := self.available(ctx)
		if err != nil {
			return none, err
		}
		quote.ReserveFunded = 0 <= available && quote.ReserveNanoUsd <= uint64(available)
	}
	return quote, ctx.Err()
}

// The room among shapes that mailboxCount mailboxes need, and what it costs. shapes are only those whose host the current
// policy pins (EnclaveShapes).
func enclaveIndexerQuoteOf(shapes []*EnclaveShape, mailboxCount int, reserveMonth bool) (EnclaveIndexerQuote, error) {
	none := EnclaveIndexerQuote{}
	if len(shapes) == 0 {
		return none, enclaveNoProvider()
	}
	shapeId := EnclaveIndexerShapeFor(nil, mailboxCount).ShapeId
	index := slices.IndexFunc(shapes, func(shape *EnclaveShape) bool {
		return shape.Provider == EnclaveProviderCathedral && shape.ShapeId == shapeId
	})
	if index < 0 {
		return none, fmt.Errorf("%w: %s", ErrEnclaveShapeUnoffered, shapeId)
	}
	hourNanoUsd := shapes[index].HourNanoUsd
	monthNanoUsd, err := DefaultComputeEnclaveMonthSettings().Quote(hourNanoUsd)
	if err != nil || math.MaxInt64/cloudPriceMonthHours < hourNanoUsd {
		return none, ErrEnclaveIndexerUnavailable
	}
	quote := EnclaveIndexerQuote{
		Provider: EnclaveProviderCathedral, Label: shapes[index].Label, Shape: shapeId, MailboxCount: mailboxCount, PinnedHost: true,
		MonthlyNanoUsd: uint64(hourNanoUsd * cloudPriceMonthHours), HourNanoUsd: hourNanoUsd, ReserveOptOut: !reserveMonth,
	}
	if reserveMonth {
		quote.ReserveNanoUsd = uint64(monthNanoUsd)
	}
	return quote, nil
}

// The mailboxes the network's mail takes: a member's each, and each group's. The groups are read only where the
// network has mail config, since at mail setup it may have none yet.
func (self *enclaveBrokerSource) mailboxCount(ctx context.Context, state *ConfigState) (int, error) {
	acl, err := state.Acl()
	if err != nil {
		return 0, err
	}
	count := len(state.MemberIds())
	if !slices.ContainsFunc(acl.Rows().GetRepos(), func(repo *protocol.AclRepo) bool {
		return repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG && mailRepoStands(repo)
	}) {
		return count, nil
	}
	groups, err := self.groupInboxes(ctx)
	if err != nil {
		return 0, err
	}
	return count + len(groups), nil
}

// See EnclaveIndexerKeyMinter: this device's own proof, for an incarnation that its config has admitted as the network's
// indexer enclave alone.
func (self *enclaveBrokerSource) MintIndexerKey(ctx context.Context, enclaveId Id, incarnation uint64, lifetime time.Duration) (*AuthKey, error) {
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	now, tagId := self.clock.Now().UnixMilli(), EnclaveIdTagAtom(enclaveId)
	if enclaveId == (Id{}) || state == nil || !slices.ContainsFunc(state.SidecarIds(), func(sidecarId Id) bool {
		row, standing := state.standingSidecar(sidecarId, now)
		admission, ok := ConfigRowEnclaveAdmission(row)
		return standing && ok && !admission.Agents && admission.EnclaveTagId == tagId && !state.Suspended(sidecarId)
	}) {
		return nil, fmt.Errorf("%w: an indexer's key is made only for the network's admitted indexer enclave", ErrSidecarGateDenied)
	}
	return self.mintIndexer(ctx, enclaveId, incarnation, lifetime)
}
