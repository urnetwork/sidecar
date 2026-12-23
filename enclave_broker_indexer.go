//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The network's indexer enclave from the shipped source (DESIGN-COMPUTE §11.10, §11.7 step 7, §48.13, §48.14; owner
// decisions 700 and 701): the setup's quote, and the tagged key its incarnation enrolls with.
//
//	who     an Owner's or Admin's device (the launcher's own rule) beside that person's own sign-in, which is what makes
//	        a tagged key: the app's, or the one-command token a person allows `ur`. The process that holds it runs the
//	        command and hands over the key alone (EnclaveKeyRelay). No device's credential makes one, so a host with no
//	        such way quotes no indexer, and asks nobody to approve one that could never enroll
//	size    the mailboxes the signed config names: one of each member, whose new mail the indexer receives whether they
//	        granted it anything or not, and each group's. Mail config that does not read gives no quote, since a count
//	        that is too low sells a room that cannot hold the mail
//	price   the catalog's hour for that room, its average month, and the 30 days it reserves, which the balance must hold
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

	"github.com/urnetwork/sidecar/protocol"
)

// ErrEnclaveIndexerUnavailable, with what stands in the way.
func enclaveIndexerRefusal(why string) error {
	return fmt.Errorf("%w: %s", ErrEnclaveIndexerUnavailable, why)
}

// Refuses an indexer this device could not finish: one that takes a store, or one whose key nobody here can make.
func (self *enclaveBrokerSource) indexerReady(store bool) error {
	if store {
		return enclaveIndexerRefusal("the network's store takes a volume that outlives its machine, and no pinned room has one")
	}
	if self.indexerKeys == nil {
		return enclaveIndexerRefusal("its key takes the sign-in of an Owner or Admin, which this host has no way to ask for")
	}
	return nil
}

// See EnclaveIndexerQuoteHost and the file header.
func (self *enclaveBrokerSource) QuoteIndexer(ctx context.Context, networkId Id, reserveMonth bool) (EnclaveIndexerQuote, error) {
	none := EnclaveIndexerQuote{}
	if err := self.indexerReady(false); err != nil {
		return none, err
	}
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
	if len(shapes) == 0 {
		return none, enclaveNoProvider()
	}
	rooms := DefaultEnclaveIndexerShapeSettings()
	room := EnclaveIndexerShapeFor(rooms, mailboxCount)
	index := slices.IndexFunc(shapes, func(shape *EnclaveShape) bool {
		return shape.Provider == EnclaveProviderCathedral && shape.ShapeId == room.ShapeId
	})
	if index < 0 {
		return none, fmt.Errorf("%w: %s", ErrEnclaveShapeUnoffered, room.ShapeId)
	}
	hour := shapes[index].HourNanoUsd
	reserve, err := DefaultComputeEnclaveMonthSettings().Quote(hour)
	if err != nil {
		return none, err
	}
	if rooms.MonthHourCount <= 0 || math.MaxInt64/rooms.MonthHourCount < hour {
		return none, ErrEnclaveIndexerUnavailable
	}
	quote := EnclaveIndexerQuote{
		Tier: tier, Provider: EnclaveProviderCathedral, Label: shapes[index].Label, Shape: room.ShapeId, MailboxCount: mailboxCount,
		MonthlyNanoUsd: uint64(rooms.MonthHourCount * hour), HourNanoUsd: hour, ReserveOptOut: !reserveMonth,
		// EnclaveShapes offers none without the policy's pins
		PinnedHost: true,
		Disclosure: "enclave:" + EnclaveProviderCathedral,
	}
	if reserveMonth {
		available, err := self.available(ctx)
		if err != nil {
			return none, err
		}
		quote.ReserveNanoUsd, quote.ReserveFunded = uint64(reserve), reserve <= available
	}
	return quote, ctx.Err()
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

// Has the signed-in Owner or Admin make the indexer's key, for an incarnation this device's config has admitted as the
// network's indexer and for its two tags alone.
func (self *enclaveBrokerSource) runIndexerKey(ctx context.Context, command *AdminCommand, request *enclaveAuthKeyRequest) ([]byte, error) {
	if err := self.indexerReady(false); err != nil {
		return nil, err
	}
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	tagId, indexer := request.indexerTagId()
	now := self.clock.Now().UnixMilli()
	admitted := func(sidecarId Id) bool {
		row, standing := state.standingSidecar(sidecarId, now)
		admission, ok := ConfigRowEnclaveAdmission(row)
		return standing && ok && !admission.Agents && admission.EnclaveTagId == tagId && !state.Suspended(sidecarId)
	}
	if !indexer || !slices.ContainsFunc(state.SidecarIds(), admitted) {
		return nil, fmt.Errorf("%w: a tagged key is made only for the network's admitted indexer enclave", ErrSidecarGateDenied)
	}
	return self.indexerKeys.RunAdminCommand(ctx, command)
}
