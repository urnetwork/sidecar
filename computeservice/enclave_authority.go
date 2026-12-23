// The deployment's own EnclaveBrokerAuthority (DESIGN-COMPUTE.md §11.6, §11.7, §11.11, §11.13, §14.2): what the broker's
// routes ask beside their own guards, answered from what this block verified itself.
//
//	launch     from an approval-capable device of the network's newest verified projection alone. An approved one shows
//	           the kind 19 action of exactly its enclave, incarnation, provider and shape, with a decision, whose signers
//	           and spend the route then checks (enclaveAuthorizeLaunch). A person's own start shows its effect key over
//	           its B, and is a device's of the sponsor's member, on the terms the last incarnation was approved on
//	keeper     refused. Which device a member named as an enclave's keeper is in their sealed settings, and the machines an
//	           enclave ran on are kept nowhere this block reads, so nothing here can certify a restart no person asks for
//	Community  refused. Such a network keeps its configuration on its devices, and no proof of its approvals, spend or
//	           policy has a form this block can check
//	the rest   a network's own rooms, under the guard's permission (enclaveBrokerInstallation.permits)
//
// The offer is the seller's current machine at the stored retail price, under the network's tier and the enclaves a new
// account may run (§9.11), with the launch's egress and the terms its charges are pinned to (enclave_charge_terms.go).
// Never a keeper's placement or a suspension's recovery, which it cannot certify. Safe for concurrent use.

package computeservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the authority refuses with, its reason after it. It names no network, enclave or device.
var ErrEnclaveUnauthorized = errors.New("enclave: not authorized")

// The network's tier in words EnclaveTierLimits.For knows: "pro" and "team", and any other for Community's limits.
type ComputeEnclaveTierSource func(ctx context.Context, networkId sidecar.Id) (string, error)

// The gates of §9.11 this authority applies.
type ComputeEnclaveAuthoritySettings struct {
	// How long after its first successful payment an account is new: 24 hours.
	NewAccountHold time.Duration
	// The enclaves a new account runs at once: 1.
	NewAccountEnclaveMaxCount int
}

// The defaults, the only place one is set.
func DefaultComputeEnclaveAuthoritySettings() *ComputeEnclaveAuthoritySettings {
	return &ComputeEnclaveAuthoritySettings{NewAccountHold: 24 * time.Hour, NewAccountEnclaveMaxCount: 1}
}

// See the file header.
type ComputeEnclaveAuthority struct {
	tier     ComputeEnclaveTierSource
	settings *ComputeEnclaveAuthoritySettings
	// The broker it was installed in, whose seller, prices and database the offer reads. Until then every launch is
	// refused.
	installation *enclaveBrokerInstallation
}

var _ EnclaveBrokerAuthority = (*ComputeEnclaveAuthority)(nil)
var _ EnclaveVerificationRefusal = (*ComputeEnclaveAuthority)(nil)
var _ EnclaveAgentOffers = (*ComputeEnclaveAuthority)(nil)

// An authority for one installation. Nil settings take DefaultComputeEnclaveAuthoritySettings.
func NewComputeEnclaveAuthority(tier ComputeEnclaveTierSource, settings *ComputeEnclaveAuthoritySettings) (*ComputeEnclaveAuthority, error) {
	if settings == nil {
		settings = DefaultComputeEnclaveAuthoritySettings()
	}
	if tier == nil || settings.NewAccountHold <= 0 || settings.NewAccountEnclaveMaxCount <= 0 {
		return nil, ErrEnclaveInvalid
	}
	return &ComputeEnclaveAuthority{tier: tier, settings: settings}, nil
}

func enclaveUnauthorized(reason string) error {
	return fmt.Errorf("%w: %s", ErrEnclaveUnauthorized, reason)
}

// See EnclaveBrokerAuthority.
func (self *ComputeEnclaveAuthority) AuthorizeEnclave(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck) error {
	if caller == nil || caller.Community || caller.Snapshot == nil || caller.Snapshot.Acl == nil {
		return enclaveUnauthorized("no verified configuration names the caller")
	}
	launch := check.Launch
	if launch == nil {
		if check.Current == nil || check.Current.Ref.NetworkId != caller.NetworkId {
			return enclaveUnauthorized("no room of the caller's network")
		}
		return ctx.Err()
	}
	if caller.Tagged() || !caller.Snapshot.Acl.ApprovalCapable(caller.SidecarId) {
		return enclaveUnauthorized("the device approves nothing in its network")
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(launch.GetBootstrap(), self.formats())
	if err != nil {
		return enclaveUnauthorized("an unreadable bootstrap")
	}
	switch launch.GetStartAuthority() {
	case sidecar.EnclaveStartApproved:
		err = enclaveApprovedLaunch(launch, bootstrap)
	case sidecar.EnclaveStartPerson:
		err = enclavePersonStart(caller, check)
	case sidecar.EnclaveStartKeeper:
		err = enclaveUnauthorized("nothing this block verifies names an enclave's keeper")
	default:
		err = enclaveUnauthorized("an unknown start")
	}
	return errors.Join(err, ctx.Err())
}

func (self *ComputeEnclaveAuthority) formats() *sidecar.EnclaveFormatSettings {
	if self.installation != nil && self.installation.formats != nil {
		return self.installation.formats
	}
	return sidecar.DefaultEnclaveFormatSettings()
}

// Whether launch shows an approval of exactly its own effect. The route verifies the decisions and spends them.
func enclaveApprovedLaunch(launch *protocol.EnclaveCreateRequest, bootstrap *protocol.EnclaveBootstrap) error {
	action, err := sidecar.ParseStoredCanonicalAction(launch.GetAction())
	if err != nil || action.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) || len(launch.GetDecisions()) == 0 {
		return enclaveUnauthorized("no approval of an enclave")
	}
	fields := action.Action.GetEnclave()
	label := sidecar.ComputeLabel(fields.GetLabel())
	if !bytes.Equal(fields.GetEnclaveId(), bootstrap.GetEnclaveId()) || fields.GetIncarnation() != bootstrap.GetIncarnation() ||
		fields.GetProvider() != sidecar.EnclaveProviderCathedral || fields.GetShape() != launch.GetShape() ||
		label != "" && label != sidecar.ComputeLabelNone {
		return enclaveUnauthorized("an approval of another enclave, incarnation, provider, shape or label")
	}
	return nil
}

// Whether a person's device starts the incarnation after the current one on the terms it ran on. The guard holds the
// device to the sponsor's member, and the route the price and egress to the current row's.
func enclavePersonStart(caller *ComputeCaller, check EnclaveBrokerCheck) error {
	key, err := sidecar.EnclaveStartEffectKey(sidecar.EnclaveStartPerson, check.Launch.GetBootstrap())
	current := check.Current
	if err != nil || key != check.EffectKey || check.Route != ComputeRouteEnclaveStart || current == nil ||
		current.Ref.NetworkId != caller.NetworkId || current.ShapeId != check.Launch.GetShape() || current.Role != check.Launch.GetRole() {
		return enclaveUnauthorized("a start on other terms than its enclave's")
	}
	return nil
}

// See EnclaveVerificationRefusal: a stop by the sponsor's device while it verifies the room refuses its evidence.
func (self *ComputeEnclaveAuthority) RefusedEnclaveEvidence(ctx context.Context, caller *ComputeCaller, row *EnclaveRecord) bool {
	return caller != nil && row != nil && row.Ref.NetworkId == caller.NetworkId && row.SponsorSidecarId == caller.SidecarId && row.State == enclaveAttesting
}

// See EnclaveBrokerAuthority.
func (self *ComputeEnclaveAuthority) EnclaveOffer(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck) (*EnclaveBrokerOffer, error) {
	if caller == nil || caller.MemberId == (sidecar.Id{}) || check.Launch == nil {
		return nil, ErrEnclaveInvalid
	}
	egress, err := enclaveLaunchEgress(check)
	if err != nil {
		return nil, err
	}
	offer, err := self.AgentEnclaveOffer(ctx, caller.NetworkId, check.Launch.GetShape())
	if err != nil {
		return nil, err
	}
	offer.Egress, offer.Charge.MemberId = egress, caller.MemberId
	return offer, nil
}

// See EnclaveAgentOffers.
func (self *ComputeEnclaveAuthority) AgentEnclaveOffer(ctx context.Context, networkId sidecar.Id, shapeId string) (*EnclaveBrokerOffer, error) {
	if self.installation == nil {
		return nil, ErrEnclaveInvalid
	}
	seller, err := self.installation.sellerOffer(ctx, shapeId)
	if err != nil {
		return nil, err
	}
	tier, err := self.tier(ctx, networkId)
	if err != nil {
		return nil, err
	}
	if tier == "" {
		return nil, errors.New("enclave offer: the network's tier is unnamed")
	}
	accountMax, err := self.accountMaxCount(ctx, networkId)
	if err != nil {
		return nil, err
	}
	return &EnclaveBrokerOffer{
		Shape: seller.shape, PricePerHourNanoUsd: seller.pricePerHourNanoUsd, Tier: tier, AccountCpuMaxCount: accountMax,
		Charge: seller.charge,
	}, ctx.Err()
}

// The default egress the approval names, or for a start with none the current incarnation's.
func enclaveLaunchEgress(check EnclaveBrokerCheck) (sidecar.EnclaveEgressMode, error) {
	if check.Launch.GetStartAuthority() != sidecar.EnclaveStartApproved {
		if check.Current == nil {
			return "", ErrEnclaveInvalid
		}
		return check.Current.Egress, nil
	}
	action, err := sidecar.ParseStoredCanonicalAction(check.Launch.GetAction())
	if err != nil {
		return "", ErrEnclaveInvalid
	}
	switch bridge.BridgeEgressMode(action.Action.GetEgressMode()) {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
		return sidecar.EnclaveEgressAuto, nil
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		return sidecar.EnclaveEgressExits, nil
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		return sidecar.EnclaveEgressNone, nil
	}
	return "", ErrEnclaveInvalid
}

// §9.11's enclaves for a new account, 0 for one past it: until a day after its first unreversed payment.
func (self *ComputeEnclaveAuthority) accountMaxCount(ctx context.Context, networkId sidecar.Id) (int, error) {
	env := self.installation.engine.Env()
	db, err := env.Db()
	if err != nil {
		return 0, err
	}
	var paid *model.ComputePaidLots
	if err := db.Tx(ctx, func(tx operator.DbTx) error {
		paid, err = model.ComputePaidLotsInTx(env, ctx, tx, networkId)
		return err
	}, operator.DbReadOnly); err != nil {
		return 0, err
	}
	now := self.installation.engine.clock.Now()
	if paid == nil || paid.OldestTime == nil || now.Before(paid.OldestTime.Add(self.settings.NewAccountHold)) {
		return self.settings.NewAccountEnclaveMaxCount, nil
	}
	return 0, nil
}

// The seller's machine as it is offered now.
type enclaveSellerOffer struct {
	shape               *ComputeProviderShape
	pricePerHourNanoUsd int64
	// The seller's terms, with no member.
	charge *EnclaveChargeTerms
}

// The seller's current machine of shapeId, its retail price an hour from the newest stored read, and that read. The
// launch is held to the same machine and price again before money or a room (unaccepted).
func (self *enclaveBrokerInstallation) sellerOffer(ctx context.Context, shapeId string) (*enclaveSellerOffer, error) {
	engine := self.engine
	provider, err := engine.providers.Enabled(ctx, ComputeProviderIdCathedral)
	if err != nil || provider != self.provider {
		return nil, errors.Join(errors.New("enclave offer: the seller takes no new work"), err)
	}
	catalog, err := provider.Catalog(ctx)
	if err != nil || catalog == nil || catalog.Provider != provider.Id() {
		return nil, errors.Join(errors.New("enclave offer: the seller's catalog does not read"), err)
	}
	var shape *ComputeProviderShape
	for _, machine := range catalog.Shapes {
		if machine != nil && machine.ShapeId == shapeId {
			copied := *machine
			shape = &copied
		}
	}
	db, err := engine.Env().Db()
	if err != nil || db == nil {
		return nil, errors.Join(errors.New("enclave offer: no database"), err)
	}
	prices, err := NewComputePriceListSource(&ComputePriceListSourceArgs{Db: db, Registry: engine.providers, Settings: self.settings, Clock: engine.clock})
	if err != nil {
		return nil, err
	}
	hourly, cost, ok := enclaveSellerRate(ctx, prices, catalog, shape)
	if !ok {
		return nil, errors.New("enclave offer: the seller sells no such machine at a stored price")
	}
	reads, err := NewComputeProviderStore(db, engine.providers.Settings()).LatestPriceReads(ctx, ComputeProviderIdCathedral)
	if err != nil {
		return nil, err
	}
	charge := &EnclaveChargeTerms{CostPerHourNanoUsd: cost}
	for _, read := range reads {
		if read.Item == ComputeProviderPriceItemShape && read.ItemId == shapeId {
			charge.PriceRead = read.ReadHour().UnixMilli()
		}
	}
	versions, err := NewComputeCatalogStore(db, self.settings).Newest(ctx, 1)
	if err != nil {
		return nil, err
	}
	if 0 < len(versions) {
		charge.CatalogVersion = int64(versions[0].Version)
	}
	if charge.PriceRead <= 0 {
		return nil, errors.New("enclave offer: the seller's price was never read")
	}
	return &enclaveSellerOffer{shape: shape, pricePerHourNanoUsd: hourly, charge: charge}, nil
}
