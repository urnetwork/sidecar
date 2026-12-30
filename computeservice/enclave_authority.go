// The deployment's own EnclaveBrokerAuthority (DESIGN-COMPUTE.md §11.6, §11.7, §11.11, §11.13, §14.2): what the broker's
// routes ask beside their own guards, answered from what this block verified itself.
//
//	launch     from an approval-capable device of the network's newest verified projection alone. An approved one shows
//	           the kind 19 action of exactly its enclave, incarnation, provider and shape, with a decision, whose signers
//	           and spend the route then checks (enclaveAuthorizeLaunch). A person's own start shows its effect key over
//	           its B, and is a device's of the sponsor's member, on the terms the last incarnation was approved on
//	keeper     of the network's mail indexer alone, from an Owner's or Admin's own device that approves for them, on the
//	           terms of the incarnation before it and on its chip; its cause, its number a week and the notice of it are
//	           enclave_indexer.go's. That it is the keeper a person chose stands in sealed settings, so only the device
//	           checks that. An agents' enclave has none here: its person starts it again
//	indexer    an Owner's or Admin's own device's alone, and only on an approval or as its keeper: a person's plain start
//	           would make a room that gets no key (enclave_indexer.go), so it is never made and charged
//	Community  refused a launch. Such a network keeps its configuration on its devices, and no proof of its approvals,
//	           spend or policy has a form this block can check. It may still end a room it has
//	the rest   a network's own rooms, under the guard's permission (enclaveBrokerInstallation.permits)
//
// The offer is the seller's current machine at the stored retail price, under the network's tier and the enclaves a new
// account may run (§9.11), with the launch's egress and the terms its charges are pinned to (enclave_charge_terms.go). A
// price that is no longer read and a block with no published catalog version offer nothing. Safe for concurrent use.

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

// §11.13's tier names, as sidecar.EnclaveTierLimits.For reads them.
const (
	enclaveTierPro  = "pro"
	enclaveTierTeam = "team"
)

// The ledger's own gates (model.DefaultComputeLedgerSettings).
func DefaultComputeEnclaveAuthoritySettings() *ComputeEnclaveAuthoritySettings {
	ledger := model.DefaultComputeLedgerSettings()
	return &ComputeEnclaveAuthoritySettings{NewAccountHold: ledger.EnclaveNewAccountWait, NewAccountEnclaveMaxCount: ledger.EnclaveNewAccountCpuCount}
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
	if caller == nil {
		return enclaveUnauthorized("no caller")
	}
	launch := check.Launch
	if launch == nil {
		// a read, a stop, a removal and a provisioning step need nothing of the configuration or the policy, so neither
		// one that lapsed nor a plan that ended keeps a person from ending a room
		if check.Current == nil || check.Current.Ref.NetworkId != caller.NetworkId {
			return enclaveUnauthorized("no room of the caller's network")
		}
		return ctx.Err()
	}
	if err := enclaveMayLaunch(caller, launch.GetRole()); err != nil {
		return err
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(launch.GetBootstrap(), self.formats())
	if err != nil {
		return enclaveUnauthorized("an unreadable bootstrap")
	}
	switch launch.GetStartAuthority() {
	case sidecar.EnclaveStartApproved:
		err = enclaveApprovedLaunch(launch, bootstrap)
	case sidecar.EnclaveStartPerson:
		if launch.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			return enclaveUnauthorized("an indexer's start with no approval")
		}
		err = enclaveUnapprovedStart(caller, check)
	case sidecar.EnclaveStartKeeper:
		if launch.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			return enclaveUnauthorized("nothing this block verifies names an agents' enclave's keeper")
		}
		err = enclaveUnapprovedStart(caller, check)
	default:
		err = enclaveUnauthorized("an unknown start")
	}
	return errors.Join(err, ctx.Err())
}

// Whether caller is a device that launches rooms of role at all, whatever the launch says.
func enclaveMayLaunch(caller *ComputeCaller, role protocol.EnclaveRole) error {
	if caller.Community || caller.Snapshot == nil || caller.Snapshot.Acl == nil {
		return enclaveUnauthorized("no verified configuration names the caller")
	}
	if !enclaveManager(caller, role) || !caller.Snapshot.Acl.ApprovalCapable(caller.SidecarId) {
		return enclaveUnauthorized("the device approves no such room in its network")
	}
	return nil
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

// Whether a person's device, or an enclave's keeper, starts the incarnation after the current one on the terms it ran on.
// The guard holds the device to the sponsor's member, and the route the price and egress to the current row's.
func enclaveUnapprovedStart(caller *ComputeCaller, check EnclaveBrokerCheck) error {
	key, err := sidecar.EnclaveStartEffectKey(check.Launch.GetStartAuthority(), check.Launch.GetBootstrap())
	current := check.Current
	if err != nil || key != check.EffectKey || check.Route != ComputeRouteEnclaveStart || current == nil ||
		current.Ref.NetworkId != caller.NetworkId || current.ShapeId != check.Launch.GetShape() || current.Role != check.Launch.GetRole() {
		return enclaveUnauthorized("a start on other terms than its enclave's")
	}
	return nil
}

// See EnclaveVerificationRefusal: a stop by the sponsor's device while it verifies the room refuses its evidence, and one
// of a keeper's start that hasn't run gives that start up.
func (self *ComputeEnclaveAuthority) RefusedEnclaveEvidence(ctx context.Context, caller *ComputeCaller, row *EnclaveRecord) bool {
	return caller != nil && row != nil && row.Ref.NetworkId == caller.NetworkId && row.SponsorSidecarId == caller.SidecarId && row.stopFailsStart()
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
	if check.Launch.GetStartAuthority() == sidecar.EnclaveStartKeeper {
		// "only on a machine whose chip identity an earlier incarnation of this enclave already used" (§11.7)
		current := check.Current
		offer.Kept, offer.KeeperMachineAllowed = true, current.ChipId != "" && current.ChipId == self.installation.chipId()
		offer.LossConfirmed, offer.SuspensionRecovered, err = self.installation.records.KeeperCause(ctx, current.Ref)
		if err != nil {
			return nil, err
		}
	}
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
	paid, err := self.installation.records.PaidLots(ctx, networkId)
	if err != nil {
		return 0, err
	}
	now := self.installation.engine.clock.Now()
	if paid == nil || paid.OldestTime == nil || now.Before(paid.OldestTime.Add(self.settings.NewAccountHold)) {
		return self.settings.NewAccountEnclaveMaxCount, nil
	}
	return 0, nil
}

// What an offer reads of the database beside the price list.
type enclaveOfferRecords interface {
	// Cathedral's newest stored read of each item it sells.
	LatestPriceReads(ctx context.Context) ([]*ComputeProviderPriceRead, error)
	// The newest published catalog version, 0 for none.
	CatalogVersion(ctx context.Context) (int64, error)
	// What the network has paid.
	PaidLots(ctx context.Context, networkId sidecar.Id) (*model.ComputePaidLots, error)
	// Whether a keeper's start after an incarnation rests on a loss, or on a balance's stop that may resume.
	KeeperCause(ctx context.Context, ref EnclaveIncarnation) (lost bool, balance bool, err error)
}

// See enclaveOfferRecords, over the engine's database.
type enclaveOfferDbRecords struct {
	engine   *ComputeEngine
	settings *ComputeBrokerSettings
}

func (self *enclaveOfferDbRecords) LatestPriceReads(ctx context.Context) ([]*ComputeProviderPriceRead, error) {
	db, err := self.engine.Env().Db()
	if err != nil {
		return nil, err
	}
	return NewComputeProviderStore(db, self.engine.providers.Settings()).LatestPriceReads(ctx, ComputeProviderIdCathedral)
}

func (self *enclaveOfferDbRecords) CatalogVersion(ctx context.Context) (int64, error) {
	db, err := self.engine.Env().Db()
	if err != nil {
		return 0, err
	}
	versions, err := NewComputeCatalogStore(db, self.settings).Newest(ctx, 1)
	if err != nil || len(versions) == 0 {
		return 0, err
	}
	return int64(versions[0].Version), nil
}

func (self *enclaveOfferDbRecords) PaidLots(ctx context.Context, networkId sidecar.Id) (*model.ComputePaidLots, error) {
	env := self.engine.Env()
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var paid *model.ComputePaidLots
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		paid, err = model.ComputePaidLotsInTx(env, ctx, tx, networkId)
		return err
	}, operator.DbReadOnly)
	return paid, err
}

func (self *enclaveOfferDbRecords) KeeperCause(ctx context.Context, ref EnclaveIncarnation) (bool, bool, error) {
	return NewEnclaveStore(self.engine.Env()).keeperCause(ctx, ref)
}

// The seller's machine as it is offered now.
type enclaveSellerOffer struct {
	shape               *ComputeProviderShape
	pricePerHourNanoUsd int64
	// The seller's terms, with no member.
	charge *EnclaveChargeTerms
}

// The seller's current machine of shapeId, its retail price an hour from the newest stored read, and that read. An error
// where nothing says where a room is made. The launch is held to the same machine and price again before money or a room
// (unaccepted).
func (self *enclaveBrokerInstallation) sellerOffer(ctx context.Context, shapeId string) (*enclaveSellerOffer, error) {
	engine := self.engine
	provider, err := engine.providers.Enabled(ctx, ComputeProviderIdCathedral)
	if err != nil || provider != self.provider {
		return nil, errors.Join(errors.New("enclave offer: the seller takes no new work"), err)
	}
	if _, err := self.provider.deployment(); err != nil {
		return nil, fmt.Errorf("enclave offer: %w", err)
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
	prices, err := self.prices()
	if err != nil {
		return nil, fmt.Errorf("enclave offer: %w", err)
	}
	hourly, cost, ok := enclaveSellerRate(ctx, prices, catalog, shape)
	if !ok {
		return nil, errors.New("enclave offer: the seller sells no such machine at a stored price")
	}
	reads, err := self.records.LatestPriceReads(ctx)
	if err != nil {
		return nil, err
	}
	version, err := self.records.CatalogVersion(ctx)
	if err != nil {
		return nil, err
	}
	if version <= 0 {
		return nil, errors.New("enclave offer: no catalog version is published")
	}
	charge := &EnclaveChargeTerms{CostPerHourNanoUsd: cost, CatalogVersion: version}
	for _, read := range reads {
		if read.Item == ComputeProviderPriceItemShape && read.ItemId == shapeId {
			charge.PriceRead = read.ReadHour().UnixMilli()
		}
	}
	if charge.PriceRead <= 0 {
		return nil, errors.New("enclave offer: the seller's price was never read")
	}
	return &enclaveSellerOffer{shape: shape, pricePerHourNanoUsd: hourly, charge: charge}, nil
}
