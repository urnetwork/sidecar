// The broker's own authority over the newest signed policy: what a deployment installs (ComputeEnclaveInstallation.Policy).
// It opens nothing by itself. A room starts only while this release enables Cathedral here and its gate is recorded, its
// credentials stand, its hourly price was read, and the policy pins its host, its chip and the image the request names.
//
// What it proves, and what it can't:
//
//   - The caller. The guard and the installation's own check have held the caller to the network's signed state: an
//     untagged, consented device that may sign settings, the enclave's sponsor or an admin for what an admin may do.
//   - A creation, and any change of shape or price. The person's approval, which the route verifies against the same
//     state (enclaveAuthorizeLaunch).
//   - A person's own start, and a keeper's (QD-2076). They carry no approval. The broker takes them only from a device
//     that could give one, for an unchanged profile, and for a keeper only on the chip an earlier incarnation used. Which
//     device is the keeper stands in the member's sealed settings, which no server reads: the device checks that itself.
//   - The disclosure. The device asks for it before it files a creation (§2.8); no server reads who acknowledged what.
//   - A Community network keeps its log where no server reads it (D-CACL-9), so no approval of its can be checked, and it
//     is refused. The price list offers it no room (handler/compute_tiers.go).
//   - The network's indexer. That role is never given a machine the broker chose (§11.10): the signed policy pins the
//     host and the chip, so the broker has no choice here. Only an Owner's or Admin's own untagged device starts it, and
//     without an approval only as the enclave's keeper (enclave_indexer.go). The server checks that device, and before
//     the room gets its key also the device's own signed admission in the network's log. That it is the chosen keeper,
//     only the device checks, so the Owners and Admins are told which device started it.
package computeservice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The broker can't authorize the request. The route answers the caller with its own refusal, never with this.
var errEnclaveAuthority = errors.New("the enclave request is not authorized")

// §11.13's tier names, as sidecar.EnclaveTierLimits.For reads them.
const (
	enclaveTierPro  = "pro"
	enclaveTierTeam = "team"
)

// See the file header. Safe for concurrent use.
type enclavePolicyAuthority struct {
	engine   *ComputeEngine
	policy   func() *sidecar.ComputePolicy
	settings *ComputeBrokerSettings
	records  enclaveAuthorityRecords
	// The caller's verified state, by which a device that may approve is one that may start.
	spend func(caller *ComputeCaller) (sidecar.SpendState, error)
}

// What the offer reads of the database: the provider's stored prices, the catalog's version, the account's allowance and
// the enclave's own row.
type enclaveAuthorityRecords interface {
	// Cathedral's reads of shapeId since the time given, up to now.
	PriceReads(ctx context.Context, shapeId string, since time.Time, now time.Time) ([]*ComputeProviderPriceRead, error)
	// The newest published catalog version, 0 for none.
	CatalogVersion(ctx context.Context) (int64, error)
	// The most CPU enclaves the network's account carries at once, 0 for no bound of the account's.
	AccountCpuMaxCount(ctx context.Context, networkId sidecar.Id) (int, error)
	// The terms an incarnation started under, nil for none.
	Terms(ctx context.Context, ref EnclaveIncarnation) (*EnclaveTerms, error)
	// Whether an incarnation the balance stopped may run again.
	BalanceRestart(ctx context.Context, ref EnclaveIncarnation) (bool, error)
}

// See enclaveAuthorityRecords, over the engine's database.
type enclaveAuthorityDbRecords struct {
	engine   *ComputeEngine
	settings *ComputeBrokerSettings
	store    *EnclaveStore
}

func (self *enclaveAuthorityDbRecords) PriceReads(ctx context.Context, shapeId string, since time.Time, now time.Time) ([]*ComputeProviderPriceRead, error) {
	db, err := self.engine.Env().Db()
	if err != nil {
		return nil, err
	}
	reads, err := NewComputeProviderStore(db, self.engine.providers.Settings()).PriceReads(ctx, ComputeProviderIdCathedral,
		since.UTC().Truncate(time.Hour), now.Add(time.Hour))
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(reads, func(read *ComputeProviderPriceRead) bool {
		return read.Item != ComputeProviderPriceItemShape || read.ItemId != shapeId || read.ReadTime.Before(since)
	}), nil
}

func (self *enclaveAuthorityDbRecords) CatalogVersion(ctx context.Context) (int64, error) {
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

func (self *enclaveAuthorityDbRecords) AccountCpuMaxCount(ctx context.Context, networkId sidecar.Id) (int, error) {
	allowance, err := controller.ComputeEnclaveAllowanceOf(self.engine.Env(), ctx, self.settings.ledger(), networkId)
	if err != nil {
		return 0, err
	}
	return allowance.CpuEnclaveMaxCount, nil
}

func (self *enclaveAuthorityDbRecords) Terms(ctx context.Context, ref EnclaveIncarnation) (*EnclaveTerms, error) {
	return self.store.Terms(ctx, ref)
}

func (self *enclaveAuthorityDbRecords) BalanceRestart(ctx context.Context, ref EnclaveIncarnation) (bool, error) {
	return self.store.balanceRestart(ctx, ref)
}

var _ EnclaveBrokerAuthority = (*enclavePolicyAuthority)(nil)
var _ EnclaveVerificationRefusal = (*enclavePolicyAuthority)(nil)

// Where the policy says Cathedral's rooms are made now.
func (self *enclavePolicyAuthority) placement() (*CathedralPlacement, error) {
	policy := self.policy()
	if policy == nil {
		return nil, fmt.Errorf("%w: no compute policy is held", errEnclaveAuthority)
	}
	now := self.engine.clock.Now()
	pins, err := policy.EnclavePins(sidecar.EnclaveProviderCathedral, now)
	if err != nil {
		return nil, err
	}
	placement := &CathedralPlacement{DedicatedHotel: pins.Host, ChipId: pins.AmdChipId, ImageSha256s: map[string]string{}}
	for _, image := range policy.EnclaveImages(sidecar.EnclaveProviderCathedral, now) {
		placement.ImageSha256s[image.Version] = image.Sha256
	}
	return placement, nil
}

// See EnclaveBrokerAuthority and the file header.
func (self *enclavePolicyAuthority) AuthorizeEnclave(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck) error {
	if ctx.Err() != nil || caller == nil {
		return errEnclaveAuthority
	}
	launch := check.Launch
	if launch == nil {
		// a read, a stop, a removal and a provisioning step need nothing of the policy, so a lapsed one never keeps a
		// person from ending a room
		if check.Current == nil || check.Current.Ref.NetworkId != caller.NetworkId {
			return errEnclaveAuthority
		}
		return nil
	}
	if caller.Community || !enclaveManager(caller, launch.GetRole()) {
		return errEnclaveAuthority
	}
	if launch.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && launch.GetStartAuthority() == sidecar.EnclaveStartPerson {
		// its room would get no key (enclave_indexer.go), so it is never made and charged
		return errEnclaveAuthority
	}
	switch launch.GetStartAuthority() {
	case sidecar.EnclaveStartApproved:
		return nil
	case sidecar.EnclaveStartPerson, sidecar.EnclaveStartKeeper:
		state, err := self.spend(caller)
		if err != nil || check.Current == nil || !state.ApprovalCapable(caller.SidecarId, caller.MemberId) {
			return errEnclaveAuthority
		}
		return nil
	}
	return errEnclaveAuthority
}

// A device that can't take what it was shown in the room asks for its end while it is still attesting: a failure, which
// costs nothing, and never a stop a keeper could start again.
func (self *enclavePolicyAuthority) RefusedEnclaveEvidence(ctx context.Context, caller *ComputeCaller, record *EnclaveRecord) bool {
	return caller != nil && record != nil && record.State == enclaveAttesting && record.Ref.NetworkId == caller.NetworkId &&
		record.SponsorSidecarId == caller.SidecarId
}

// The image B names is one the policy pins, by the version and by the digest B carries as its payload root, and the
// deployment makes rooms from exactly it, on the policy's host and chip.
func (self *enclavePolicyAuthority) authorizeDeployment(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck, deployment *CathedralEnclaveProviderSettings) error {
	if check.Launch == nil || deployment == nil {
		return errEnclaveAuthority
	}
	placement, err := self.placement()
	if err != nil {
		return err
	}
	formats := deployment.Formats
	if formats == nil {
		formats = sidecar.DefaultEnclaveFormatSettings()
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(check.Launch.GetBootstrap(), formats)
	if err != nil {
		return errEnclaveAuthority
	}
	digest, pinned := placement.ImageSha256s[bootstrap.GetImageVersion()]
	if !pinned || digest != hex.EncodeToString(bootstrap.GetPayloadRootSha256()) ||
		!enclaveDeploymentPinned(deployment, placement, bootstrap.GetImageVersion()) {
		return errEnclaveAuthority
	}
	return ctx.Err()
}

// Whether the deployment makes rooms from exactly the image placement pins as imageVersion, on placement's host and
// chip.
func enclaveDeploymentPinned(deployment *CathedralEnclaveProviderSettings, placement *CathedralPlacement, imageVersion string) bool {
	digest, pinned := placement.ImageSha256s[imageVersion]
	return pinned && strings.HasSuffix(deployment.RoomImages[imageVersion], "@sha256:"+digest) &&
		deployment.DedicatedHotel == placement.DedicatedHotel && deployment.ChipId == placement.ChipId
}

// Cathedral's offer of the shape a launch names: its own current machine, the retail price of the provider's newest
// stored read, and what the incarnation's charges will be made by.
func (self *enclavePolicyAuthority) EnclaveOffer(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck) (*EnclaveBrokerOffer, error) {
	launch := check.Launch
	if launch == nil || caller == nil || caller.Community {
		return nil, errEnclaveAuthority
	}
	priced, err := self.priced(ctx, launch.GetShape())
	if err != nil {
		return nil, err
	}
	accountCpuMaxCount, err := self.records.AccountCpuMaxCount(ctx, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	placement := priced.placement
	offer := &EnclaveBrokerOffer{
		Shape: priced.shape, PricePerHourNanoUsd: priced.hourNanoUsd, Tier: enclaveTierPro, AccountCpuMaxCount: accountCpuMaxCount,
		Kept: launch.GetStartAuthority() == sidecar.EnclaveStartKeeper,
		Terms: &EnclaveTerms{
			MemberId: caller.MemberId, CatalogVersion: priced.catalogVersion, PriceRead: priced.priceRead,
			CostPerHourNanoUsd: priced.costHourNanoUsd, ChipId: placement.ChipId,
		},
	}
	if caller.Snapshot != nil && caller.Snapshot.Config.TeamNetwork() {
		offer.Tier = enclaveTierTeam
	}
	if launch.GetStartAuthority() == sidecar.EnclaveStartApproved {
		offer.Egress, err = enclaveActionEgress(launch.GetAction())
		return offer, err
	}
	previous := check.Current
	if previous == nil {
		return nil, errEnclaveAuthority
	}
	offer.Egress = previous.Egress
	if offer.Kept {
		terms, err := self.records.Terms(ctx, previous.Ref)
		if err != nil {
			return nil, err
		}
		// "only on a machine whose chip identity an earlier incarnation of this enclave already used" (§11.7)
		offer.KeeperMachineAllowed = terms != nil && terms.ChipId == placement.ChipId
		if previous.State == enclaveStopped {
			offer.SuspensionRecovered, err = self.records.BalanceRestart(ctx, previous.Ref)
			if err != nil {
				return nil, err
			}
		}
	}
	return offer, nil
}

// A shape Cathedral sells now, where the policy places it, at the retail price of the provider's newest stored read.
type enclavePricedShape struct {
	placement       *CathedralPlacement
	shape           *ComputeProviderShape
	hourNanoUsd     int64
	costHourNanoUsd int64
	priceRead       int64
	catalogVersion  int64
}

// The policy's placement and shapeId's price now, for any network: an error where the policy pins none, Cathedral is
// off, ungated or offers no such shape, no price of it was read or no catalog version is published.
func (self *enclavePolicyAuthority) priced(ctx context.Context, shapeId string) (*enclavePricedShape, error) {
	placement, err := self.placement()
	if err != nil {
		return nil, err
	}
	shape, err := self.shape(ctx, shapeId)
	if err != nil {
		return nil, err
	}
	now := self.engine.clock.Now()
	source := DefaultComputePriceListSourceSettings()
	since := now.Add(-source.ShapeReadMaxAge)
	reads, err := self.records.PriceReads(ctx, shape.ShapeId, since, now)
	if err != nil {
		return nil, err
	}
	var newest *ComputeProviderPriceRead
	for _, read := range reads {
		if newest == nil || newest.ReadTime.Before(read.ReadTime) {
			newest = read
		}
	}
	if newest == nil {
		return nil, fmt.Errorf("%w: no price of %s was read", errEnclaveAuthority, shape.ShapeId)
	}
	rows := model.ComputePriceListEnclaves(computePriceListReadOffers([]*ComputeProviderPriceRead{newest}, since), self.settings.ledger(), source.List)
	cost, err := computeNanoGammaToNanoUsd(newest.HourNanoGamma, newest.GammaNanoUsd)
	if err != nil || cost <= 0 || len(rows) != 1 {
		return nil, fmt.Errorf("%w: %s has no price", errEnclaveAuthority, shape.ShapeId)
	}
	version, err := self.records.CatalogVersion(ctx)
	if err != nil {
		return nil, err
	}
	if version <= 0 {
		return nil, fmt.Errorf("%w: no catalog version is published", errEnclaveAuthority)
	}
	return &enclavePricedShape{
		placement: placement, shape: shape, hourNanoUsd: rows[0].HourNanoUsd, costHourNanoUsd: cost,
		priceRead: newest.ReadTime.UnixMilli(), catalogVersion: version,
	}, nil
}

// Cathedral's machine for shapeId now, while the provider is enabled and gated here. A copy.
func (self *enclavePolicyAuthority) shape(ctx context.Context, shapeId string) (*ComputeProviderShape, error) {
	provider, err := self.engine.providers.Enabled(ctx, ComputeProviderIdCathedral)
	if err != nil {
		return nil, err
	}
	catalog, err := provider.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	var found *ComputeProviderShape
	for _, shape := range catalog.Shapes {
		if shape != nil && shape.ShapeId == shapeId {
			if found != nil {
				return nil, errEnclaveAuthority
			}
			copied := *shape
			found = &copied
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%w: cathedral offers no such shape", errEnclaveAuthority)
	}
	return found, nil
}

// The egress the person approved. The route verifies the action itself afterwards, and refuses one that says otherwise.
func enclaveActionEgress(stored []byte) (sidecar.EnclaveEgressMode, error) {
	action, err := sidecar.ParseStoredCanonicalAction(stored)
	if err != nil {
		return "", errEnclaveAuthority
	}
	switch bridge.BridgeEgressMode(action.Action.GetEgressMode()) {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
		return sidecar.EnclaveEgressAuto, nil
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		return sidecar.EnclaveEgressExits, nil
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		return sidecar.EnclaveEgressNone, nil
	}
	return "", errEnclaveAuthority
}
