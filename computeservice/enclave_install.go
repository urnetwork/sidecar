// Explicit C3 composition. A broker has neither a default authority nor
// a deployment switch of its own. Its adapters come from this block's
// provider registry, and all paid operations use the current primary.
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math"
	"net/url"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// Independently verify current release, host, chip, image, policy,
// measurement where required, disclosure of command access and role. A Community
// launch needs positive device-side owner and signed policy proof. This
// callback sees the broker's committed adapter inputs in memory only.
type EnclaveDeploymentCheck func(context.Context, *ComputeCaller, EnclaveBrokerCheck, *CathedralEnclaveProviderSettings) error

// All inputs must come from the installation, never an HTTP caller.
// The immutable charge source is independent of admission evidence.
type ComputeEnclaveInstallation struct {
	// The newest verified policy. Given with no Authority, the engine fills the four below with its own
	// (enclave_authority.go): what a deployment gives, which opens nothing until the provider is enabled and gated, its
	// credentials stand and the policy pins its host, chip and images.
	Policy func() *sidecar.ComputePolicy

	Authority   EnclaveBrokerAuthority
	Attribution EnclaveFirstIntervalAttribution
	// A blank deployment or missing check cannot authorize a new room.
	Cathedral           *CathedralEnclaveProviderSettings
	AuthorizeDeployment EnclaveDeploymentCheck
}

// A provider and registry belonging to this block. Existing VMs can
// still be cleaned up when this seller cannot accept new work.
type enclaveBrokerInstallation struct {
	engine              *ComputeEngine
	provider            *CathedralEnclaveProvider
	settings            *ComputeBrokerSettings
	authorizeDeployment EnclaveDeploymentCheck
	formats             *sidecar.EnclaveFormatSettings
	// A test's price list over synthetic reads, in place of the engine's database.
	testPrices *ComputePriceListSource
	// A test's answer for a hosted caller's own rows, in place of hostedPermission, which a test of the root's rules
	// holds (config_enclave_test.go).
	testPermission func(caller *ComputeCaller, check EnclaveBrokerCheck) bool
}

// The C3 group never gates unrelated services. Independent link checks
// protect both the adapter inputs and the routes that use that adapter.
func (engine *ComputeEngine) enclaveHostReady(installation *ComputeEnclaveInstallation) bool {
	return installation != nil && (installation.Policy != nil && installation.Authority == nil || installation.Authority != nil && installation.Attribution != nil) &&
		engine.deps.AuthState != nil &&
		engine.GroupLinked(ComputeMigrationGroupC1) && engine.GroupLinked(ComputeMigrationGroupC2) && engine.GroupLinked(ComputeMigrationGroupC3) &&
		engine.host.Redis != nil
}

// Copy nested values at the host boundary and for every deployment
// check. A mutable provider configuration is never shared with a caller.
func enclaveDeploymentCopy(settings *CathedralEnclaveProviderSettings) *CathedralEnclaveProviderSettings {
	if settings == nil {
		return nil
	}
	clone := *settings
	clone.RoomImages = maps.Clone(settings.RoomImages)
	clone.StateWords = maps.Clone(settings.StateWords)
	clone.Templates = make([]*ComputeCathedralTemplate, len(settings.Templates))
	for i, template := range settings.Templates {
		if template != nil {
			entry := *template
			clone.Templates[i] = &entry
		}
	}
	if settings.Formats != nil {
		formats := *settings.Formats
		clone.Formats = &formats
	}
	return &clone
}

// The installation with the engine's own authority over the policy where it gives only that. Reads nothing.
func (engine *ComputeEngine) completedEnclaveInstallation(installation *ComputeEnclaveInstallation) *ComputeEnclaveInstallation {
	if installation == nil || installation.Policy == nil || installation.Authority != nil || !engine.enclaveHostReady(installation) {
		return installation
	}
	settings := engine.settings.Broker
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	store := NewEnclaveStore(engine.Env())
	authority := &enclavePolicyAuthority{engine: engine, policy: installation.Policy, settings: settings,
		records: &enclaveAuthorityDbRecords{engine: engine, settings: settings, store: store}, spend: computeBudgetRaiseConfigState}
	completed := *installation
	completed.Authority = authority
	completed.Attribution = store.Attribution
	completed.AuthorizeDeployment = authority.authorizeDeployment
	completed.Cathedral = enclaveDeploymentCopy(installation.Cathedral)
	if completed.Cathedral == nil {
		completed.Cathedral = DefaultCathedralEnclaveProviderSettings()
	}
	completed.Cathedral.Placement = authority.placement
	return &completed
}

// A missing installation disables only the C3 handlers. Construction
// performs no provider call, opens no credential and never changes a
// deployment switch. The admissions Redis is reserved for search.
func (engine *ComputeEngine) installedEnclaveBroker(installation *ComputeEnclaveInstallation) *EnclaveBroker {
	if !engine.enclaveHostReady(installation) || engine.providers == nil || !engine.providers.settings.Enabled(ComputeProviderIdCathedral) {
		return nil
	}
	provider, ok := engine.providers.adapters[ComputeProviderIdCathedral].(*CathedralEnclaveProvider)
	if !ok || provider == nil || provider.Id() != ComputeProviderIdCathedral {
		return nil
	}
	settings := engine.settings.Broker
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	env := engine.Env()
	first, err := NewEnclaveFirstIntervalAccounting(env, settings.ledger(), installation.Attribution)
	if err != nil {
		return nil
	}
	month, err := NewEnclaveMonthReserveAccounting(env, settings.ledger())
	if err != nil {
		return nil
	}
	rooms, err := NewEnclaveOrchestrator(&EnclaveOrchestratorArgs{
		Env: env, Redis: engine.host.Redis, Provider: provider, FirstHold: first, MonthReserve: month, Clock: engine.clock,
		DeviceRoom: engine.deps.DeviceRoom,
	})
	if err != nil {
		return nil
	}
	rooms.installation = &enclaveBrokerInstallation{engine: engine, provider: provider, settings: settings, authorizeDeployment: installation.AuthorizeDeployment, formats: rooms.settings.Enclave.Formats}
	broker, err := NewEnclaveBroker(rooms, installation.Authority)
	if err != nil {
		return nil
	}
	return broker
}

// Provider status reads need a connection. Resolve before entering the
// store's fenced transaction and never switch to another adapter.
func (self *enclaveBrokerInstallation) reachable(ctx context.Context) bool {
	if self == nil {
		return true
	}
	provider, err := self.engine.providers.Reachable(ctx, ComputeProviderIdCathedral)
	return err == nil && provider == self.provider
}

// Hold the quote to the reviewed seller's own current machine and
// stored retail read. The cheapest price of another seller cannot be
// used for an explicitly selected offer.
func (self *enclaveBrokerInstallation) accepts(ctx context.Context, request *EnclaveLaunchRequest) bool {
	if self == nil {
		return true
	}
	if request == nil || request.Shape == nil || request.recheck == nil || ctx.Err() != nil ||
		!self.sells(ctx, request.Spec, request.Shape, request.PricePerHourNanoUsd) {
		return false
	}
	return request.recheck(ctx) == nil && ctx.Err() == nil
}

// Whether the reviewed seller makes spec's room now, on shape at rate an hour.
func (self *enclaveBrokerInstallation) sells(ctx context.Context, spec *ComputeVmSpec, shape *ComputeProviderShape, rate int64) bool {
	engine := self.engine
	if !engine.GroupLinked(ComputeMigrationGroupC1) || !engine.GroupLinked(ComputeMigrationGroupC2) || !engine.GroupLinked(ComputeMigrationGroupC3) {
		return false
	}
	provider, err := engine.providers.Enabled(ctx, ComputeProviderIdCathedral)
	if err != nil || provider != self.provider {
		return false
	}
	deployment, err := self.provider.deployment()
	if err != nil || !enclaveImageConfigured(deployment, spec) {
		return false
	}
	catalog, err := provider.Catalog(ctx)
	if err != nil || catalog == nil || catalog.Provider != provider.Id() {
		return false
	}
	prices := self.testPrices
	if prices == nil {
		db, err := engine.Env().Db()
		if err != nil || db == nil {
			return false
		}
		prices, err = NewComputePriceListSource(&ComputePriceListSourceArgs{
			Db: db, Registry: engine.providers, Settings: self.settings, Clock: engine.clock,
		})
		if err != nil {
			return false
		}
	}
	return enclaveSellerTerms(ctx, prices, catalog, shape, rate)
}

// Require one current CPU template and one matching unexpired stored
// offer. The signed price includes the existing markup and rounding.
func enclaveSellerTerms(ctx context.Context, prices *ComputePriceListSource, catalog *ComputeProviderCatalog, shape *ComputeProviderShape, rate int64) bool {
	if prices == nil || catalog == nil || catalog.Provider != ComputeProviderIdCathedral || shape == nil || rate <= 0 ||
		shape.ShapeId == "" || shape.Label != sidecar.ComputeLabelNone || shape.GpuCount != 0 || shape.GpuModel != "" ||
		shape.CapacityKnown && shape.Capacity <= 0 {
		return false
	}
	found := false
	for _, machine := range catalog.Shapes {
		if machine != nil && machine.ShapeId == shape.ShapeId {
			if found || *machine != *shape {
				return false
			}
			found = true
		}
	}
	if !found {
		return false
	}
	hourly, err := computeNanoGammaToNanoUsd(shape.HourNanoGamma, catalog.GammaNanoUsd)
	if err != nil || hourly <= 0 {
		return false
	}
	offers, err := prices.shapes(ctx, prices.clock.Now(), true)
	if err != nil {
		return false
	}
	var seller *model.ComputePriceListShapeOffer
	for _, offer := range offers {
		if offer == nil || offer.Provider != string(catalog.Provider) || offer.ShapeId != shape.ShapeId {
			continue
		}
		if seller != nil || offer.Gpu || offer.HourNanoUsd != hourly {
			return false
		}
		seller = offer
	}
	if seller == nil {
		return false
	}
	rows := model.ComputePriceListEnclaves([]*model.ComputePriceListShapeOffer{seller}, prices.settings.ledger(), prices.sourceSettings.List)
	return len(rows) == 1 && rows[0].ShapeId == shape.ShapeId && rows[0].Provider == seller.Provider && rows[0].HourNanoUsd == rate
}

// This checks configured inputs only. The host must independently
// prove the actual release, measurement and boot policy on every use.
func enclaveImageConfigured(settings *CathedralEnclaveProviderSettings, spec *ComputeVmSpec) bool {
	if settings == nil || spec == nil || settings.check() != nil || settings.ApiBaseUrl == "" || settings.DedicatedHotel == "" || settings.ChipId == "" ||
		settings.Network != computeCathedralNetwork || spec.ImageVersion == "" {
		return false
	}
	endpoint, err := url.Parse(settings.ApiBaseUrl)
	if err != nil || endpoint.User != nil || endpoint.Hostname() == "" || endpoint.ForceQuery {
		return false
	}
	found := false
	for _, template := range settings.Templates {
		if template.ShapeId != spec.ShapeId {
			continue
		}
		if found || template.DiskGib > math.MaxInt64/(1024*1024*1024) || template.HourNanoUsd > math.MaxInt64/24/int64(settings.MaxSpendDays) {
			return false
		}
		found = true
	}
	if !found {
		return false
	}
	repo, digest, ok := strings.Cut(settings.RoomImages[spec.ImageVersion], "@sha256:")
	if !ok || repo == "" || strings.ContainsAny(repo, "@ \t\r\n") || len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		return false
	}
	_, err = hex.DecodeString(digest)
	return err == nil
}

// A broker's operation proof is an additional restriction. The hosted
// caller's own current rows must also admit the operation. Community
// policy stays on the device, whose positive proof is mandatory in the
// installation's deployment check. Never infer an absent floor from a
// missing hosted snapshot or from a Community token alone.
func (self *enclaveBrokerInstallation) permits(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck) bool {
	if self == nil {
		return true
	}
	if ctx.Err() != nil || !enclaveDevice(caller) {
		return false
	}
	launch := check.Launch
	row := check.Current
	if launch != nil {
		if !enclaveManager(caller, launch.Role) || self.authorizeDeployment == nil || self.provider == nil {
			return false
		}
		switch check.Route {
		case ComputeRouteEnclaveCreate:
			if row != nil {
				return false
			}
		case ComputeRouteEnclaveStart:
			if row == nil || row.Role != launch.Role {
				return false
			}
		default:
			return false
		}
	} else if row == nil {
		return false
	}
	if row != nil && (row.Ref.NetworkId != caller.NetworkId || !row.Ref.valid() || !enclaveManager(caller, row.Role)) {
		return false
	}
	if !caller.Community && !self.hostedPermission(caller, check) {
		return false
	}
	if launch == nil {
		return true
	}
	deployment, err := self.provider.deployment()
	if err != nil {
		return false
	}
	b, err := sidecar.ParseEnclaveBootstrap(launch.Bootstrap, self.formats)
	hash := sidecar.EnclaveBootstrapSha256(launch.Bootstrap)
	if err != nil || b.GetRole() != launch.Role || !bytes.Equal(hash[:], launch.BootstrapSha256) ||
		!bytes.Equal(b.NetworkId, caller.NetworkId[:]) || !bytes.Equal(b.SidecarId, caller.SidecarId[:]) ||
		b.GetCloud() != "" || (row == nil) != (b.Incarnation == 1) || row != nil && !bytes.Equal(b.EnclaveId, row.Ref.EnclaveId[:]) ||
		!enclaveImageConfigured(deployment, &ComputeVmSpec{ShapeId: launch.Shape, ImageVersion: b.GetImageVersion()}) {
		return false
	}
	return self.authorizeDeployment(ctx, caller, check, enclaveDeploymentCopy(deployment)) == nil && ctx.Err() == nil
}

// A different member's compute:enclave admin grant only governs
// visibility, stopping and deletion. It cannot launch, provision or
// attest for a sponsor. The network indexer's own role check is separate.
func (self *enclaveBrokerInstallation) hostedPermission(caller *ComputeCaller, check EnclaveBrokerCheck) bool {
	snapshot := caller.Snapshot
	if snapshot == nil || snapshot.Config == nil || snapshot.Acl == nil || snapshot.Config.NetworkId() != caller.NetworkId ||
		!snapshot.Config.AuthFeatureOn(sidecar.AuthFeatureEnclaves) || !snapshot.Acl.ConfigSigner(caller.SidecarId, caller.MemberId) {
		return false
	}
	now := self.engine.clock.Now()
	if check.Launch != nil {
		if _, err := snapshot.Config.CathedralLaunchRule(caller.SidecarId, check.Launch.Shape, check.Route == ComputeRouteEnclaveStart, now); err != nil {
			return false
		}
	}
	row := check.Current
	if row == nil || row.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return true
	}
	sponsor := snapshot.Config.SidecarRow(row.SponsorSidecarId)
	member, err := sidecar.IdFromBytes(sponsor.GetMemberId())
	if err == nil && len(sponsor.GetTagIds()) == 0 && member == caller.MemberId {
		return true
	}
	switch check.Route {
	case ComputeRouteEnclaveList, ComputeRouteEnclaveGet, ComputeRouteEnclaveStop, ComputeRouteEnclaveDelete:
		return snapshot.Config.AuthFeatureOn(sidecar.AuthFeatureComputePolicy) &&
			snapshot.Acl.ComputeAllows(sidecar.AclSidecarSubject(caller.SidecarId), sidecar.AclComputeTarget{Resource: protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE}, protocol.AclAction_ACL_ACTION_ADMIN, now).Allowed
	default:
		return false
	}
}
