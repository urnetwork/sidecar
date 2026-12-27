// Explicit C3 composition. A broker has neither a default authority nor
// a deployment switch of its own. Its adapters come from this block's
// provider registry, and all paid operations use the current primary.
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"strings"

	"github.com/urnetwork/connect"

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
	// The newest verified policy. Given with no Authority, for a deployment without a compute_enclaves.yml, the engine
	// fills the four below: a ComputeEnclaveAuthority, whose rooms are made where the policy itself says
	// (cathedralPolicyPlacement). It opens nothing until the provider is enabled and gated, its credentials stand and the
	// policy pins its host, chip and images.
	Policy func() *sidecar.ComputePolicy

	Authority   EnclaveBrokerAuthority
	Attribution EnclaveFirstIntervalAttribution
	// A blank deployment or missing check cannot authorize a new room.
	Cathedral           *CathedralEnclaveProviderSettings
	AuthorizeDeployment EnclaveDeploymentCheck
	// The orchestrator's timeouts, limits and loops. Nil is
	// DefaultEnclaveOrchestratorSettings.
	Settings *EnclaveOrchestratorSettings
	// What the networks' own MCP enclaves ask of their accounts
	// (DESIGN-MCP.md §51.6, §51.7). Nil keeps no MCP enclave here.
	Mcp *ComputeMcpEnclaveInstallation
}

// A provider and registry belonging to this block. Existing VMs can
// still be cleaned up when this seller cannot accept new work.
type enclaveBrokerInstallation struct {
	engine              *ComputeEngine
	provider            *CathedralEnclaveProvider
	settings            *ComputeBrokerSettings
	authorizeDeployment EnclaveDeploymentCheck
	// Nil admits no launch of an agent-only network's own.
	agentOffers EnclaveAgentOffers
	formats     *sidecar.EnclaveFormatSettings
	// A test's price list over synthetic reads, in place of the engine's database.
	testPrices *ComputePriceListSource
	// A test's answer for a hosted caller's own rows, in place of hostedPermission, which a test of the root's rules
	// holds (config_enclave_test.go).
	testPermission func(caller *ComputeCaller, check EnclaveBrokerCheck) bool
	// What an offer reads of the engine's database.
	records enclaveOfferRecords
	// The newest verified policy, nil for a block that was given none.
	policy func() *sidecar.ComputePolicy
}

// The terms a block gives an agent-only network's own launch (DESIGN-MCP
// §51.6), which no approval names: the machine and price, the network's
// tier, a new account's limit and what its charges name but the member. An
// EnclaveBrokerAuthority without it admits no such launch.
type EnclaveAgentOffers interface {
	AgentEnclaveOffer(ctx context.Context, networkId sidecar.Id, shapeId string) (*EnclaveBrokerOffer, error)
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

// The installation with an authority over the policy where it gives only that. Reads nothing.
func (engine *ComputeEngine) completedEnclaveInstallation(installation *ComputeEnclaveInstallation) *ComputeEnclaveInstallation {
	if installation == nil || installation.Policy == nil || installation.Authority != nil || !engine.enclaveHostReady(installation) {
		return installation
	}
	authority, authorityErr := NewComputeEnclaveAuthority(engine.enclaveConfigTier, nil)
	charges, chargesErr := NewEnclaveChargeRows(engine.Env())
	deploymentCheck, checkErr := NewCathedralDeploymentCheck(installation.Policy, engine.clock)
	if errors.Join(authorityErr, chargesErr, checkErr) != nil {
		return installation
	}
	completed := *installation
	completed.Authority = authority
	completed.Attribution = charges.Attribution
	completed.AuthorizeDeployment = deploymentCheck
	completed.Cathedral = enclaveDeploymentCopy(installation.Cathedral)
	if completed.Cathedral == nil {
		completed.Cathedral = DefaultCathedralEnclaveProviderSettings()
	}
	completed.Cathedral.Placement = cathedralPolicyPlacement(installation.Policy, engine.clock)
	return &completed
}

// The tier of the network's own signed configuration (ComputeEnclaveTierSource): a Team, or else Pro. A Community
// network's launch never comes this far.
func (engine *ComputeEngine) enclaveConfigTier(ctx context.Context, networkId sidecar.Id) (string, error) {
	state, ok := engine.deps.AuthState.(computeNetworkCallers)
	if !ok {
		return "", errors.New("enclave offer: no network's configuration is read here")
	}
	callers, _, answer := state.Callers(ctx, networkId)
	if answer != ComputeAuthAllowed {
		return "", errors.New("enclave offer: the network's configuration does not read")
	}
	for caller := range callers {
		if caller.Snapshot == nil || caller.Community {
			continue
		}
		if caller.Snapshot.Config.TeamNetwork() {
			return enclaveTierTeam, nil
		}
		return enclaveTierPro, nil
	}
	return "", errors.New("enclave offer: the network's configuration names no device")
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
		Settings:   installation.Settings,
	})
	if err != nil {
		return nil
	}
	rooms.admitted = engine.enclaveAdmitted
	rooms.installation = &enclaveBrokerInstallation{engine: engine, provider: provider, settings: settings, authorizeDeployment: installation.AuthorizeDeployment, formats: rooms.settings.Enclave.Formats,
		records: &enclaveOfferDbRecords{engine: engine, settings: settings}, policy: installation.Policy}
	if rooms.installation.policy == nil {
		rooms.installation.policy = engine.deps.Policy
	}
	authorizer := installation.Authority
	if authority, ok := authorizer.(*ComputeEnclaveAuthority); ok && authority != nil {
		// one engine's, so an authority two blocks were given reads each one's own seller
		bound := *authority
		bound.installation = rooms.installation
		authorizer = &bound
	}
	if offers, ok := authorizer.(EnclaveAgentOffers); ok {
		rooms.installation.agentOffers = offers
	}
	broker, err := NewEnclaveBroker(rooms, authorizer)
	if err != nil {
		return nil
	}
	if err := broker.installMcp(engine, installation.Mcp); err != nil {
		// the other enclaves' routes stand without it
		engine.log.Errorf("[compute] no MCP enclave is kept here: %v", err)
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
	return self.unaccepted(ctx, request) == nil
}

// Whether this block's groups are linked, without which it sells no room.
func (self *enclaveBrokerInstallation) linked() bool {
	engine := self.engine
	return engine.GroupLinked(ComputeMigrationGroupC1) && engine.GroupLinked(ComputeMigrationGroupC2) && engine.GroupLinked(ComputeMigrationGroupC3)
}

// Why this block does not accept request now, for its own log: a fixed
// word and the cause of a read that failed. Nil where it accepts it.
func (self *enclaveBrokerInstallation) unaccepted(ctx context.Context, request *EnclaveLaunchRequest) error {
	if self == nil {
		return nil
	}
	if request == nil || request.Spec == nil || request.Shape == nil || request.recheck == nil || ctx.Err() != nil || !self.linked() {
		return errors.New("enclave launch: the request or the block is incomplete")
	}
	if request.birthKey != ([sha256.Size]byte{}) {
		if err := self.admitsAgentLaunch(ctx, request); err != nil {
			return errors.Join(errEnclaveAgentLaunch, err)
		}
	}
	if err := self.unsold(ctx, request.Spec, request.Shape, request.PricePerHourNanoUsd); err != nil {
		return err
	}
	if err := request.recheck(ctx); err != nil {
		return errors.Join(errors.New("enclave launch: the launch no longer stands"), err)
	}
	return ctx.Err()
}

// Whether the reviewed seller makes spec's room now, on shape at rate an hour.
func (self *enclaveBrokerInstallation) sells(ctx context.Context, spec *ComputeVmSpec, shape *ComputeProviderShape, rate int64) bool {
	return self.unsold(ctx, spec, shape, rate) == nil
}

// Why the seller does not make it, as unaccepted says it; nil where it does.
func (self *enclaveBrokerInstallation) unsold(ctx context.Context, spec *ComputeVmSpec, shape *ComputeProviderShape, rate int64) error {
	if !self.linked() {
		return errors.New("enclave launch: the block is incomplete")
	}
	engine := self.engine
	provider, err := engine.providers.Enabled(ctx, ComputeProviderIdCathedral)
	if err != nil || provider != self.provider {
		return errors.Join(errors.New("enclave launch: the seller takes no new work"), err)
	}
	deployment, err := self.provider.deployment()
	if err != nil {
		return fmt.Errorf("enclave launch: %w", err)
	}
	if !enclaveImageConfigured(deployment, spec) {
		return errors.New("enclave launch: the shape or image is not configured")
	}
	if _, err := self.provider.pinnedRoom(spec.ImageVersion); err != nil {
		return fmt.Errorf("enclave launch: %w", err)
	}
	catalog, err := provider.Catalog(ctx)
	if err != nil || catalog == nil || catalog.Provider != provider.Id() {
		return errors.Join(errors.New("enclave launch: the seller's catalog does not read"), err)
	}
	prices, err := self.prices()
	if err != nil {
		return fmt.Errorf("enclave launch: %w", err)
	}
	if !enclaveSellerTerms(ctx, prices, catalog, shape, rate) {
		return errors.New("enclave launch: the offer is not the seller's current machine and price")
	}
	return nil
}

// The stored prices this block sells by.
func (self *enclaveBrokerInstallation) prices() (*ComputePriceListSource, error) {
	if self.testPrices != nil {
		return self.testPrices, nil
	}
	db, err := self.engine.Env().Db()
	if err != nil || db == nil {
		return nil, errors.Join(errors.New("no database"), err)
	}
	return NewComputePriceListSource(&ComputePriceListSourceArgs{
		Db: db, Registry: self.engine.providers, Settings: self.settings, Clock: self.engine.clock,
	})
}

// The chip a room is made on now, which the enclave's next keeper's start is held to. Empty where none is named.
func (self *enclaveBrokerInstallation) chipId() string {
	if self == nil || self.provider == nil {
		return ""
	}
	deployment, err := self.provider.deployment()
	if err != nil {
		return ""
	}
	return deployment.ChipId
}

// An agent-only network's own launch this block does not admit, by the
// checks its device's launch would have met on the way in.
var errEnclaveAgentLaunch = errors.New("enclave launch: an agent-only network's launch is not admitted")

// What the guard and permits ask of a device's launch, asked of an
// agent-only network's own, which no route of theirs brought here: the
// compute gate, the network's standing and holds, the block's own offer,
// the deployment's check, and for a successor the running incarnation's
// authority as it is now and its network's own policy. A birth's caller names the launch's network and
// sponsor alone, since no member's session stands behind it and its network
// has no policy before its enclave makes one. The agent's region is the MCP
// front's to check, which alone sees its address.
func (self *enclaveBrokerInstallation) admitsAgentLaunch(ctx context.Context, request *EnclaveLaunchRequest) error {
	gate := self.engine.host.GatesOrClosed().Service(sidecar.ServiceGateCompute)
	if !gate.Admits(connect.Id(request.NetworkId)) || !gate.Writes() {
		return errors.New("the compute gate is closed")
	}
	if refusal := self.engine.networkAbuseRefusal(ctx, request.NetworkId); refusal != nil {
		return fmt.Errorf("the network's compute is %s", refusal.Code)
	}
	if self.authorizeDeployment == nil {
		return errors.New("no deployment check")
	}
	if err := self.agentTerms(ctx, request); err != nil {
		return err
	}
	check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, EffectKey: request.Authorization.EffectKey, Launch: &protocol.EnclaveCreateRequest{
		Bootstrap: bytes.Clone(request.Spec.Bootstrap), BootstrapSha256: bytes.Clone(request.Spec.BootstrapSha256),
		Shape: request.Shape.ShapeId, Role: request.Role,
	}}
	caller := &ComputeCaller{NetworkId: request.NetworkId, SidecarId: request.SidecarId}
	if running := request.successorOf; running != nil {
		// read again at each step, so one revoked since its call launches nothing
		caller = (&ComputeRequest{engine: self.engine, Principal: running.Principal, Caller: running}).currentEnclaveManager(ctx, request.Role)
		if caller == nil || caller.NetworkId != request.NetworkId || caller.SidecarId != request.SidecarId {
			return errors.New("the running incarnation's authority ended")
		}
		if !self.hostedPermission(caller, check) {
			return errors.New("the network's policy refuses it")
		}
	}
	deployment, err := self.provider.deployment()
	if err != nil {
		return errors.Join(errors.New("the deployment does not read"), err)
	}
	if err := self.authorizeDeployment(ctx, caller, check, enclaveDeploymentCopy(deployment)); err != nil {
		return errors.Join(errors.New("the deployment refuses it"), err)
	}
	return nil
}

// An agent-only network's launch brings its own terms, from a call and not
// from this block's offer as a device's do, so a tier, a limit or a cost
// it names is one the block gives it now or the launch is refused.
func (self *enclaveBrokerInstallation) agentTerms(ctx context.Context, request *EnclaveLaunchRequest) error {
	if self.agentOffers == nil || !request.Charge.valid() ||
		request.successorOf != nil && request.Charge.MemberId != request.successorOf.MemberId {
		return errors.New("no terms of this block")
	}
	offer, err := self.agentOffers.AgentEnclaveOffer(ctx, request.NetworkId, request.Shape.ShapeId)
	if err != nil || offer == nil || offer.Shape == nil || offer.Charge == nil {
		return errors.Join(errors.New("this block offers it nothing"), err)
	}
	charge := *offer.Charge
	charge.MemberId = request.Charge.MemberId
	if *offer.Shape != *request.Shape || offer.PricePerHourNanoUsd != request.PricePerHourNanoUsd || offer.Tier != request.Tier ||
		offer.AccountCpuMaxCount != request.AccountCpuMaxCount || charge != *request.Charge {
		return errors.New("other terms than this block's offer")
	}
	return nil
}

// Require one current CPU template and one matching unexpired stored
// offer. The signed price includes the existing markup and rounding.
func enclaveSellerTerms(ctx context.Context, prices *ComputePriceListSource, catalog *ComputeProviderCatalog, shape *ComputeProviderShape, rate int64) bool {
	current, _, ok := enclaveSellerRate(ctx, prices, catalog, shape)
	return ok && 0 < rate && current == rate
}

// The retail price an hour of the seller's one machine that is shape, and
// what the seller charges URNetwork for it. False where the catalog and
// the stored read do not agree on one.
func enclaveSellerRate(ctx context.Context, prices *ComputePriceListSource, catalog *ComputeProviderCatalog, shape *ComputeProviderShape) (int64, int64, bool) {
	if prices == nil || catalog == nil || catalog.Provider != ComputeProviderIdCathedral || shape == nil ||
		shape.ShapeId == "" || shape.Label != sidecar.ComputeLabelNone || shape.GpuCount != 0 || shape.GpuModel != "" ||
		shape.CapacityKnown && shape.Capacity <= 0 {
		return 0, 0, false
	}
	found := false
	for _, machine := range catalog.Shapes {
		if machine != nil && machine.ShapeId == shape.ShapeId {
			if found || *machine != *shape {
				return 0, 0, false
			}
			found = true
		}
	}
	if !found {
		return 0, 0, false
	}
	hourly, err := computeNanoGammaToNanoUsd(shape.HourNanoGamma, catalog.GammaNanoUsd)
	if err != nil || hourly <= 0 {
		return 0, 0, false
	}
	offers, err := prices.shapes(ctx, prices.clock.Now(), true)
	if err != nil {
		return 0, 0, false
	}
	var seller *model.ComputePriceListShapeOffer
	for _, offer := range offers {
		if offer == nil || offer.Provider != string(catalog.Provider) || offer.ShapeId != shape.ShapeId {
			continue
		}
		if seller != nil || offer.Gpu || offer.HourNanoUsd != hourly {
			return 0, 0, false
		}
		seller = offer
	}
	if seller == nil {
		return 0, 0, false
	}
	rows := model.ComputePriceListEnclaves([]*model.ComputePriceListShapeOffer{seller}, prices.settings.ledger(), prices.sourceSettings.List)
	if len(rows) != 1 || rows[0].ShapeId != shape.ShapeId || rows[0].Provider != seller.Provider || rows[0].HourNanoUsd <= 0 {
		return 0, 0, false
	}
	return rows[0].HourNanoUsd, hourly, true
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

// Why the newest verified policy pins no room this deployment can make of imageVersion, whoever asks (QD-1698); nil
// where it pins one.
func (self *enclaveBrokerInstallation) unpinned(imageVersion string) error {
	if self == nil || self.provider == nil {
		return nil
	}
	_, err := self.provider.pinnedRoom(imageVersion)
	return err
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
	// the settings name what this deployment has, and the policy's own pins what may run on it (QD-1698)
	if _, err := self.provider.pinnedRoom(b.GetImageVersion()); err != nil {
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
