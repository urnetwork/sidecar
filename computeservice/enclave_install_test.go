// Synthetic control plane only. No database, credentials or provider
// calls are needed to compose the local C3 broker.
package computeservice

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The engine's provider registry, primary, authority and attribution
// must all be independently supplied. Search admissions never supply
// the lease Redis. Neither construction nor status activates a room.
func TestEnclaveBrokerHostInstallation(t *testing.T) {
	settings := DefaultComputeEngineSettings()
	settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
	authority := &testEnclaveBrokerAuthority{}
	installation := &ComputeEnclaveInstallation{
		Authority: authority,
		Attribution: func(context.Context, EnclaveIncarnation, time.Time) (controller.ComputeEnclaveChargeSource, error) {
			t.Fatal("consulted attribution outside a hold")
			return controller.ComputeEnclaveChargeSource{}, ErrEnclaveInvalid
		},
	}
	env := &testEnclaveWindowEnv{}
	f := newComputeFixture(t, &computeFixtureOptions{settings: settings, editDeps: func(deps *ComputeEngineDeps) {
		deps.Env = env
		deps.EnclaveInstallation = installation
	}})
	broker := f.engine.deps.enclaves
	if broker == nil || broker.authority != authority || broker.rooms.installation == nil || broker.rooms.redis != f.redis ||
		broker.rooms.provider != f.engine.providers.adapters[ComputeProviderIdCathedral] {
		t.Fatal("host installation not bound to this engine")
	}
	if first, ok := broker.rooms.firstHold.(*EnclaveFirstIntervalAccounting); !ok || first.store.env != env {
		t.Fatal("lost the first interval environment")
	}
	if month, ok := broker.rooms.monthly.(*EnclaveMonthReserveAccounting); !ok || month.env != env {
		t.Fatal("lost the monthly environment")
	}
	if !broker.rooms.paused(t.Context()) {
		t.Fatal("lost the payment stop")
	}
	for _, missing := range []*ComputeEnclaveInstallation{nil, {}, {Attribution: installation.Attribution}, {Authority: authority}} {
		if f.engine.installedEnclaveBroker(missing) != nil {
			t.Fatal("partial installation")
		}
	}
	f.unlink(ComputeMigrationGroupC3)
	if f.engine.installedEnclaveBroker(installation) != nil {
		t.Fatal("installed before MG-C3")
	}
}

// A gated row cannot supply missing image or dedicated-host evidence.
// Only the in-memory settings are checked. No account is contacted.
func TestEnclaveBrokerHostImage(t *testing.T) {
	spec := &ComputeVmSpec{ImageVersion: testCathedralImageVersion, ShapeId: "cpu-2"}
	cfg := DefaultCathedralEnclaveProviderSettings()
	if enclaveImageConfigured(cfg, spec) {
		t.Fatal("unconfigured provider")
	}
	cfg.ApiBaseUrl = "https://rooms.example"
	cfg.ChipId = "synthetic-chip"
	cfg.DedicatedHotel = "synthetic-hotel"
	cfg.RoomImages[spec.ImageVersion] = testCathedralImage
	if !enclaveImageConfigured(cfg, spec) {
		t.Fatal("missing configured image")
	}
	for _, image := range []string{"", "image:latest", "image@sha256:1", testCathedralImage + "a"} {
		cfg.RoomImages[spec.ImageVersion] = image
		if enclaveImageConfigured(cfg, spec) {
			t.Fatal("invalid image", image)
		}
	}
}

// A different low price cannot authorize a selected seller. Missing
// or conflicting quotes and mismatched hardware close admission.
func TestEnclaveBrokerHostRetailQuote(t *testing.T) {
	ctx := t.Context()
	provider, err := newCathedralEnclaveProvider(&ComputeProviderArgs{Settings: DefaultComputeProviderSettings()}, DefaultCathedralEnclaveProviderSettings())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := provider.Catalog(ctx)
	if err != nil || len(catalog.Shapes) == 0 {
		t.Fatal(err)
	}
	shape := *catalog.Shapes[0]
	seller := &model.ComputePriceListShapeOffer{Provider: string(catalog.Provider), ShapeId: shape.ShapeId, HourNanoUsd: shape.HourNanoGamma}
	other := &model.ComputePriceListShapeOffer{Provider: "different", ShapeId: shape.ShapeId, HourNanoUsd: shape.HourNanoGamma / 2}
	offers := []*model.ComputePriceListShapeOffer{seller, other}
	var failure error
	source, err := NewComputePriceListSource(&ComputePriceListSourceArgs{
		testStore:  &fakeComputeCatalogStore{},
		testShapes: func(context.Context, time.Time) ([]*model.ComputePriceListShapeOffer, error) { return offers, failure },
	})
	if err != nil {
		t.Fatal(err)
	}
	rate, err := model.ComputeRetailPrice(source.settings.ledger(), model.ComputePriceClassHour, shape.HourNanoGamma)
	if err != nil || !enclaveSellerTerms(ctx, source, catalog, &shape, rate) {
		t.Fatal("lost current seller", err)
	}
	if enclaveSellerTerms(ctx, source, catalog, &shape, rate+1) {
		t.Fatal("changed price")
	}
	// what the price list shows is what a create is held to
	offers = []*model.ComputePriceListShapeOffer{seller}
	if listed, sold, err := source.EnclaveHourNanoUsd(ctx, shape.ShapeId); err != nil || !sold || listed != rate {
		t.Fatal("the listed price is not the accepted one", listed, sold, err)
	}
	offers = []*model.ComputePriceListShapeOffer{seller, other}
	shape.VcpuCount++
	if enclaveSellerTerms(ctx, source, catalog, &shape, rate) {
		t.Fatal("changed template")
	}
	shape.VcpuCount--
	offers = append(offers, seller)
	if enclaveSellerTerms(ctx, source, catalog, &shape, rate) {
		t.Fatal("ambiguous seller")
	}
	offers = []*model.ComputePriceListShapeOffer{other}
	if enclaveSellerTerms(ctx, source, catalog, &shape, rate) {
		t.Fatal("substituted seller")
	}
	offers = []*model.ComputePriceListShapeOffer{seller}
	failure = errors.New("seller unreadable")
	if enclaveSellerTerms(ctx, source, catalog, &shape, rate) {
		t.Fatal("unavailable seller")
	}
}

// An unchanged launch after a wait still needs an unexpired current
// principal and the original member's active authority.
func TestEnclaveBrokerHostRecheck(t *testing.T) {
	f := newComputeFixture(t, &computeFixtureOptions{})
	principal := f.principal(ComputeAudience)
	caller, answer := f.authState.Caller(principal)
	if caller == nil || answer != ComputeAuthAllowed {
		t.Fatal("missing synthetic principal")
	}
	req := &ComputeRequest{engine: f.engine, Principal: principal, Caller: caller}
	current := func() bool {
		return req.currentEnclaveManager(t.Context(), protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS) != nil
	}
	if !current() {
		t.Fatal("valid caller refused")
	}
	changed := *caller
	changed.MemberId = sidecar.NewId()
	f.authState.admit(&changed)
	if current() {
		t.Fatal("replaced member")
	}
	changed = *caller
	changed.ReadOnly = true
	f.authState.admit(&changed)
	if current() {
		t.Fatal("read-only device")
	}
	f.authState.admit(caller)
	expires := principal.ExpiresAt
	principal.ExpiresAt = f.clock.Now()
	if current() {
		t.Fatal("expired token")
	}
	principal.ExpiresAt = expires
	f.authState.revoke(f.sidecarId)
	if current() {
		t.Fatal("revoked caller")
	}
}

// Recheck the preinstalled release at the operation, never through
// caller-selected endpoints. Neither the host nor an earlier successful
// check may mutate the provider in place or leave a live admission.
func TestEnclaveBrokerHostDeployment(t *testing.T) {
	settings := DefaultComputeEngineSettings()
	settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
	cfg := DefaultCathedralEnclaveProviderSettings()
	cfg.ApiBaseUrl = "https://rooms.example"
	cfg.ChipId = testCathedralChipId
	cfg.DedicatedHotel = testCathedralHost
	cfg.RoomImages[testCathedralImageVersion] = testCathedralImage
	policy := testCathedralPolicy(t, nil)
	bound := enclaveDeploymentCopy(cfg)
	spec := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	b, err := sidecar.ParseEnclaveBootstrap(spec.Bootstrap, cfg.Formats)
	if err != nil {
		t.Fatal(err)
	}
	caller := &ComputeCaller{MemberId: sidecar.NewId(), Community: true}
	copy(caller.SidecarId[:], b.SidecarId)
	copy(caller.NetworkId[:], b.NetworkId)
	body := &protocol.EnclaveCreateRequest{Role: b.Role, Shape: spec.ShapeId, Bootstrap: spec.Bootstrap, BootstrapSha256: spec.BootstrapSha256}
	check := EnclaveBrokerCheck{Launch: body, Route: ComputeRouteEnclaveCreate, EffectKey: [32]byte{1}}
	current := time.Unix(100, 0)
	expires := current.Add(time.Minute)
	denied := false
	calls := 0
	installation := &ComputeEnclaveInstallation{
		Cathedral: cfg,
		Authority: &testEnclaveBrokerAuthority{network: caller.NetworkId, caller: caller.SidecarId, permitted: true},
		Attribution: func(context.Context, EnclaveIncarnation, time.Time) (controller.ComputeEnclaveChargeSource, error) {
			t.Fatal("attempted billing during a deployment check")
			return controller.ComputeEnclaveChargeSource{}, ErrEnclaveInvalid
		},
		AuthorizeDeployment: func(ctx context.Context, c *ComputeCaller, op EnclaveBrokerCheck, s *CathedralEnclaveProviderSettings) error {
			calls++
			if denied || !current.Before(expires) || c != caller || op.Route != check.Route || op.Launch.Shape != "cpu-2" ||
				s.ChipId != bound.ChipId || s.ApiBaseUrl != bound.ApiBaseUrl || s.DedicatedHotel != bound.DedicatedHotel ||
				s.RoomImages[b.ImageVersion] != testCathedralImage || *s.Templates[0] != *bound.Templates[0] ||
				s.Formats.NonceByteCount != bound.Formats.NonceByteCount || s.StateWords["running"] != bound.StateWords["running"] {
				return ErrEnclaveInvalid
			}
			s.ChipId = ""
			delete(s.RoomImages, b.ImageVersion)
			s.Templates[0].Template = ""
			s.Formats.NonceByteCount = 0
			delete(s.StateWords, "running")
			return nil
		},
	}
	f := newComputeFixture(t, &computeFixtureOptions{settings: settings, editDeps: func(deps *ComputeEngineDeps) {
		deps.Env = &testEnclaveWindowEnv{}
		deps.EnclaveInstallation = installation
		deps.Policy = func() *sidecar.ComputePolicy { return policy }
	}})
	if f.engine.deps.enclaves == nil {
		t.Fatal("missing explicit host")
	}
	gate := f.engine.deps.enclaves.rooms.installation
	cfg.ApiBaseUrl = "https://other.example"
	cfg.ChipId = ""
	cfg.DedicatedHotel = ""
	delete(cfg.RoomImages, b.ImageVersion)
	delete(cfg.StateWords, "running")
	cfg.Templates[0].Template = ""
	cfg.Formats.NonceByteCount = 0
	installation.AuthorizeDeployment = nil
	if !gate.permits(t.Context(), caller, check) || !gate.permits(t.Context(), caller, check) || calls != 2 {
		t.Fatal("room configuration was substituted")
	}
	// the deployment's own check never runs for a room the policy does not pin (QD-1698)
	policy = nil
	if gate.permits(t.Context(), caller, check) || calls != 2 {
		t.Fatal("a launch without the policy's pins")
	}
	policy = testCathedralPolicy(t, func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
		line.Cathedral.AmdChipId = "00c41b0000000002"
		return line
	})
	if gate.permits(t.Context(), caller, check) || calls != 2 {
		t.Fatal("a launch on another chip than the policy's")
	}
	policy = testCathedralPolicy(t, nil)
	denied = true
	if gate.permits(t.Context(), caller, check) {
		t.Fatal("lost permission")
	}
	denied = false
	current = expires
	if gate.permits(t.Context(), caller, check) || calls != 4 {
		t.Fatal("expired release")
	}
	current = expires.Add(-time.Second)
	caller.Community = false
	caller.Consented = true
	if gate.permits(t.Context(), caller, check) {
		t.Fatal("missing verified hosted policy")
	}
	caller.Community = true
	caller.NetworkId = sidecar.NewId()
	if gate.permits(t.Context(), caller, check) || calls != 4 {
		t.Fatal("substituted bootstrap network")
	}
}
