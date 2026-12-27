//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The broker's own authority (enclave_authority.go) and the placement it gives Cathedral's adapter, over a signed test
// policy and synthetic records. No database, credential or provider call.
package computeservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var testEnclaveImageDigest = strings.Repeat("0", 64)

// A verified policy whose optional enclaves line pins Cathedral's host, chip and images; without one for no line.
func testEnclavePolicy(t *testing.T, now time.Time, line string) *sidecar.ComputePolicy {
	t.Helper()
	release := newTestChutesUsdcPolicyKeys(t)
	verifier := sidecar.NewComputePolicyVerifierForTest(sidecar.DefaultAttestSettings(), release.Public(), false)
	document, signature := testSignedChutesUsdcPolicy(t, now, verifier, release, true)
	if line != "" {
		document = append([]byte(`{"optional":{"enclaves":`+line+`},`), bytes.TrimPrefix(document, []byte("{"))...)
		signature = testSignComputePolicy(t, now, verifier, release, document)
	}
	policy, err := verifier.Verify(document, signature, now)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func testEnclavePins(now time.Time) string {
	return fmt.Sprintf(`{"cathedral":{"host":"host-1","amd_chip_id":"%s","images":[{"version":"%s","sha256":"%s","expires_ms":%d},{"version":"0.9.0","sha256":"%s","expires_ms":%d}]}}`,
		strings.Repeat("ab", 32), testCathedralImageVersion, testEnclaveImageDigest, now.Add(time.Hour).UnixMilli(),
		strings.Repeat("ef", 32), now.Add(-time.Hour).UnixMilli())
}

type testEnclaveAuthorityRecords struct {
	reads         []*ComputeProviderPriceRead
	version       int64
	cpuMaxCount   int
	terms         *EnclaveTerms
	restart       bool
	readErr       error
	termsAskCount int
}

func (self *testEnclaveAuthorityRecords) PriceReads(_ context.Context, shapeId string, since time.Time, _ time.Time) ([]*ComputeProviderPriceRead, error) {
	return slices.DeleteFunc(slices.Clone(self.reads), func(read *ComputeProviderPriceRead) bool {
		return read.ItemId != shapeId || read.ReadTime.Before(since)
	}), self.readErr
}

func (self *testEnclaveAuthorityRecords) CatalogVersion(context.Context) (int64, error) {
	return self.version, nil
}

func (self *testEnclaveAuthorityRecords) AccountCpuMaxCount(context.Context, sidecar.Id) (int, error) {
	return self.cpuMaxCount, nil
}

func (self *testEnclaveAuthorityRecords) Terms(context.Context, EnclaveIncarnation) (*EnclaveTerms, error) {
	self.termsAskCount += 1
	return self.terms, nil
}

func (self *testEnclaveAuthorityRecords) BalanceRestart(context.Context, EnclaveIncarnation) (bool, error) {
	return self.restart, nil
}

// Only whether a device may approve.
type testEnclaveAuthorityState struct {
	sidecar.SpendState
	capable bool
}

func (self *testEnclaveAuthorityState) ApprovalCapable(sidecar.Id, sidecar.Id) bool {
	return self.capable
}

type testEnclaveAuthorityFixture struct {
	*enclavePolicyAuthority
	engine  *computeFixture
	records *testEnclaveAuthorityRecords
	state   *testEnclaveAuthorityState
	caller  *ComputeCaller
	held    *sidecar.ComputePolicy
}

// The authority of an engine that enables Cathedral and holds its gate, over synthetic records.
func newTestEnclaveAuthority(t *testing.T) *testEnclaveAuthorityFixture {
	t.Helper()
	settings := DefaultComputeEngineSettings()
	settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
	self := &testEnclaveAuthorityFixture{state: &testEnclaveAuthorityState{capable: true}}
	self.engine = newComputeFixture(t, &computeFixtureOptions{settings: settings, editDeps: func(deps *ComputeEngineDeps) {
		deps.Env = &testEnclaveWindowEnv{}
		deps.EnclaveInstallation = &ComputeEnclaveInstallation{Policy: func() *sidecar.ComputePolicy { return self.held }}
	}})
	now := self.engine.clock.Now()
	self.held = testEnclavePolicy(t, now, testEnclavePins(now))
	broker := self.engine.engine.deps.enclaves
	if broker == nil {
		t.Fatal("the policy alone installed no broker")
	}
	authority, ok := broker.authority.(*enclavePolicyAuthority)
	if !ok {
		t.Fatalf("the broker's authority is %T", broker.authority)
	}
	self.enclavePolicyAuthority = authority
	registry := self.engine.engine.providers
	registry.statuses = &testEnclaveGatedStatuses{}
	catalog, err := registry.adapters[ComputeProviderIdCathedral].Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	self.records = &testEnclaveAuthorityRecords{version: 7, reads: computeProviderPriceReads(catalog, now.Add(-time.Minute))}
	authority.records = self.records
	authority.spend = func(*ComputeCaller) (sidecar.SpendState, error) { return self.state, nil }
	self.caller = &ComputeCaller{NetworkId: sidecar.NewId(), SidecarId: sidecar.NewId(), MemberId: sidecar.NewId(), Consented: true}
	return self
}

// Cathedral's gate recorded.
type testEnclaveGatedStatuses struct{}

func (self *testEnclaveGatedStatuses) Statuses(context.Context) (map[ComputeProviderId]ComputeProviderStatus, error) {
	return map[ComputeProviderId]ComputeProviderStatus{ComputeProviderIdCathedral: ComputeProviderStatusGated}, nil
}

func (self *testEnclaveAuthorityFixture) launch(t *testing.T, start uint32, incarnation uint64, enclaveId sidecar.Id) *protocol.EnclaveCreateRequest {
	t.Helper()
	root, err := hex.DecodeString(testEnclaveImageDigest)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: enclaveId, Incarnation: incarnation, NetworkId: self.caller.NetworkId, SidecarId: self.caller.SidecarId,
		Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, ImageVersion: testCathedralImageVersion, PayloadRootSha256: root,
		BrokerUrl: "https://compute.example",
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	launch := &protocol.EnclaveCreateRequest{Shape: "cpu-2", Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Bootstrap: bootstrap, StartAuthority: start}
	if start == sidecar.EnclaveStartApproved {
		stored, err := sidecartest.EnclaveLaunchApproval(self.caller.NetworkId, &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(),
			Incarnation: incarnation, Provider: sidecar.EnclaveProviderCathedral, Shape: "cpu-2", PricePerHour: 1}, launch.Role)
		if err != nil {
			t.Fatal(err)
		}
		launch.Action = stored.Bytes
	}
	return launch
}

// The offer is the provider's own newest read at the retail price, with what the charges will be made by; without a
// policy, a price, a version or a gate there is none.
func TestEnclaveAuthorityOffer(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: fixture.launch(t, sidecar.EnclaveStartApproved, 1, sidecar.NewEnclaveId())}
	offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check)
	if err != nil {
		t.Fatal(err)
	}
	read := fixture.records.reads[slices.IndexFunc(fixture.records.reads, func(read *ComputeProviderPriceRead) bool { return read.ItemId == "cpu-2" })]
	cost, err := computeNanoGammaToNanoUsd(read.HourNanoGamma, read.GammaNanoUsd)
	if err != nil {
		t.Fatal(err)
	}
	retail, err := model.ComputeRetailPrice(fixture.settings.ledger(), model.ComputePriceClassHour, cost)
	if err != nil {
		t.Fatal(err)
	}
	if offer.PricePerHourNanoUsd != retail || offer.PricePerHourNanoUsd <= cost || offer.Tier != "pro" || offer.Kept || offer.Shape.ShapeId != "cpu-2" ||
		offer.Shape.Label != sidecar.ComputeLabelNone {
		t.Fatalf("offer %+v, shape %+v, want the price %d", offer, offer.Shape, retail)
	}
	want := EnclaveTerms{MemberId: fixture.caller.MemberId, CatalogVersion: 7, PriceRead: read.ReadTime.UnixMilli(), CostPerHourNanoUsd: cost, ChipId: strings.Repeat("ab", 32)}
	if offer.Terms == nil || *offer.Terms != want {
		t.Fatalf("terms %+v, want %+v", offer.Terms, want)
	}

	refused := func(name string) {
		t.Helper()
		if offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check); err == nil {
			t.Fatalf("%s: offered %+v", name, offer)
		}
	}
	reads := fixture.records.reads
	fixture.records.reads = nil
	refused("no price")
	fixture.records.reads = reads
	fixture.records.version = 0
	refused("no catalog version")
	fixture.records.version = 7
	fixture.records.readErr = errors.New("unread")
	refused("an unreadable price")
	fixture.records.readErr = nil
	held := fixture.held
	fixture.held = nil
	refused("no policy")
	fixture.held = testEnclavePolicy(t, fixture.engine.clock.Now(), "")
	refused("a policy without pins")
	fixture.held = held
	fixture.engine.clock.Advance(2 * time.Hour)
	refused("an expired image")
}

// A stale read is no price: a provider that stopped answering is not sold at yesterday's.
func TestEnclaveAuthorityStaleRead(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	stale := fixture.engine.clock.Now().Add(-DefaultComputePriceListSourceSettings().ShapeReadMaxAge - time.Minute)
	for _, read := range fixture.records.reads {
		read.ReadTime = stale
	}
	check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: fixture.launch(t, sidecar.EnclaveStartApproved, 1, sidecar.NewEnclaveId())}
	if offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check); err == nil {
		t.Fatalf("a stale read was sold: %+v", offer)
	}
}

// A person's own start and a keeper's come only from a device that may approve, for an enclave that exists; a Community
// launch and an indexer's are refused; and a lapsed policy never keeps a person from ending a room.
func TestEnclaveAuthorityWhoMayStart(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	enclaveId := sidecar.NewEnclaveId()
	current := &EnclaveRecord{Ref: EnclaveIncarnation{NetworkId: fixture.caller.NetworkId, EnclaveId: enclaveId, Incarnation: 1}}
	for _, start := range []uint32{sidecar.EnclaveStartPerson, sidecar.EnclaveStartKeeper} {
		check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveStart, Launch: fixture.launch(t, start, 2, enclaveId), Current: current}
		fixture.state.capable = true
		if err := fixture.AuthorizeEnclave(t.Context(), fixture.caller, check); err != nil {
			t.Fatalf("start %d refused: %v", start, err)
		}
		fixture.state.capable = false
		if fixture.AuthorizeEnclave(t.Context(), fixture.caller, check) == nil {
			t.Fatalf("start %d from a device that may not approve", start)
		}
		fixture.state.capable = true
		check.Current = nil
		if fixture.AuthorizeEnclave(t.Context(), fixture.caller, check) == nil {
			t.Fatalf("start %d of no enclave", start)
		}
	}
	create := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: fixture.launch(t, sidecar.EnclaveStartApproved, 1, enclaveId)}
	if err := fixture.AuthorizeEnclave(t.Context(), fixture.caller, create); err != nil {
		t.Fatal(err)
	}
	community := *fixture.caller
	community.Community = true
	if fixture.AuthorizeEnclave(t.Context(), &community, create) == nil {
		t.Fatal("a Community launch whose approval no server can check")
	}
	create.Launch.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	if fixture.AuthorizeEnclave(t.Context(), fixture.caller, create) == nil {
		t.Fatal("an indexer on a machine the broker chose")
	}
	create.Launch.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	create.Launch.StartAuthority = 3
	if fixture.AuthorizeEnclave(t.Context(), fixture.caller, create) == nil {
		t.Fatal("an unknown start")
	}

	fixture.held = nil
	for _, caller := range []*ComputeCaller{fixture.caller, &community} {
		if err := fixture.AuthorizeEnclave(t.Context(), caller, EnclaveBrokerCheck{Route: ComputeRouteEnclaveStop, Current: current}); err != nil {
			t.Fatalf("a stop needed the policy: %v", err)
		}
	}
	other := *fixture.caller
	other.NetworkId = sidecar.NewId()
	if fixture.AuthorizeEnclave(t.Context(), &other, EnclaveBrokerCheck{Route: ComputeRouteEnclaveStop, Current: current}) == nil {
		t.Fatal("another network's room")
	}
}

// A keeper's start keeps the egress the person chose, and runs only on the chip the enclave ran on before.
func TestEnclaveAuthorityKeeperChip(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	enclaveId := sidecar.NewEnclaveId()
	current := &EnclaveRecord{Ref: EnclaveIncarnation{NetworkId: fixture.caller.NetworkId, EnclaveId: enclaveId, Incarnation: 1},
		Egress: sidecar.EnclaveEgressExits, State: enclaveStopped}
	check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveStart, Launch: fixture.launch(t, sidecar.EnclaveStartKeeper, 2, enclaveId), Current: current}
	fixture.records.restart = true
	for _, test := range []struct {
		terms   *EnclaveTerms
		allowed bool
	}{{nil, false}, {&EnclaveTerms{ChipId: "another"}, false}, {&EnclaveTerms{ChipId: strings.Repeat("ab", 32)}, true}} {
		fixture.records.terms = test.terms
		offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check)
		if err != nil {
			t.Fatal(err)
		}
		if offer.KeeperMachineAllowed != test.allowed || !offer.Kept || offer.Egress != sidecar.EnclaveEgressExits || !offer.SuspensionRecovered {
			t.Fatalf("terms %+v gave %+v", test.terms, offer)
		}
	}
	check.Launch.StartAuthority = sidecar.EnclaveStartPerson
	offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check)
	if err != nil || offer.Kept || offer.KeeperMachineAllowed || offer.SuspensionRecovered {
		t.Fatalf("a person's start gave %+v, %v", offer, err)
	}
}

// The adapter makes rooms where the policy says and from the repository its credentials name, and the deployment is held
// to the image the device named.
func TestEnclaveAuthorityPlacement(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	credentials := "api_key: " + testCathedralApiKey + "\napi_base_url: https://rooms.example\nimage_repository: registry.example/room\n"
	provider, api := newTestCathedral(t, func(settings *CathedralEnclaveProviderSettings) {
		settings.ApiBaseUrl, settings.DedicatedHotel, settings.ChipId, settings.RoomImages = "", "", "", nil
		settings.Placement = fixture.placement
	})
	section := credentials
	provider.args.Credentials = func() ([]byte, error) { return []byte(section), nil }

	deployment, err := provider.deployment()
	if err != nil {
		t.Fatal(err)
	}
	if deployment.ApiBaseUrl != "https://rooms.example" || deployment.DedicatedHotel != "host-1" || deployment.ChipId != strings.Repeat("ab", 32) ||
		len(deployment.RoomImages) != 1 || deployment.RoomImages[testCathedralImageVersion] != "registry.example/room@sha256:"+testEnclaveImageDigest {
		t.Fatalf("deployment %+v", deployment)
	}
	check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: fixture.launch(t, sidecar.EnclaveStartApproved, 1, sidecar.NewEnclaveId())}
	if err := fixture.authorizeDeployment(t.Context(), fixture.caller, check, deployment); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*CathedralEnclaveProviderSettings){
		"host": func(settings *CathedralEnclaveProviderSettings) { settings.DedicatedHotel = "host-2" },
		"chip": func(settings *CathedralEnclaveProviderSettings) { settings.ChipId = "other" },
		"image": func(settings *CathedralEnclaveProviderSettings) {
			settings.RoomImages[testCathedralImageVersion] = "registry.example/room@sha256:" + strings.Repeat("1", 64)
		},
	} {
		changed := enclaveDeploymentCopy(deployment)
		change(changed)
		if fixture.authorizeDeployment(t.Context(), fixture.caller, check, changed) == nil {
			t.Fatalf("a deployment with another %s", name)
		}
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(check.Launch.Bootstrap, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	bootstrap.PayloadRootSha256[0] ^= 1
	changed, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{EnclaveId: sidecar.Id(bootstrap.EnclaveId), Incarnation: 1,
		NetworkId: fixture.caller.NetworkId, SidecarId: fixture.caller.SidecarId, Role: bootstrap.Role, ImageVersion: bootstrap.ImageVersion,
		PayloadRootSha256: bootstrap.PayloadRootSha256, BrokerUrl: bootstrap.BrokerUrl}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	check.Launch.Bootstrap = changed
	if fixture.authorizeDeployment(t.Context(), fixture.caller, check, deployment) == nil {
		t.Fatal("an image the policy does not pin")
	}

	// no policy, no repository, an API that is not https, an unknown field: nothing is made, and nothing is asked
	spec := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	refused := func(name string) {
		t.Helper()
		if _, err := provider.CreateVm(t.Context(), spec); err == nil {
			t.Fatalf("%s: a room was made", name)
		}
	}
	for name, changed := range map[string]string{
		"no repository":      "api_key: k\napi_base_url: https://rooms.example\n",
		"a plain http API":   "api_key: k\napi_base_url: http://rooms.example\nimage_repository: registry.example/room\n",
		"a tagged image":     "api_key: k\napi_base_url: https://rooms.example\nimage_repository: registry.example/room@sha256\n",
		"an unknown field":   credentials + "host: host-2\n",
		"no key in the file": "api_base_url: https://rooms.example\nimage_repository: registry.example/room\n",
	} {
		section = changed
		refused(name)
	}
	section = credentials
	fixture.held = nil
	refused("no policy")
	if len(api.seen()) != 0 {
		t.Fatalf("%d requests were sent for rooms that could not be made", len(api.seen()))
	}
}

// The attribution and the meter's rates are the row's own, and a row without terms charges nothing.
func TestEnclaveTermsValid(t *testing.T) {
	whole := EnclaveTerms{MemberId: sidecar.NewId(), CatalogVersion: 1, PriceRead: 1, CostPerHourNanoUsd: 1, ChipId: "chip"}
	if !whole.valid() {
		t.Fatal("whole terms refused")
	}
	for name, change := range map[string]func(*EnclaveTerms){
		"member":  func(terms *EnclaveTerms) { terms.MemberId = sidecar.Id{} },
		"version": func(terms *EnclaveTerms) { terms.CatalogVersion = 0 },
		"read":    func(terms *EnclaveTerms) { terms.PriceRead = 0 },
		"cost":    func(terms *EnclaveTerms) { terms.CostPerHourNanoUsd = 0 },
		"chip":    func(terms *EnclaveTerms) { terms.ChipId = "" },
	} {
		terms := whole
		change(&terms)
		if terms.valid() {
			t.Fatalf("terms without a %s", name)
		}
	}
}

// The network's indexer enclave is an Owner's or Admin's to start, from their own untagged device: with an approval, or as
// its keeper. A Member's, a tagged device's and a Community one is refused, and so is a start without an approval that
// isn't a keeper's, whose room would get no key.
func TestEnclaveAuthorityIndexer(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	enclaveId := sidecar.NewEnclaveId()
	launch := func(start uint32, incarnation uint64) EnclaveBrokerCheck {
		check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: fixture.launch(t, start, incarnation, enclaveId)}
		check.Launch.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		if incarnation > 1 {
			check.Route = ComputeRouteEnclaveStart
			check.Current = &EnclaveRecord{Ref: EnclaveIncarnation{NetworkId: fixture.caller.NetworkId, EnclaveId: enclaveId, Incarnation: incarnation - 1},
				Role: check.Launch.Role}
		}
		return check
	}
	as := func(change func(*ComputeCaller)) *ComputeCaller {
		caller := *fixture.caller
		change(&caller)
		return &caller
	}
	owner := as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_OWNER })
	admin := as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_ADMIN })
	for name, caller := range map[string]*ComputeCaller{"an Owner": owner, "an Admin": admin} {
		for _, check := range []EnclaveBrokerCheck{launch(sidecar.EnclaveStartApproved, 1), launch(sidecar.EnclaveStartApproved, 2), launch(sidecar.EnclaveStartKeeper, 2)} {
			if err := fixture.AuthorizeEnclave(t.Context(), caller, check); err != nil {
				t.Errorf("%s, start %d: %v", name, check.Launch.StartAuthority, err)
			}
		}
		if fixture.AuthorizeEnclave(t.Context(), caller, launch(sidecar.EnclaveStartPerson, 2)) == nil {
			t.Errorf("%s started an indexer enclave without an approval", name)
		}
		fixture.state.capable = false
		if fixture.AuthorizeEnclave(t.Context(), caller, launch(sidecar.EnclaveStartKeeper, 2)) == nil {
			t.Errorf("%s: a keeper that may not approve", name)
		}
		fixture.state.capable = true
	}
	for name, caller := range map[string]*ComputeCaller{
		"no role":              fixture.caller,
		"a Member":             as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_MEMBER }),
		"a Network admin":      as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN }),
		"an IT admin":          as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_IT_ADMIN }),
		"a tagged device":      as(func(caller *ComputeCaller) { *caller = *owner; caller.TagIds = []sidecar.Id{sidecar.NewId()} }),
		"an enclave's sidecar": as(func(caller *ComputeCaller) { *caller = *owner; caller.EnclaveIncarnation = true }),
		"an unconsented one":   as(func(caller *ComputeCaller) { *caller = *owner; caller.Consented = false }),
		"Community":            as(func(caller *ComputeCaller) { *caller = *owner; caller.Community = true }),
	} {
		for _, check := range []EnclaveBrokerCheck{launch(sidecar.EnclaveStartApproved, 1), launch(sidecar.EnclaveStartKeeper, 2)} {
			if fixture.AuthorizeEnclave(t.Context(), caller, check) == nil {
				t.Errorf("%s started an indexer enclave, start %d", name, check.Launch.StartAuthority)
			}
		}
	}

	// the same host, chip, image and price as any room of the shape
	check := launch(sidecar.EnclaveStartApproved, 1)
	stored, err := sidecartest.EnclaveLaunchApproval(fixture.caller.NetworkId, &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(),
		Incarnation: 1, Provider: sidecar.EnclaveProviderCathedral, Shape: "cpu-2", PricePerHour: 1}, check.Launch.Role)
	if err != nil {
		t.Fatal(err)
	}
	check.Launch.Action = stored.Bytes
	agents := EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: fixture.launch(t, sidecar.EnclaveStartApproved, 1, sidecar.NewEnclaveId())}
	offer, err := fixture.EnclaveOffer(t.Context(), owner, check)
	if err != nil {
		t.Fatal(err)
	}
	same, err := fixture.EnclaveOffer(t.Context(), owner, agents)
	if err != nil {
		t.Fatal(err)
	}
	if offer.PricePerHourNanoUsd != same.PricePerHourNanoUsd || *offer.Shape != *same.Shape || *offer.Terms != *same.Terms {
		t.Errorf("an indexer's room is offered as %+v, an agents' as %+v", offer, same)
	}
	fixture.held = testEnclavePolicy(t, fixture.engine.clock.Now(), "")
	if offer, err := fixture.EnclaveOffer(t.Context(), owner, check); err == nil {
		t.Errorf("offered %+v under a policy that pins no host", offer)
	}
}
