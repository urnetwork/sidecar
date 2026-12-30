//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The enclave authority of a block that has the signed policy alone (ComputeEnclaveInstallation.Policy), what it offers, its
// indexer's rules and the placement the policy gives Cathedral's adapter, over a signed test policy and synthetic records.
// No database, credential or provider call.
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
)

var testEnclaveImageDigest = strings.Repeat("0", 64)
var testEnclavePayloadRoot = strings.Repeat("cd", 32)

// A verified policy whose enclaves line pins Cathedral's host, chip and images, with the disclosure of its command access;
// without a line for none.
func testEnclavePolicy(t *testing.T, now time.Time, line string) *sidecar.ComputePolicy {
	t.Helper()
	release := newTestChutesUsdcPolicyKeys(t)
	verifier := sidecar.NewComputePolicyVerifierForTest(sidecar.DefaultAttestSettings(), release.Public(), false)
	document, signature := testSignedChutesUsdcPolicy(t, now, verifier, release, true)
	if line != "" {
		document = append([]byte(`{"enclaves":`+line+`,`), bytes.TrimPrefix(document, []byte("{"))...)
		signature = testSignComputePolicy(t, now, verifier, release, document)
	}
	policy, err := verifier.Verify(document, signature, now)
	if err != nil {
		t.Fatal(err)
	}
	if line != "" {
		policy.Disclosures = append(policy.Disclosures, &sidecar.ComputePolicyDisclosure{Id: McpEnclaveCathedralDisclosureId, Version: 1})
	}
	return policy
}

func testEnclavePins(now time.Time) string {
	return fmt.Sprintf(`{"cathedral":{"dedicated_host":"host-1","amd_chip_id":"%s","room_images":[{"version":"%s","sha256":"%s","payload_root_sha256":"%s","expires_ms":%d},{"version":"0.9.0","sha256":"%s","payload_root_sha256":"%s","expires_ms":%d}]}}`,
		strings.Repeat("ab", 32), testCathedralImageVersion, testEnclaveImageDigest, testEnclavePayloadRoot, now.Add(time.Hour).UnixMilli(),
		strings.Repeat("ef", 32), testEnclavePayloadRoot, now.Add(-time.Hour).UnixMilli())
}

// What an offer reads of the database, synthetic.
type testEnclaveAuthorityRecords struct {
	reads   []*ComputeProviderPriceRead
	version int64
	paid    model.ComputePaidLots
	restart bool
	lost    bool
	readErr error
}

func (self *testEnclaveAuthorityRecords) LatestPriceReads(context.Context) ([]*ComputeProviderPriceRead, error) {
	return self.reads, self.readErr
}

func (self *testEnclaveAuthorityRecords) CatalogVersion(context.Context) (int64, error) {
	return self.version, nil
}

func (self *testEnclaveAuthorityRecords) PaidLots(context.Context, sidecar.Id) (*model.ComputePaidLots, error) {
	return &self.paid, nil
}

func (self *testEnclaveAuthorityRecords) KeeperCause(context.Context, EnclaveIncarnation) (bool, bool, error) {
	return self.lost, self.restart, nil
}

type testEnclaveAuthorityFixture struct {
	*ComputeEnclaveAuthority
	world   *testEnclaveAuthorityWorld
	engine  *computeFixture
	records *testEnclaveAuthorityRecords
	caller  *ComputeCaller
	held    *sidecar.ComputePolicy
}

// The authority of an engine that has the policy alone, enables Cathedral and holds its gate, over synthetic records. Its
// caller is a device of the engine's network that approves for its member.
func newTestEnclaveAuthority(t *testing.T) *testEnclaveAuthorityFixture {
	t.Helper()
	settings := DefaultComputeEngineSettings()
	settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
	self := &testEnclaveAuthorityFixture{}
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
	authority, ok := broker.authority.(*ComputeEnclaveAuthority)
	if !ok {
		t.Fatalf("the broker's authority is %T", broker.authority)
	}
	self.ComputeEnclaveAuthority = authority
	registry := self.engine.engine.providers
	registry.statuses = &testEnclaveGatedStatuses{}
	catalog, err := registry.adapters[ComputeProviderIdCathedral].Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	self.records = &testEnclaveAuthorityRecords{version: 7, reads: computeProviderPriceReads(catalog, now.Add(-time.Minute))}
	authority.installation.records = self.records
	authority.installation.provider.args.Credentials = func() ([]byte, error) {
		return []byte("api_key: " + testCathedralApiKey + "\napi_base_url: https://rooms.example\nimage_repository: registry.example/room\n"), nil
	}
	source := DefaultComputePriceListSourceSettings()
	authority.installation.testPrices, err = NewComputePriceListSource(&ComputePriceListSourceArgs{
		Clock: self.engine.clock, testStore: &fakeComputeCatalogStore{},
		testShapes: func(ctx context.Context, now time.Time) ([]*model.ComputePriceListShapeOffer, error) {
			return computePriceListReadOffers(self.records.reads, now.Add(-source.ShapeReadMaxAge)), self.records.readErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	self.world = newTestEnclaveAuthorityWorldOf(t, self.engine.networkId)
	self.world.authority = authority
	self.caller = self.world.caller(self.world.device)
	self.engine.authState.admit(self.caller)
	return self
}

// The offer is the provider's own newest read at the retail price, with what the charges will be made by; without a
// policy, a price, a version or a gate there is none.
func TestEnclaveAuthorityOffer(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	check := fixture.world.approved(1, nil)
	offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check)
	if err != nil {
		t.Fatal(err)
	}
	read := fixture.records.reads[slices.IndexFunc(fixture.records.reads, func(read *ComputeProviderPriceRead) bool { return read.ItemId == "cpu-2" })]
	cost, err := computeNanoGammaToNanoUsd(read.HourNanoGamma, read.GammaNanoUsd)
	if err != nil {
		t.Fatal(err)
	}
	retail, err := model.ComputeRetailPrice(fixture.installation.settings.ledger(), model.ComputePriceClassHour, cost)
	if err != nil {
		t.Fatal(err)
	}
	if offer.PricePerHourNanoUsd != retail || offer.PricePerHourNanoUsd <= cost || offer.Tier != "pro" || offer.Kept || offer.Shape.ShapeId != "cpu-2" ||
		offer.Shape.Label != sidecar.ComputeLabelNone || offer.AccountCpuMaxCount != 1 {
		t.Fatalf("offer %+v, shape %+v, want the price %d", offer, offer.Shape, retail)
	}
	want := EnclaveChargeTerms{MemberId: fixture.caller.MemberId, CatalogVersion: 7, PriceRead: read.ReadHour().UnixMilli(), CostPerHourNanoUsd: cost}
	if offer.Charge == nil || *offer.Charge != want {
		t.Fatalf("terms %+v, want %+v", offer.Charge, want)
	}
	// an agent-only network is offered the same machine and price, its call's member not among them
	agent, err := fixture.AgentEnclaveOffer(t.Context(), fixture.caller.NetworkId, "cpu-2")
	want.MemberId = sidecar.Id{}
	if err != nil || agent.PricePerHourNanoUsd != retail || agent.Tier != "pro" || *agent.Shape != *offer.Shape || agent.Charge == nil || *agent.Charge != want {
		t.Fatalf("an agent's offer %+v, %v", agent, err)
	}
	if agent, err := fixture.AgentEnclaveOffer(t.Context(), fixture.caller.NetworkId, "cpu-none"); err == nil {
		t.Fatalf("an agent was offered a shape nobody sells: %+v", agent)
	}

	// a day after its first payment the account's own limit ends
	paid := fixture.engine.clock.Now().Add(-24 * time.Hour)
	fixture.records.paid.OldestTime = &paid
	if offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check); err != nil || offer.AccountCpuMaxCount != 0 {
		t.Fatalf("a day after the first payment: %+v, %v", offer, err)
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
	if offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, fixture.world.approved(1, nil)); err == nil {
		t.Fatalf("a stale read was sold: %+v", offer)
	}
}

// A keeper's start keeps the egress the person chose, and runs only on the chip the enclave ran on before.
func TestEnclaveAuthorityKeeperChip(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	fixture.world.role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	check := fixture.world.start(sidecar.EnclaveStartKeeper)
	fixture.records.restart = true
	for _, test := range []struct {
		chipId  string
		allowed bool
	}{{"", false}, {"another", false}, {strings.Repeat("ab", 32), true}} {
		check.Current.ChipId = test.chipId
		offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check)
		if err != nil {
			t.Fatal(err)
		}
		if offer.KeeperMachineAllowed != test.allowed || !offer.Kept || offer.Egress != sidecar.EnclaveEgressExits || !offer.SuspensionRecovered {
			t.Fatalf("the chip %q gave %+v", test.chipId, offer)
		}
	}
	// what a failed start of the keeper's rests on
	fixture.records.restart, fixture.records.lost = false, true
	if offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, check); err != nil || !offer.LossConfirmed || offer.SuspensionRecovered {
		t.Fatalf("a start after a loss gave %+v, %v", offer, err)
	}
	fixture.records.restart = true
	fixture.world.role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	offer, err := fixture.EnclaveOffer(t.Context(), fixture.caller, fixture.world.start(sidecar.EnclaveStartPerson))
	if err != nil || offer.Kept || offer.KeeperMachineAllowed || offer.SuspensionRecovered || offer.LossConfirmed {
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
		settings.Placement = fixture.installation.provider.settings.Placement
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
	root, err := hex.DecodeString(testEnclavePayloadRoot)
	if err != nil {
		t.Fatal(err)
	}
	launch := func(payloadRoot []byte) EnclaveBrokerCheck {
		t.Helper()
		bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
			EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, NetworkId: fixture.caller.NetworkId, SidecarId: fixture.caller.SidecarId,
			Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, ImageVersion: testCathedralImageVersion, PayloadRootSha256: payloadRoot,
			BrokerUrl: "https://compute.example",
		}, sidecar.DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		return EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: &protocol.EnclaveCreateRequest{Shape: "cpu-2",
			Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Bootstrap: bootstrap}}
	}
	check := launch(root)
	if err := fixture.installation.authorizeDeployment(t.Context(), fixture.caller, check, deployment); err != nil {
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
		if fixture.installation.authorizeDeployment(t.Context(), fixture.caller, check, changed) == nil {
			t.Fatalf("a deployment with another %s", name)
		}
	}
	digest, err := hex.DecodeString(testEnclaveImageDigest)
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string][]byte{"another payload root": bytes.Repeat([]byte{0xce}, 32), "the image's digest in its payload root's place": digest} {
		if fixture.installation.authorizeDeployment(t.Context(), fixture.caller, launch(other), deployment) == nil {
			t.Fatalf("a launch with %s", name)
		}
	}
	disclosures := fixture.held.Disclosures
	fixture.held.Disclosures = nil
	if fixture.installation.authorizeDeployment(t.Context(), fixture.caller, check, deployment) == nil {
		t.Fatal("a launch under a policy without the disclosure")
	}
	fixture.held.Disclosures = disclosures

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

// What an incarnation is charged by is whole, or no launch takes it.
func TestEnclaveTermsValid(t *testing.T) {
	whole := EnclaveChargeTerms{MemberId: sidecar.NewId(), CatalogVersion: 1, PriceRead: 1, CostPerHourNanoUsd: 1}
	if !whole.valid() {
		t.Fatal("whole terms refused")
	}
	for name, change := range map[string]func(*EnclaveChargeTerms){
		"member":  func(terms *EnclaveChargeTerms) { terms.MemberId = sidecar.Id{} },
		"version": func(terms *EnclaveChargeTerms) { terms.CatalogVersion = -1 },
		"read":    func(terms *EnclaveChargeTerms) { terms.PriceRead = 0 },
		"cost":    func(terms *EnclaveChargeTerms) { terms.CostPerHourNanoUsd = 0 },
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
	world := fixture.world
	world.role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	approved, second, keeper := world.approved(1, nil), world.approved(2, nil), world.start(sidecar.EnclaveStartKeeper)
	second.Route, second.Current = ComputeRouteEnclaveStart, keeper.Current
	as := func(change func(*ComputeCaller)) *ComputeCaller {
		caller := *fixture.caller
		caller.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
		change(&caller)
		return &caller
	}
	owner := as(func(*ComputeCaller) {})
	admin := as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_ADMIN })
	for name, caller := range map[string]*ComputeCaller{"an Owner": owner, "an Admin": admin} {
		for _, check := range []EnclaveBrokerCheck{approved, second, keeper} {
			if err := fixture.AuthorizeEnclave(t.Context(), caller, check); err != nil {
				t.Errorf("%s, start %d: %v", name, check.Launch.StartAuthority, err)
			}
		}
		world.refuses(name+"'s start without an approval", caller, world.start(sidecar.EnclaveStartPerson))
		reader := *caller
		reader.SidecarId = world.reader
		world.refuses(name+"'s keeper that may not approve", &reader, keeper)
	}
	for name, caller := range map[string]*ComputeCaller{
		"no role":              fixture.caller,
		"a Member":             as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_MEMBER }),
		"a Network admin":      as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN }),
		"an IT admin":          as(func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_IT_ADMIN }),
		"a tagged device":      as(func(caller *ComputeCaller) { caller.TagIds = []sidecar.Id{sidecar.NewId()} }),
		"an enclave's sidecar": as(func(caller *ComputeCaller) { caller.EnclaveIncarnation = true }),
		"an unconsented one":   as(func(caller *ComputeCaller) { caller.Consented = false }),
		"Community":            as(func(caller *ComputeCaller) { caller.Community = true }),
	} {
		world.refuses(name+"'s approved indexer", caller, approved)
		world.refuses(name+"'s keeper", caller, keeper)
	}
	// a keeper restarts what ran, never on other terms and never a first incarnation
	reshaped := world.start(sidecar.EnclaveStartKeeper)
	reshaped.Current.ShapeId = "cpu-4"
	world.refuses("a keeper's start of another shape", owner, reshaped)
	first := world.start(sidecar.EnclaveStartKeeper)
	first.Current = nil
	world.refuses("a keeper's start of no enclave", owner, first)

	// the same host, chip, image and price as any room of the shape
	offer, err := fixture.EnclaveOffer(t.Context(), owner, approved)
	if err != nil {
		t.Fatal(err)
	}
	world.role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	same, err := fixture.EnclaveOffer(t.Context(), owner, world.approved(1, nil))
	if err != nil {
		t.Fatal(err)
	}
	if offer.PricePerHourNanoUsd != same.PricePerHourNanoUsd || *offer.Shape != *same.Shape || *offer.Charge != *same.Charge {
		t.Errorf("an indexer's room is offered as %+v, an agents' as %+v", offer, same)
	}
	fixture.held = testEnclavePolicy(t, fixture.engine.clock.Now(), "")
	if offer, err := fixture.EnclaveOffer(t.Context(), owner, approved); err == nil {
		t.Errorf("offered %+v under a policy that pins no host", offer)
	}
}
