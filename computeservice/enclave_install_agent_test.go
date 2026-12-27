// An agent-only network's own enclave launch at an installed broker (DESIGN-MCP §51.6): the checks a device's launch
// meets in the guard and in permits, which no route brings to this one.

package computeservice

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A block's authority that offers an agent-only network's launch terms, the network's first day's.
type testEnclaveAgentAuthority struct {
	testEnclaveBrokerAuthority
	offer *EnclaveBrokerOffer
	err   error
}

func (self *testEnclaveAgentAuthority) AgentEnclaveOffer(ctx context.Context, networkId sidecar.Id, shapeId string) (*EnclaveBrokerOffer, error) {
	return self.offer, self.err
}

// An installed broker with a network whose first device is the running incarnation.
type testEnclaveAgentLaunches struct {
	t            *testing.T
	network      *sidecartest.AdmissionNet
	fixture      *computeFixture
	installation *enclaveBrokerInstallation
	running      *ComputeCaller
	authority    *testEnclaveAgentAuthority
	// what the deployment's check was asked for, and its answer
	deployment      []*ComputeCaller
	deploymentError error
}

func newTestEnclaveAgentLaunches(t *testing.T) *testEnclaveAgentLaunches {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	self := &testEnclaveAgentLaunches{t: t, network: sidecartest.NewAdmissionNet(t, tier), authority: &testEnclaveAgentAuthority{offer: &EnclaveBrokerOffer{
		Shape: &ComputeProviderShape{ShapeId: "cpu-2", Label: sidecar.ComputeLabelNone}, PricePerHourNanoUsd: 24_000_000, Tier: "team", AccountCpuMaxCount: 1,
		Charge: &EnclaveChargeTerms{CatalogVersion: 5, PriceRead: 1_700_000_000_000, CostPerHourNanoUsd: 20_000_000},
	}}}
	t.Cleanup(self.network.Close)

	settings := DefaultComputeEngineSettings()
	settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
	cathedral := DefaultCathedralEnclaveProviderSettings()
	cathedral.ApiBaseUrl, cathedral.ChipId, cathedral.DedicatedHotel = "https://rooms.example", testCathedralChipId, testCathedralHost
	cathedral.RoomImages[testCathedralImageVersion] = testCathedralImage
	policy := testCathedralPolicy(t, nil)
	self.fixture = newComputeFixture(t, &computeFixtureOptions{settings: settings, editDeps: func(deps *ComputeEngineDeps) {
		deps.Env = &testEnclaveWindowEnv{}
		deps.Policy = func() *sidecar.ComputePolicy { return policy }
		deps.EnclaveInstallation = &ComputeEnclaveInstallation{
			Cathedral: cathedral, Authority: self.authority,
			Attribution: func(context.Context, EnclaveIncarnation, time.Time) (controller.ComputeEnclaveChargeSource, error) {
				return controller.ComputeEnclaveChargeSource{}, ErrEnclaveInvalid
			},
			AuthorizeDeployment: func(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck, settings *CathedralEnclaveProviderSettings) error {
				self.deployment = append(self.deployment, caller)
				return self.deploymentError
			},
		}
	}})
	if self.fixture.engine.deps.enclaves == nil {
		t.Fatal("no installed broker")
	}
	self.installation = self.fixture.engine.deps.enclaves.rooms.installation
	self.running = self.read()
	(&testEnclaveCallers{clock: self.network.Clock()}).serveAs(t, self.fixture, self.running)
	return self
}

// The network's first device as the broker authenticates it now.
func (self *testEnclaveAgentLaunches) read() *ComputeCaller {
	self.t.Helper()
	config := self.network.State()
	acl, err := config.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	gate := newTestComputeGate()
	gate.snapshots[self.network.NetworkId()] = &sidecar.AclGateSnapshot{Pin: config.Pin(), Config: config, Acl: acl}
	principal := testComputePrincipal(self.network.NetworkId(), self.network.Owner().SidecarId)
	principal.ExpiresAt = self.network.Clock().Now().Add(24 * time.Hour)
	caller, answer := NewComputeAuthState(gate, &testComputeRevocations{}, self.network.Clock()).Caller(principal)
	if answer != ComputeAuthAllowed {
		self.t.Fatalf("the state answers %v", answer)
	}
	return caller
}

// A birth's launch, or the running incarnation's of its successor, as the MCP enclave's broker makes them.
func (self *testEnclaveAgentLaunches) launch(successor bool) *EnclaveLaunchRequest {
	self.t.Helper()
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, NetworkId: self.running.NetworkId, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion: testCathedralImageVersion, PayloadRootSha256: make([]byte, 32), BrokerUrl: "https://compute.example",
		SidecarId: self.running.SidecarId,
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	launch := &EnclaveLaunchRequest{
		NetworkId: self.running.NetworkId, SidecarId: self.running.SidecarId, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		Shape: &ComputeProviderShape{ShapeId: "cpu-2", Label: sidecar.ComputeLabelNone}, PricePerHourNanoUsd: 24_000_000,
		Tier: "team", AccountCpuMaxCount: 1,
		Charge: &EnclaveChargeTerms{MemberId: self.running.MemberId, CatalogVersion: 5, PriceRead: 1_700_000_000_000, CostPerHourNanoUsd: 20_000_000},
		Spec: &ComputeVmSpec{Incarnation: 1, ShapeId: "cpu-2", ImageVersion: testCathedralImageVersion, Bootstrap: bootstrap,
			BootstrapSha256: bootstrapSha256[:]},
		Authorization: &EnclaveAuthorization{}, birthKey: [32]byte{1}, recheck: func(context.Context) error { return nil },
	}
	if successor {
		launch.successorOf = self.running
	}
	return launch
}

// Requires that the broker's own check before a hold and before a room admits or refuses both launches at this step.
func (self *testEnclaveAgentLaunches) require(label string, birth bool, successor bool) {
	self.t.Helper()
	for _, c := range []struct{ successor, admitted bool }{{admitted: birth}, {successor: true, admitted: successor}} {
		err := self.installation.unaccepted(self.t.Context(), self.launch(c.successor))
		if err == nil {
			self.t.Fatalf("%s: accepted with no gated seller", label)
		}
		if admitted := !errors.Is(err, errEnclaveAgentLaunch); admitted != c.admitted {
			self.t.Errorf("%s, successor %v: admitted %v: %v", label, c.successor, admitted, err)
		}
	}
}

// The tier, a new account's limit, the price and what a charge names are the block's own answer now, whatever the call
// brings: a call that named a larger tier or no limit once had it, and one with no terms made a room no one was charged
// for.
func TestEnclaveInstallationHoldsAgentLaunchesToItsOffer(t *testing.T) {
	launches := newTestEnclaveAgentLaunches(t)
	for label, change := range map[string]func(launch *EnclaveLaunchRequest){
		"another tier":      func(launch *EnclaveLaunchRequest) { launch.Tier = "pro" },
		"no account limit":  func(launch *EnclaveLaunchRequest) { launch.AccountCpuMaxCount = 0 },
		"another price":     func(launch *EnclaveLaunchRequest) { launch.PricePerHourNanoUsd-- },
		"another machine":   func(launch *EnclaveLaunchRequest) { launch.Shape.VcpuCount++ },
		"no charge terms":   func(launch *EnclaveLaunchRequest) { launch.Charge = nil },
		"no member":         func(launch *EnclaveLaunchRequest) { launch.Charge.MemberId = sidecar.Id{} },
		"another cost":      func(launch *EnclaveLaunchRequest) { launch.Charge.CostPerHourNanoUsd-- },
		"another catalog":   func(launch *EnclaveLaunchRequest) { launch.Charge.CatalogVersion++ },
		"another read hour": func(launch *EnclaveLaunchRequest) { launch.Charge.PriceRead++ },
	} {
		for _, successor := range []bool{false, true} {
			launch := launches.launch(successor)
			change(launch)
			if err := launches.installation.unaccepted(t.Context(), launch); !errors.Is(err, errEnclaveAgentLaunch) {
				t.Errorf("%s, successor %v: %v", label, successor, err)
			}
		}
	}
	other := launches.launch(true)
	other.Charge.MemberId = sidecar.NewId()
	if err := launches.installation.unaccepted(t.Context(), other); !errors.Is(err, errEnclaveAgentLaunch) {
		t.Errorf("a successor charged to another member: %v", err)
	}
	launches.authority.err = errors.New("synthetic")
	launches.require("an offer that does not read", false, false)
	launches.authority.err = nil
	launches.require("the block's own offer", true, true)
	launches.installation.agentOffers = nil
	launches.require("a block that offers nothing", false, false)
}

// The compute gate, the network's standing, an operator's hold and the deployment's check each stop a birth and a
// successor. Neither launch passed the guard, so with the gate closed an agent's call still made a room.
func TestEnclaveInstallationHoldsAgentLaunchesToTheGuard(t *testing.T) {
	launches := newTestEnclaveAgentLaunches(t)
	fixture, networkId := launches.fixture, connect.Id(launches.running.NetworkId)
	launches.require("all open", true, true)
	if asked := launches.deployment; len(asked) != 2 || asked[0].MemberId != (sidecar.Id{}) || asked[0].SidecarId != launches.running.SidecarId ||
		asked[1].MemberId != launches.running.MemberId {
		t.Fatalf("the deployment was asked for %+v", asked)
	}

	fixture.gates.OpenService(sidecar.ServiceGateCompute)
	launches.require("the gate closed", false, false)
	fixture.gates.AddServiceNetworks(sidecar.ServiceGateCompute, networkId)
	launches.require("the gate open again", true, true)

	fixture.abuse.Set(networkId, sidecar.AbuseStandingSuspended, true)
	launches.require("a suspended network", false, false)
	fixture.abuse.Unload(networkId)
	launches.require("a standing not loaded", false, false)
	fixture.abuse.Set(networkId, sidecar.AbuseStandingStandard, true)
	testAbuseHoldAct(t, fixture, model.ComputeAbuseHoldReasonMining, true)
	launches.require("an operator's hold", false, false)
	testAbuseHoldAct(t, fixture, model.ComputeAbuseHoldReasonMining, false)

	launches.deploymentError = ErrEnclaveInvalid
	launches.require("the deployment refuses", false, false)
	launches.deploymentError = nil
	launches.require("the deployment admits", true, true)
}

// A successor is also held to its network's own policy, and to the running incarnation's authority at each step, as a
// device's launch is. A birth has neither yet.
func TestEnclaveInstallationHoldsASuccessorToItsNetwork(t *testing.T) {
	launches := newTestEnclaveAgentLaunches(t)
	fixture := launches.fixture
	launches.require("the network's first policy", true, true)

	expires := launches.running.Principal.ExpiresAt
	launches.running.Principal.ExpiresAt = fixture.clock.Now()
	launches.require("its token expired", true, false)
	launches.running.Principal.ExpiresAt = expires

	other := *launches.running
	other.Snapshot = nil
	fixture.authState.admit(&other)
	launches.require("no verified policy", true, false)
	fixture.authState.admit(launches.running)
	launches.require("the policy read again", true, true)

	launches.network.SaveAclPolicy([]byte(`{"grants": []}`), nil)
	fixture.authState.admit(launches.read())
	launches.require("a policy that lets nobody create one", true, false)
	// a rule's shapes hold here too, by the signed rows alone (DESIGN-COMPUTE §16.6)
	for _, c := range []struct {
		shape    string
		admitted bool
	}{{shape: "cpu-1"}, {shape: "cpu-2", admitted: true}} {
		launches.network.SaveAclPolicy([]byte(`{"grants": [{"src": ["autogroup:member"], "dst": ["compute:enclave"], "allow": ["create"], "shapes": ["`+c.shape+`"]}]}`), nil)
		fixture.authState.admit(launches.read())
		launches.require("a policy that lets a member create "+c.shape, true, c.admitted)
	}
	fixture.authState.admit(launches.running)
	launches.require("the first policy again", true, true)

	fixture.authState.revoke(launches.running.SidecarId)
	launches.require("the running incarnation revoked", true, false)
}
