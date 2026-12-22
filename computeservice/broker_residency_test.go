package computeservice

import (
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Supply the same loaded ACL snapshot that the engine reads after checking
// the caller. A nil snapshot exercises an unavailable projection.
func testComputePlacement(t *testing.T, fixture *computeFixture, rows *protocol.AclComputeRows, community bool) {
	t.Helper()
	caller := &ComputeCaller{NetworkId: fixture.networkId, ClientId: fixture.clientId, SidecarId: fixture.sidecarId, MemberId: fixture.memberId, Consented: true, Community: community}
	if rows != nil {
		gate := newTestComputeGate()
		gate.install(t, fixture.networkId, &protocol.AclRows{ComputeRows: rows}, sidecartest.NewFakeAclView())
		caller.Snapshot = gate.snapshots[fixture.networkId]
	}
	fixture.authState.admit(caller)
}

// A narrowed projection cannot authorize a direct model. Missing or malformed
// projections are unknown. Only the device has Community's policy.
func TestComputeResidencyDirect(t *testing.T) {
	unknown := &protocol.AclComputeRows{}
	unknown.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 10, protowire.VarintType), 1))
	for _, tc := range []struct {
		rows *protocol.AclComputeRows
		code ComputeRefusalCode
	}{
		{nil, ComputeRefusalUnavailable},
		{unknown, ComputeRefusalUnavailable},
		{&protocol.AclComputeRows{Residency: `{"allow":["FI"],"allow":["US"]}`}, ComputeRefusalUnavailable},
		{&protocol.AclComputeRows{Residency: `{"deny":["US"],"allow":["FI"]}`}, ComputeRefusalUnavailable},
		{&protocol.AclComputeRows{Residency: `"anywhere"`}, ComputeRefusalUnavailable},
		{&protocol.AclComputeRows{Residency: `"custodian"`}, ComputeRefusalUpgradeRequired},
		{&protocol.AclComputeRows{Residency: `{"allow":["EU/EEA"]}`}, ComputeRefusalUpgradeRequired},
		{&protocol.AclComputeRows{Residency: `{"deny":["US"]}`}, ComputeRefusalUpgradeRequired},
	} {
		world := newTestDirectWorld(t, nil)
		testComputePlacement(t, world.fixture, tc.rows, false)
		response := world.authorize(world.request(testComputeId("direct-refusal"), "{}"))
		requireComputeRefusal(t, response, http.StatusServiceUnavailable, tc.code)
		if holds, _, _ := world.ledger.state(); len(holds) != 0 || len(world.signer.signed()) != 0 {
			t.Fatal("a refused placement held or signed")
		}
	}
	for _, community := range []bool{false, true} {
		world := newTestDirectWorld(t, nil)
		rows := &protocol.AclComputeRows{}
		if community {
			rows = nil
		}
		testComputePlacement(t, world.fixture, rows, community)
		request := world.request(testComputeId("ordinary-model"), "{}")
		world.requireSigned(request, world.answer(world.authorize(request)))
	}
}

// Refuse both prepare and an already prepared invocation if the network
// narrowed residency after the grant was issued.
func TestComputeResidencyTee(t *testing.T) {
	routes := newTestTeeRoutes(t)
	restricted := &protocol.AclComputeRows{Residency: `{"allow":["FI"]}`}
	testComputePlacement(t, routes.fixture, restricted, false)
	status, _, refusal := routes.prepare(routes.prepareRequest())
	if status != http.StatusServiceUnavailable || !strings.Contains(refusal, string(ComputeRefusalUpgradeRequired)) || len(routes.relay.operations.grants) != 0 {
		t.Fatalf("restricted prepare %d %s", status, refusal)
	}
	testComputePlacement(t, routes.fixture, &protocol.AclComputeRows{}, false)
	if status, _, refusal := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("ordinary prepare %d %s", status, refusal)
	}
	testComputePlacement(t, routes.fixture, restricted, false)
	status, _, refusal = routes.invoke(routes.invokeRequest())
	if status != http.StatusServiceUnavailable || !strings.Contains(refusal, string(ComputeRefusalUpgradeRequired)) || len(routes.relay.calls) != 0 {
		t.Fatalf("restricted invocation %d %s", status, refusal)
	}
}

// A held placement cannot consume a human approval. Lifecycle cleanup and
// settlement must remain reachable under the same restriction.
func TestComputeResidencyEnclave(t *testing.T) {
	ran := &countingComputeHandler{}
	gate := &fakeComputeApprovalGate{}
	fixture := newComputeFixture(t, &computeFixtureOptions{handlers: countingComputeHandlers(ran), approvalGate: gate})
	testComputePlacement(t, fixture, &protocol.AclComputeRows{Residency: `"custodian"`}, false)
	enclave := "/v1/enclaves/" + sidecar.EvsKeyId(testComputeId("enclave-1"))
	headers := map[string]string{ComputeIdempotencyKeyHeader: "create-1"}
	for _, path := range []string{"/v1/enclaves", enclave + "/start", enclave + "/provision"} {
		response := fixture.serve(http.MethodPost, path, fixture.token(), "", headers)
		requireComputeRefusal(t, response, http.StatusServiceUnavailable, ComputeRefusalUpgradeRequired)
	}
	if ran.count() != 0 || len(gate.kinds) != 0 {
		t.Fatal("consumed approval or started a restricted placement")
	}
	for _, path := range []string{enclave + "/stop", "/v1/infer/settle", "/v1/infer/dispute"} {
		if response := fixture.serve(http.MethodPost, path, fixture.token(), "", nil); response.Code != http.StatusOK {
			t.Fatalf("%s refused with %d", path, response.Code)
		}
	}
}
