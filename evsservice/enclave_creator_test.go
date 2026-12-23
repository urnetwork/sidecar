// An agents' enclave places and activates the agent repo its own RepoCreate made, holding its write right alone
// (DESIGN-COMPUTE §16.6, EvsRoute.EnclaveCreator), and nothing else of an admin's.

package evsservice

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An agent repo enclaveId created for its sponsor, whose device administers it.
func (self *evsFixture) projectEnclaveRepo(repoId sidecar.Id, enclaveId sidecar.Id, sponsorDeviceId sidecar.Id) {
	self.auth.setRepo(repoId, &EvsRepoFacts{
		Kind: protocol.RepoKind_REPO_KIND_AGENT, NetworkId: sidecar.Id(self.networkId), OwnerMemberId: testId("sponsor"), EnclaveCreatorId: enclaveId,
	})
	self.auth.grant(enclaveId, repoId, sidecar.AclEvsWrite)
	self.auth.grant(sponsorDeviceId, repoId, sidecar.AclEvsAdmin)
}

// PUT or activate of repoId by sidecarId with a token of role: 200, or the refusal's code.
func (self *evsFixture) creation(method string, repoId sidecar.Id, suffix string, sidecarId sidecar.Id, role string) (int, protocol.EvsRefusalCode) {
	recorder := self.serve(method, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+suffix, self.token(sidecarId, repoScope(repoId, role)), nil)
	if testStatusSucceeded(recorder.Code) {
		return recorder.Code, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	}
	return recorder.Code, refusalOf(self.t, recorder).GetCode()
}

func TestEvsEnclavePlacesAndActivatesItsAgentRepo(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, enclaveId, sponsorDeviceId, groupId := testId("agent repo"), testId("enclave"), testId("sponsor device"), testId("group")
	// before the state holds the RepoCreate the client waits, as every creator does
	if status, code := fixture.creation(http.MethodPut, repoId, "", enclaveId, "rw"); status != http.StatusConflict || code != protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING {
		t.Fatalf("before the RepoCreate: %d %s", status, code)
	}
	fixture.projectEnclaveRepo(repoId, enclaveId, sponsorDeviceId)
	if status, code := fixture.creation(http.MethodPost, repoId, "/activate", enclaveId, "rw"); status != http.StatusNotFound {
		t.Fatalf("activate before the placing: %d %s", status, code)
	}
	for range 2 {
		if status, code := fixture.creation(http.MethodPut, repoId, "", enclaveId, "rw"); status != http.StatusOK {
			t.Fatalf("the enclave's place: %d %s", status, code)
		}
	}
	if place := fixture.placement(repoId); place == nil || place.CreatorSidecarId != enclaveId {
		t.Fatalf("place/ %+v", place)
	}
	if object := fixture.repoObject(repoId); object.GetKind() != protocol.RepoKind_REPO_KIND_AGENT || !bytes.Equal(object.GetOwnerMemberId(), testId("sponsor").Bytes()) {
		t.Fatalf("repo/ %v", object)
	}
	if status, code := fixture.creation(http.MethodPost, repoId, "/activate", enclaveId, "rw"); status != http.StatusConflict || code != protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY {
		t.Fatalf("activate with no group: %d %s", status, code)
	}
	fixture.formGroup(repoId, groupId, true)
	for range 2 {
		if status, code := fixture.creation(http.MethodPost, repoId, "/activate", enclaveId, "rw"); status != http.StatusOK {
			t.Fatalf("the enclave's activation: %d %s", status, code)
		}
	}
	// a daemon that stopped before its card named the repo goes through both again
	if status, code := fixture.creation(http.MethodPut, repoId, "", enclaveId, "rw"); status != http.StatusOK {
		t.Fatalf("placing the active repo again: %d %s", status, code)
	}
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("repo/ %v", object)
	}
}

// Nobody else's write places or activates, and the enclave's own reaches no other lifecycle route, kind or repo.
func TestEvsEnclaveCreatorTakesNothingElse(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, enclaveId, sponsorDeviceId := testId("agent repo"), testId("enclave"), testId("sponsor device")
	fixture.projectEnclaveRepo(repoId, enclaveId, sponsorDeviceId)
	writer := testId("another enclave of the sponsor")
	fixture.auth.grant(writer, repoId, sidecar.AclEvsWrite)
	reader := testId("a reader")
	fixture.auth.grant(reader, repoId, sidecar.AclEvsRead)
	// an agent repo a device made, one of another kind that names an enclave, and one the enclave may no longer write
	deviceRepoId, otherKindId, endedId := testId("a device's agent repo"), testId("a vault"), testId("an ended creator's repo")
	fixture.projectEnclaveRepo(deviceRepoId, sidecar.Id{}, sponsorDeviceId)
	fixture.auth.grant(enclaveId, deviceRepoId, sidecar.AclEvsWrite)
	fixture.projectEnclaveRepo(otherKindId, enclaveId, sponsorDeviceId)
	fixture.auth.setRepo(otherKindId, &EvsRepoFacts{
		Kind: protocol.RepoKind_REPO_KIND_VAULT, NetworkId: sidecar.Id(fixture.networkId), OwnerMemberId: testId("sponsor"), EnclaveCreatorId: enclaveId,
	})
	fixture.projectEnclaveRepo(endedId, enclaveId, sponsorDeviceId)
	fixture.auth.grantOnly(enclaveId, endedId, sidecar.AclEvsRead)
	for _, refused := range []struct {
		name      string
		repoId    sidecar.Id
		sidecarId sidecar.Id
		role      string
	}{
		{name: "another writer", repoId: repoId, sidecarId: writer, role: "rw"},
		{name: "a reader", repoId: repoId, sidecarId: reader, role: "r"},
		{name: "the enclave reading", repoId: repoId, sidecarId: enclaveId, role: "r"},
		{name: "the enclave asking admin", repoId: repoId, sidecarId: enclaveId, role: "admin"},
		{name: "a device's agent repo", repoId: deviceRepoId, sidecarId: enclaveId, role: "rw"},
		{name: "another kind", repoId: otherKindId, sidecarId: enclaveId, role: "rw"},
		{name: "an enclave that no longer writes", repoId: endedId, sidecarId: enclaveId, role: "rw"},
	} {
		if status, code := fixture.creation(http.MethodPut, refused.repoId, "", refused.sidecarId, refused.role); status != http.StatusForbidden || code != protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE {
			t.Errorf("%s: %d %s", refused.name, status, code)
		}
		if fixture.placement(refused.repoId) != nil {
			t.Fatalf("%s placed the repo", refused.name)
		}
	}
	// a sponsor's device, its admin, places and activates it as before
	if status, code := fixture.creation(http.MethodPut, repoId, "", sponsorDeviceId, "admin"); status != http.StatusOK {
		t.Fatalf("the sponsor's device: %d %s", status, code)
	}
	fixture.formGroup(repoId, testId("group"), true)
	if status, code := fixture.creation(http.MethodPost, repoId, "/activate", writer, "rw"); status != http.StatusForbidden || code != protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE {
		t.Errorf("another writer's activation: %d %s", status, code)
	}
	for _, route := range []struct {
		method string
		suffix string
	}{{method: http.MethodDelete}, {method: http.MethodPost, suffix: "/restore"}, {method: http.MethodPost, suffix: "/activate/migration"}} {
		if status, code := fixture.creation(route.method, repoId, route.suffix, enclaveId, "rw"); status != http.StatusForbidden || code != protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE {
			t.Errorf("%s %s by the enclave: %d %s", route.method, route.suffix, status, code)
		}
	}
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_KEYING {
		t.Errorf("repo/ %v", object)
	}
}

// The fact as the network's own signed state gives it: the enclave whose RepoCreate made the repo, for the kind alone.
func TestAclEvsEnclaveCreator(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	network := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(network.Close)
	vaultId, runner := network.AdmitVaultRunner()
	if !network.State().AuthFeatureOn(sidecar.AuthFeatureAgentRepos) {
		network.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureEnclaves | sidecar.AuthFeatureAgentRepos)})
	}
	repoId := network.Id("the runner's agent repo")
	network.MustLand(network.Sign(runner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.Header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENT, LabelMac: bytes.Repeat([]byte{7}, sidecar.AgentRepoLabelMacByteCount),
	}))
	states := sidecartest.NewFakeAclContractStates()
	acl, err := network.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if err := states.Install(network.NetworkId(), acl.Rows(), network.State()); err != nil {
		t.Fatal(err)
	}
	gate := NewAclEvsAuthState(states, &testRevocations{})
	id := connect.Id(runner.SidecarId)
	at := time.UnixMilli(network.State().TimeMs())
	principal := &sidecar.Principal{NetworkId: connect.Id(network.NetworkId()), SidecarId: &id, Audience: "evs", IssuedAt: at}
	facts, answer := gate.Repo(principal, repoId)
	if answer != EvsAuthAllowed || facts.EnclaveCreatorId != runner.SidecarId || facts.Kind != protocol.RepoKind_REPO_KIND_AGENT {
		t.Fatalf("the agent repo's facts %+v, %v", facts, answer)
	}
	if gate.HonorScope(principal, repoId, sidecar.AclEvsRead|sidecar.AclEvsWrite, at) != EvsAuthAllowed ||
		gate.HonorScope(principal, repoId, sidecar.AclEvsAdmin, at) != EvsAuthDenied {
		t.Error("the enclave's rights on the repo it created")
	}
	if facts, answer := gate.Repo(principal, vaultId); answer != EvsAuthAllowed || facts.EnclaveCreatorId != (sidecar.Id{}) {
		t.Errorf("the vault's facts %+v, %v", facts, answer)
	}
}

// An arrival under a migration is an admin's: the enclave's write right neither places its agent repo arriving nor
// activates one an admin did.
func TestEvsEnclaveCreatorTakesNoArrival(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, enclaveId, sponsorDeviceId := testId("agent repo"), testId("enclave"), testId("sponsor device")
	fixture.projectEnclaveRepo(repoId, enclaveId, sponsorDeviceId)
	arrival := "?migration=" + sidecar.EvsKeyId(testId("migration"))
	if status, code := fixture.creation(http.MethodPut, repoId, arrival, enclaveId, "rw"); status != http.StatusForbidden || code != protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE || fixture.placement(repoId) != nil {
		t.Fatalf("the enclave's arrival: %d %s, placed %+v", status, code, fixture.placement(repoId))
	}
	if status, code := fixture.creation(http.MethodPut, repoId, arrival, sponsorDeviceId, "admin"); status != http.StatusOK {
		t.Fatalf("an admin's arrival: %d %s", status, code)
	}
	fixture.formGroup(repoId, testId("group"), true)
	if status, code := fixture.creation(http.MethodPost, repoId, "/activate", enclaveId, "rw"); status != http.StatusForbidden || code != protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE {
		t.Fatalf("the enclave's activation of an arrival: %d %s", status, code)
	}
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Errorf("repo/ %v", object)
	}
}
