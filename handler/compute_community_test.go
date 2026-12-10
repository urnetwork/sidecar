package handler

// The api/compute frame on Community (D-CACL-9; owner decision 816; storage-compute-broker): api holds no projection,
// so the network's credential, the owner's sign-in, reads the spend view that elsewhere asks for the person's
// consented device, buys, and sees the charges, by its role; a sidecar's token there, which names no member, reads the
// balance alone; and Pro's network credential is still refused the spend view.

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Community network's credential: the owner's sign-in, naming the owner as its member, with the mark.
func testComputeCommunityOwner() *ComputeApiCaller {
	ownerId := operator.Id(sidecar.NewId())
	return &ComputeApiCaller{
		Credential:             ComputeApiCredentialNetwork,
		NetworkId:              operator.Id(sidecar.NewId()),
		MemberId:               &ownerId,
		Role:                   bridge.MemberRole_MEMBER_ROLE_OWNER,
		Community:              true,
		CommunityOwnerSignedIn: true,
	}
}

// The Community spend view takes the personal owner's sign-in. Other credentials still need a consented device.
func TestComputeCommunityNetworkCredentialReadsTheSpendView(t *testing.T) {
	reached := 0
	testRegisterComputeApiHandler(t, http.MethodGet, "/compute/spend", func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		reached += 1
		return map[string]any{}, nil
	})
	route := testComputeApiRoute(t, http.MethodGet, "/compute/spend")
	query := url.Values{"by": {"model"}}
	owner := testComputeCommunityOwner()
	if answer := route.Serve(context.Background(), owner, query, nil); answer.Status != http.StatusOK {
		t.Fatalf("the Community owner's credential answers %d %s", answer.Status, answer.Body)
	}
	auditor := testComputeCommunityOwner()
	auditor.Role = bridge.MemberRole_MEMBER_ROLE_AUDITOR
	auditor.CommunityOwnerSignedIn = false
	apiKey := testComputeCommunityOwner()
	apiKey.CommunityOwnerSignedIn = false

	pro := testComputeCommunityOwner()
	pro.Community = false
	agent := testComputeCommunityOwner()
	agent.Credential, agent.MemberId = ComputeApiCredentialAgent, nil
	sidecarId := operator.Id(sidecar.NewId())
	device := &ComputeApiCaller{Credential: ComputeApiCredentialSidecar, NetworkId: operator.Id(sidecar.NewId()), SidecarId: &sidecarId, Community: true}
	noRole := testComputeCommunityOwner()
	noRole.Role = bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED
	for label, c := range map[string]struct {
		caller *ComputeApiCaller
		code   string
	}{
		"Pro's network credential":          {caller: pro, code: ComputeApiRefusalConsentedDeviceRequired},
		"an agent's token on Community":     {caller: agent, code: ComputeApiRefusalConsentedDeviceRequired},
		"a sidecar's token on Community":    {caller: device, code: ComputeApiRefusalConsentedDeviceRequired},
		"a Community credential of no role": {caller: noRole, code: ComputeApiRefusalConsentedDeviceRequired},
		"a Team auditor on Community":       {caller: auditor, code: ComputeApiRefusalConsentedDeviceRequired},
		"the owner's Community API key":     {caller: apiKey, code: ComputeApiRefusalConsentedDeviceRequired},
	} {
		answer := route.Serve(context.Background(), c.caller, query, nil)
		if code, _ := testComputeApiCode(t, answer); answer.Status != http.StatusForbidden || code != c.code {
			t.Errorf("%s answers %d %s", label, answer.Status, code)
		}
	}
	if reached != 1 {
		t.Fatalf("the handler ran %d times", reached)
	}
}

// The Community owner's credential buys and sees the network's charges; a Community sidecar's token, a client of the
// network with no member, role or consent, reads the balance and nothing a person's surface reads.
func TestComputeCommunityRightsByCredential(t *testing.T) {
	owner := testComputeCommunityOwner()
	if !owner.MayBuy() || !owner.SeesNetwork() || owner.ConsentedDevice() {
		t.Fatalf("the Community owner's credential: buys %v, sees %v", owner.MayBuy(), owner.SeesNetwork())
	}
	sidecarId := operator.Id(sidecar.NewId())
	device := &ComputeApiCaller{Credential: ComputeApiCredentialSidecar, NetworkId: operator.Id(sidecar.NewId()), SidecarId: &sidecarId, Community: true}
	if _, own := device.SeesMember(); device.MayBuy() || device.SeesNetwork() || own || device.ConsentedDevice() {
		t.Fatal("a Community sidecar's token holds a person's right")
	}
	balance := map[string]bool{}
	for _, route := range ComputeApiRoutes(nil) {
		balance[route.Method+" "+route.Path] = route.authorize(device) == nil
	}
	for key, allowed := range balance {
		if allowed != (key == "GET /compute/balance") {
			t.Errorf("a Community sidecar's token at %s: allowed %v", key, allowed)
		}
	}
}
