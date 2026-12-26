package handler

// The api/compute frame on Community (D-CACL-9; owner decision 816; storage-compute-broker): api holds no projection,
// so the network's credential, the owner's sign-in, reads the spend view that elsewhere asks for the person's
// consented device, buys, and sees the charges, by its role; a sidecar's token there, which names no member, reads the
// balance, plans and pay-as-you-go state (§48.17) and handles direct provider questions (§44.7).
// Pro's network credential is still refused the spend view.

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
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

// Community has no membership projection. An untagged device can read its balance,
// plans, pay-as-you-go state and the compute terms, see its own overruns and pass on
// a local choice. Payment setup, accepting the terms and the person's spend view stay
// closed.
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
	allowedRoutes := map[string]bool{
		"GET /compute/balance":   true,
		"GET /compute/tiers":     true,
		"GET /compute/paygo":     true,
		"GET /compute/terms":     true,
		"GET /compute/overruns":  true,
		"POST /compute/overruns": true,
	}
	for _, route := range ComputeApiRoutes(nil) {
		key := route.Method + " " + route.Path
		if allowed := route.authorize(device) == nil; allowed != allowedRoutes[key] {
			t.Errorf("a Community sidecar's token at %s: allowed %v", key, allowed)
		}
		delete(allowedRoutes, key)
	}
	if len(allowedRoutes) != 0 {
		t.Fatalf("missing Community routes %v", allowedRoutes)
	}
	device.Tagged = true
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if testComputeApiRoute(t, method, "/compute/overruns").authorize(device) == nil {
			t.Errorf("a tagged Community device could use %s /compute/overruns", method)
		}
	}
}

// Community plan reads require an untagged personal sidecar. A device cannot set up billing.
func TestComputeCommunityPlanCredentials(t *testing.T) {
	sidecarId := operator.Id(sidecar.NewId())
	device := ComputeApiCaller{Credential: ComputeApiCredentialSidecar, NetworkId: operator.Id(sidecar.NewId()), SidecarId: &sidecarId, Community: true}
	setup := testComputeApiRoute(t, http.MethodPost, "/compute/paygo")
	if refusal := setup.authorize(&device); refusal == nil || refusal.Status != http.StatusForbidden || refusal.Code != ComputeApiRefusalCredentialRefused {
		t.Fatalf("Community device payment setup returned %v", refusal)
	}
	for _, path := range []string{"/compute/tiers", "/compute/paygo", "/compute/terms"} {
		route := testComputeApiRoute(t, http.MethodGet, path)
		for label, change := range map[string]func(*ComputeApiCaller){
			"missing sidecar":  func(caller *ComputeApiCaller) { caller.SidecarId = nil },
			"tagged":           func(caller *ComputeApiCaller) { caller.Tagged = true },
			"enclave":          func(caller *ComputeApiCaller) { caller.Enclave = true },
			"delegated":        func(caller *ComputeApiCaller) { caller.DelegationAdmitted = true },
			"nonmember on Pro": func(caller *ComputeApiCaller) { caller.Community = false },
		} {
			caller := device
			change(&caller)
			if refusal := route.authorize(&caller); refusal == nil || refusal.Status != http.StatusForbidden || refusal.Code != ComputeApiRefusalCredentialRefused {
				t.Errorf("%s at GET %s returned %v", label, path, refusal)
			}
		}
	}
}

// The plans sheet marks the network's plan by its billing tier: a Pro network that keeps its own storage is on Pro,
// and a compute plan includes Pro while its payment is retried.
func TestComputeNetworkPlanIsTheTiersAndNotTheStorages(t *testing.T) {
	for _, c := range []struct {
		name   string
		caller ComputeApiCaller
		level  model.ComputeTierLevel
		plan   string
	}{
		{"Community", ComputeApiCaller{Community: true, NetworkTier: "free"}, 0, "community"},
		{"Community where api still holds its log", ComputeApiCaller{NetworkTier: "free"}, 0, "community"},
		{"Pro", ComputeApiCaller{Community: true, NetworkTier: "pro"}, 0, "network_pro"},
		{"a compute plan", ComputeApiCaller{NetworkTier: "pro"}, model.ComputeTierLevelMini, "network_pro"},
		{"a compute plan in a payment retry past Pro's grace", ComputeApiCaller{NetworkTier: "free"}, model.ComputeTierLevelUltra, "network_pro"},
		{"a Team", ComputeApiCaller{NetworkTier: "team", Team: true}, 0, "team"},
		{"a lapsed Team", ComputeApiCaller{Community: true, NetworkTier: "free", Team: true}, 0, "team"},
	} {
		if plan, ok := computeNetworkPlanOf(&c.caller, c.level); !ok || plan != c.plan {
			t.Errorf("%s: %s, want %s", c.name, plan, c.plan)
		}
	}
	// a tier nobody read, or one of a later server, is no plan: least of all Pro
	for _, tier := range []string{"", "later"} {
		for _, team := range []bool{false, true} {
			for _, level := range []model.ComputeTierLevel{0, model.ComputeTierLevelMini} {
				if plan, ok := computeNetworkPlanOf(&ComputeApiCaller{NetworkTier: tier, Team: team}, level); ok || plan != "" {
					t.Errorf("a tier %q with team %t and level %d is the plan %q", tier, team, level, plan)
				}
			}
		}
	}
}
