package handler

// The api/compute frame on Community (D-CACL-9; owner decision 816; storage-compute-broker): api holds no projection,
// so the network's credential, the owner's sign-in, reads the spend view that elsewhere asks for the person's
// consented device, buys, and sees the charges, by its role; a sidecar's token there, which names no member, reads the
// balance, plans and pay-as-you-go state (§48.17) and handles direct provider questions (§44.7). Where api's records say
// that the owner's own sign-in brought the sidecar, it reads the charges, statements and spend view too.
// Pro's network credential is still refused the spend view.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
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

	// the device that the owner's own sign-in brought reads the network's money besides, all of it, and changes nothing
	own := *device
	own.CommunityOwnerDevice = true
	if _, member := own.SeesMember(); own.MayBuy() || member || own.ConsentedDevice() || !own.BuysSignedIn() {
		t.Error("the owner's device holds more than the reads")
	}
	if memberId := computeApiViewMember(&own); memberId != nil {
		t.Errorf("the owner's device sees the charges of %s alone", *memberId)
	}
	reads := map[string]bool{"GET /compute/charges": true, "GET /compute/statement": true, "GET /compute/spend": true}
	for _, route := range ComputeApiRoutes(nil) {
		key := route.Method + " " + route.Path
		if before, now := route.authorize(device) == nil, route.authorize(&own) == nil; now != (before || reads[key]) {
			t.Errorf("the owner's device at %s: allowed %v, before %v", key, now, before)
		}
	}
	for label, change := range map[string]func(caller *ComputeApiCaller){
		"tagged":           func(caller *ComputeApiCaller) { caller.Tagged = true },
		"ephemeral":        func(caller *ComputeApiCaller) { caller.Ephemeral = true },
		"an enclave":       func(caller *ComputeApiCaller) { caller.Enclave = true },
		"delegated":        func(caller *ComputeApiCaller) { caller.DelegationAdmitted = true },
		"an agent's token": func(caller *ComputeApiCaller) { caller.Credential = ComputeApiCredentialAgent },
		"hosted":           func(caller *ComputeApiCaller) { caller.Community = false },
		"no sidecar":       func(caller *ComputeApiCaller) { caller.SidecarId = nil },
	} {
		caller := own
		change(&caller)
		for key := range reads {
			method, path, _ := strings.Cut(key, " ")
			if testComputeApiRoute(t, method, path).authorize(&caller) == nil {
				t.Errorf("%s: %s is open", label, key)
			}
		}
	}

	device.Tagged = true
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if testComputeApiRoute(t, method, "/compute/overruns").authorize(device) == nil {
			t.Errorf("a tagged Community device could use %s /compute/overruns", method)
		}
	}
}

// Where the network keeps its own storage only a person's own sign-in with the billing right buys, for credit by card, a
// plan and an invoice in a coin alike (§14.3). A device's token names nobody there, so it never buys, whoever holds it;
// an API key may be an agent's; and a guest is asked for a way to sign in first. None of them reaches Stripe.
func TestComputeCommunityBuysByThePersonsSignInAlone(t *testing.T) {
	stripe := &testCheckoutStripe{}
	checkout := testCheckoutRoute(t, stripe)
	invoice := testComputeApiRoute(t, http.MethodPost, "/compute/credits/crypto")
	owner := testComputeCommunityOwner()
	if !owner.MayBuy() || checkout.authorize(owner) != nil || invoice.authorize(owner) != nil {
		t.Fatal("the owner's own sign-in doesn't buy")
	}
	// it gets as far as the sale itself, which is closed here
	answer := checkout.Serve(context.Background(), owner, nil, []byte(`{"credits":25}`))
	if code, _ := testComputeApiCode(t, answer); answer.Status != http.StatusConflict || code != string(controller.ComputeCheckoutRefusalSalesClosed) {
		t.Fatalf("the owner's checkout answers %d %s", answer.Status, code)
	}
	sidecarId := operator.Id(sidecar.NewId())
	for label, change := range map[string]func(caller *ComputeApiCaller){
		"a member":              func(caller *ComputeApiCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_MEMBER },
		"an Admin":              func(caller *ComputeApiCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_ADMIN },
		"nobody of the network": func(caller *ComputeApiCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED },
		"an API key":            func(caller *ComputeApiCaller) { caller.ApiKey, caller.CommunityOwnerSignedIn = true, false },
		"an agent's token":      func(caller *ComputeApiCaller) { caller.Credential = ComputeApiCredentialAgent },
		"a device's token": func(caller *ComputeApiCaller) {
			caller.Credential, caller.SidecarId, caller.MemberId, caller.Role = ComputeApiCredentialSidecar, &sidecarId, nil, bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED
		},
		"a device's token that says a role": func(caller *ComputeApiCaller) {
			caller.Credential, caller.SidecarId, caller.MemberId = ComputeApiCredentialSidecar, &sidecarId, nil
		},
	} {
		caller := testComputeCommunityOwner()
		change(caller)
		for _, body := range []string{`{"credits":25}`, `{"tier":1}`} {
			answer := checkout.Serve(context.Background(), caller, nil, []byte(body))
			if code, _ := testComputeApiCode(t, answer); caller.MayBuy() || answer.Status != http.StatusForbidden || (code != ComputeApiRefusalMayNotBuy && code != ComputeApiRefusalCredentialRefused) {
				t.Errorf("%s: %s answers %d %s", label, body, answer.Status, code)
			}
		}
		if refusal := invoice.authorize(caller); refusal == nil || refusal.Status != http.StatusForbidden {
			t.Errorf("%s: the invoice answers %v", label, refusal)
		}
	}
	guest := testComputeCommunityOwner()
	guest.Guest = true
	answer = checkout.Serve(context.Background(), guest, nil, []byte(`{"credits":25}`))
	if code, _ := testComputeApiCode(t, answer); answer.Status != http.StatusForbidden || code != ComputeApiRefusalGuestSignInRequired {
		t.Errorf("a guest answers %d %s", answer.Status, code)
	}
	if stripe.count() != 0 {
		t.Fatalf("%d sessions were made", stripe.count())
	}
	// where the network's storage is with us its key buys as before: who holds the right made it
	key := testComputeCommunityOwner()
	key.Community, key.ApiKey, key.CommunityOwnerSignedIn = false, true, false
	if !key.MayBuy() {
		t.Error("a key of a network whose storage is with us no longer buys")
	}
}

// A device learns that a person at it buys with their own sign-in, from its balance, the plans and pay as you go. It is
// said to a person's device of a network that keeps its own storage alone, and grants nothing.
func TestComputeCommunityDeviceLearnsWhoBuys(t *testing.T) {
	sidecarId := operator.Id(sidecar.NewId())
	device := ComputeApiCaller{Credential: ComputeApiCredentialSidecar, NetworkId: operator.Id(sidecar.NewId()), SidecarId: &sidecarId, Community: true}
	if !device.BuysSignedIn() || device.MayBuy() {
		t.Fatalf("a device: signed in %v, buys %v", device.BuysSignedIn(), device.MayBuy())
	}
	if answer := (&ComputeBalanceAnswer{}).forCaller(&device); !answer.BuysSignedIn || answer.MayBuy {
		t.Errorf("its balance says %+v", answer)
	}
	memberId := operator.Id(sidecar.NewId())
	for label, change := range map[string]func(caller *ComputeApiCaller){
		"tagged":                 func(caller *ComputeApiCaller) { caller.Tagged = true },
		"an enclave":             func(caller *ComputeApiCaller) { caller.Enclave = true },
		"delegated":              func(caller *ComputeApiCaller) { caller.DelegationAdmitted = true },
		"an agent's token":       func(caller *ComputeApiCaller) { caller.Credential = ComputeApiCredentialAgent },
		"the person's sign-in":   func(caller *ComputeApiCaller) { caller.Credential, caller.SidecarId = ComputeApiCredentialNetwork, nil },
		"of storage with us":     func(caller *ComputeApiCaller) { caller.Community = false },
		"a known member's":       func(caller *ComputeApiCaller) { caller.MemberId = &memberId },
		"without a device's row": func(caller *ComputeApiCaller) { caller.SidecarId = nil },
	} {
		caller := device
		change(&caller)
		if caller.BuysSignedIn() || (&ComputeBalanceAnswer{}).forCaller(&caller).BuysSignedIn {
			t.Errorf("one that is %s is told to sign in to buy", label)
		}
	}
	// no other caller's answer changes
	for label, body := range map[string]any{"balance": &ComputeBalanceAnswer{}, "plans": &computePrivateTiers{}, "pay as you go": &ComputePaygoBody{}} {
		if data, err := json.Marshal(body); err != nil || strings.Contains(string(data), "buys_signed_in") {
			t.Errorf("%s: %s, %v", label, data, err)
		}
	}
}

// The owner of a Pro network whose own devices hold its log signs in themself for what api cannot tell a device for
// (the owner, 2026-12-22: "Same rules as Community"): the spend view, the terms, a purchase, an invoice, a redemption, a
// refund and an acceptance.
// The same credential made by an API key reads and refunds, and buys and redeems nothing, since a key may be an agent's.
func TestComputeLocalLogOwnerSignsIn(t *testing.T) {
	owner := testComputeCommunityOwner()
	owner.NetworkTier = "pro"
	apiKey := testComputeCommunityOwner()
	apiKey.NetworkTier, apiKey.ApiKey, apiKey.CommunityOwnerSignedIn = "pro", true, false
	for _, c := range []struct {
		method string
		path   string
		apiKey bool
	}{
		{method: http.MethodGet, path: "/compute/spend"}, {method: http.MethodPost, path: "/compute/credits/crypto"},
		{method: http.MethodGet, path: "/compute/charges", apiKey: true}, {method: http.MethodGet, path: "/compute/statement", apiKey: true},
		{method: http.MethodPost, path: "/compute/checkout"}, {method: http.MethodPost, path: "/compute/promo/redeem"},
		{method: http.MethodPost, path: "/compute/refund", apiKey: true},
		{method: http.MethodGet, path: "/compute/terms", apiKey: true}, {method: http.MethodPost, path: "/compute/terms", apiKey: true},
	} {
		route := testComputeApiRoute(t, c.method, c.path)
		if refusal := route.authorize(owner); refusal != nil {
			t.Errorf("the owner's sign-in at %s: %+v", c.path, refusal)
		}
		if allowed := route.authorize(apiKey) == nil; allowed != c.apiKey {
			t.Errorf("an API key at %s: allowed %v", c.path, allowed)
		}
	}
}

// A Pro network whose own devices hold its log has no projection either. Its untagged device has a Community one's rights,
// and nothing else, while the plan sheet marks Pro; a tagged one reads no plan.
func TestComputeLocalLogRightsByCredential(t *testing.T) {
	sidecarId := operator.Id(sidecar.NewId())
	device := &ComputeApiCaller{Credential: ComputeApiCredentialSidecar, NetworkId: operator.Id(sidecar.NewId()), SidecarId: &sidecarId, Community: true, NetworkTier: "pro"}
	if _, own := device.SeesMember(); device.MayBuy() || device.SeesNetwork() || own || device.ConsentedDevice() {
		t.Fatal("a local Pro network's device holds a person's right")
	}
	if plan, ok := computeNetworkPlanOf(device, 0); !ok || plan != "network_pro" {
		t.Fatalf("the plan sheet marks %s for a local Pro network", plan)
	}
	allowedRoutes := map[string]bool{
		"GET /compute/balance": true, "GET /compute/tiers": true, "GET /compute/paygo": true, "GET /compute/terms": true,
		"GET /compute/overruns": true, "POST /compute/overruns": true,
	}
	for _, route := range ComputeApiRoutes(nil) {
		key := route.Method + " " + route.Path
		if allowed := route.authorize(device) == nil; allowed != allowedRoutes[key] {
			t.Errorf("a local Pro network's device at %s: allowed %v", key, allowed)
		}
		delete(allowedRoutes, key)
	}
	if len(allowedRoutes) != 0 {
		t.Fatalf("missing routes %v", allowedRoutes)
	}
	device.Tagged = true
	for _, path := range []string{"/compute/tiers", "/compute/paygo"} {
		if testComputeApiRoute(t, http.MethodGet, path).authorize(device) == nil {
			t.Errorf("a tagged device of a local Pro network could read %s", path)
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
