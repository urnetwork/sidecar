//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The daemon's compute methods (BAL-M12-17) on the dispatcher with no socket: redemption, subscriptions and
// refunds run only from a confirmed control call, an unconfirmed one or one from mcp reaching no route; the reads and
// a budget raise run unconfirmed; a refusal api answered is the reply, its code without its text; and a reply passes
// the walk that keeps secrets out of replies.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// A daemon hosting one network's Sidecar, the compute methods registered over a client on a scripted api.
type testComputeDaemonWorld struct {
	daemon    *Daemon
	networkId Id
	transport *scriptedApiTransport
	checkouts *atomic.Int32
	price     *atomic.Int64
}

// The world, its api answering redeem with a lot, or code_redeemed for the code the test names refused, and the
// tier checkout with a prorated change.
func newTestComputeDaemonWorld(t *testing.T) *testComputeDaemonWorld {
	t.Helper()
	lotId := NewId()
	checkouts := &atomic.Int32{}
	price := &atomic.Int64{}
	price.Store(29_990_000_000)
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/tiers": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, fmt.Sprintf(`{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini"},{"plan":"pro","tier":"pro","month_nano_usd":%d},{"plan":"ultra"},{"plan":"team"}],"may_buy":true,"sales_open":true,"network_plan":"network_pro","paygo":{"state":"off"},"price_list":{}}`, price.Load())
		},
		"POST /compute/checkout": func(request *http.Request, body []byte) (int, string) {
			checkouts.Add(1)
			if string(body) != `{"tier":2}` {
				t.Errorf("unexpected checkout %s", body)
			}
			return http.StatusOK, `{"changed":true}`
		},
		"POST /compute/promo/redeem": func(request *http.Request, body []byte) (int, string) {
			if strings.Contains(string(body), "USEDCODE2026") {
				return http.StatusConflict, `{"code":"code_redeemed","error":"already redeemed"}`
			}
			return http.StatusOK, fmt.Sprintf(`{"lot_id":%q,"credit_nano_usd":10000000000,"expire_time_ms":1797600000000}`, lotId)
		},
		"POST /compute/reserve": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, `{"unfunded":true,"need_nano_usd":500000000}`
		},
		"POST /compute/refund": func(request *http.Request, body []byte) (int, string) {
			// the lot the request names, refunded
			refund := struct {
				LotId Id `json:"lot_id"`
			}{}
			if json.Unmarshal(body, &refund) != nil {
				return http.StatusBadRequest, `{"code":"bad_request"}`
			}
			return http.StatusOK, fmt.Sprintf(`{"lot_id":%q,"refunded_nano_usd":5000000000}`, refund.LotId)
		},
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1, "")
		},
	})
	host := newTestComputeHost(t, transport)
	client := newTestComputeClient(t, host, nil)
	sidecar, _, _ := newIdentityTestSidecar(t)
	identity := sidecar.Identity()
	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(identity.NetworkId, sidecar); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonComputeMethods(&DaemonComputeBackends{Client: func(sidecar *Sidecar) (*ComputeClient, error) {
		return client, nil
	}}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return &testComputeDaemonWorld{daemon: daemon, networkId: identity.NetworkId, transport: transport, checkouts: checkouts, price: price}
}

// One request line of method in mode, its params, confirmed as asked.
func (self *testComputeDaemonWorld) call(t *testing.T, mode string, method string, params any, confirmed bool) *daemonRpcResponse {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	request := &daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method, Params: encoded, UrConfirmed: confirmed}
	line, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return dispatchTest(self.daemon, mode, string(line))
}

// Redemption, plan requests, reserve changes and refunds, are Confirm methods: an unconfirmed control call, or a confirmed
// one from mcp or hook, is refused before any route is called; a confirmed control call reaches its route and answers
// its result, or api's refusal as a code. Every compute method acts on a network, and no other is a Confirm method.
func TestDaemonComputeMethodsConfirmRedeemAndReservations(t *testing.T) {
	confirmed := []string{}
	for _, method := range DaemonComputeMethods(nil) {
		if !method.Network || method.Handler == nil {
			t.Errorf("%s: network %t", method.Name, method.Network)
		}
		if method.Confirm {
			confirmed = append(confirmed, method.Name)
		}
	}
	slices.Sort(confirmed)
	if want := []string{DaemonMethodComputeRedeem, DaemonMethodComputeRefund, DaemonMethodComputeRequest, DaemonMethodComputeReserve}; !slices.Equal(confirmed, want) {
		t.Errorf("confirm methods %v, want %v", confirmed, want)
	}

	world := newTestComputeDaemonWorld(t)
	network := world.networkId.String()
	redeem := &DaemonComputeRedeemParams{Network: network, Code: "SPRINGPROMO2026"}
	on := true
	change := &DaemonComputeReserveParams{Network: network, EnclaveId: NewId(), On: &on}
	missing := world.call(t, DaemonModeControl, DaemonMethodComputeReserve, &DaemonComputeReserveParams{Network: network, EnclaveId: NewId()}, true)
	if missing.Error == nil {
		t.Fatal("missing choice released an active month")
	}
	lotId := NewId()
	refund := &DaemonComputeRefundParams{Network: network, LotId: &lotId}
	for _, c := range []struct {
		method string
		params any
	}{
		{method: DaemonMethodComputeRedeem, params: redeem},
		{method: DaemonMethodComputeReserve, params: change},
		{method: DaemonMethodComputeRequest, params: &DaemonComputeRequestParams{Network: network, Action: ComputeActionSearch}},
		{method: DaemonMethodComputeRefund, params: refund},
	} {
		for _, refused := range []struct {
			mode      string
			confirmed bool
		}{
			{mode: DaemonModeControl, confirmed: false},
			{mode: DaemonModeMcp, confirmed: true},
			{mode: DaemonModeHook, confirmed: true},
		} {
			response := world.call(t, refused.mode, c.method, c.params, refused.confirmed)
			if response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s, confirmed %t: %+v", c.method, refused.mode, refused.confirmed, response)
			}
		}
	}
	if count := world.transport.requestCount(); count != 0 {
		t.Fatalf("%d requests from unconfirmed calls", count)
	}

	response := world.call(t, DaemonModeControl, DaemonMethodComputeRedeem, redeem, true)
	if response.Error != nil {
		t.Fatalf("a confirmed redemption: %+v", response.Error)
	}
	redemption := &ComputeRedemption{}
	if err := json.Unmarshal(response.Result, redemption); err != nil || redemption.CreditNanoUsd != 10000000000 {
		t.Errorf("redemption %s, %v", response.Result, err)
	}
	response = world.call(t, DaemonModeControl, DaemonMethodComputeReserve, change, true)
	reserve := &ComputeReserveResult{}
	if response.Error != nil || json.Unmarshal(response.Result, reserve) != nil || !reserve.Unfunded {
		t.Errorf("a confirmed change: %+v %s", response.Error, response.Result)
	}
	response = world.call(t, DaemonModeControl, DaemonMethodComputeRefund, refund, true)
	if response.Error != nil {
		t.Errorf("a confirmed refund: %+v", response.Error)
	}

	// api's refusal is the reply: its code, never its text
	response = world.call(t, DaemonModeControl, DaemonMethodComputeRedeem, &DaemonComputeRedeemParams{Network: network, Code: "USEDCODE2026"}, true)
	if response.Error != nil || string(response.Result) != `{"refusal":{"code":"code_redeemed"}}` {
		t.Errorf("a refused code: %+v %s", response.Error, response.Result)
	}

	// a read runs unconfirmed, from mcp too
	response = world.call(t, DaemonModeMcp, DaemonMethodComputeBalance, &DaemonComputeParams{Network: network}, false)
	balance := &ComputeBalance{}
	if response.Error != nil || json.Unmarshal(response.Result, balance) != nil || balance.State != ComputeAccountStateActive {
		t.Errorf("a balance read: %+v %s", response.Error, response.Result)
	}
	// params it cannot read are refused, naming none of them
	response = world.call(t, DaemonModeControl, DaemonMethodComputeRedeem, map[string]string{"network": network, "code": "X", "extra": "secret-canary"}, true)
	if response.Error == nil || strings.Contains(response.Error.Message, "secret-canary") {
		t.Errorf("unknown params: %+v", response)
	}
}

// Every reply the methods give passes the walk that keeps secrets out of replies.
func TestDaemonComputeRepliesPassTheSecretWalk(t *testing.T) {
	days := int64(2)
	for _, reply := range []any{
		&DaemonComputeLowReply{Notice: &ComputeLowNotice{State: ComputeAccountStateLow, EnclaveIds: []Id{NewId()}, IndexerDaysLeft: &days}},
		&DaemonComputeRefusalReply{Refusal: &DaemonComputeRefusal{Code: ComputeRefusalSalesClosed}},
		&ComputeTiers{NetworkPlan: "community", Plans: []*ComputePlan{{Plan: "mini", ComputeCredits: 5}}},
		&ComputeSpendView{Lines: []*ComputeSpendViewLine{{Rows: []*ComputeSpendViewRow{{Name: computePlainName("you"), Row: &ComputeSpendRow{}}}}}},
		&ComputeBudgetRaiseResult{Outcome: ComputeBudgetRaisePending},
	} {
		if err := checkDaemonReply(reply); err != nil {
			t.Errorf("%T: %v", reply, err)
		}
	}
}

func TestDaemonComputeSpendUsesTheBoundWindow(t *testing.T) {
	for _, scenario := range []struct {
		name string
		mode string
		by   ComputeSpendBy
		days int
	}{
		{name: "member", mode: DaemonModeControl, by: ComputeSpendByMember, days: 30},
		{name: "agent", mode: DaemonModeControl, by: ComputeSpendByAgent, days: 30},
		{name: "agent with an older server", mode: DaemonModeMcp, by: ComputeSpendByAgent, days: 7},
		{name: "consent refused", mode: DaemonModeControl, by: ComputeSpendByNone, days: 0},
	} {
		func() {
			defer testComputeCase(t, scenario.name)()
			core, _ := newTestRecentComputeSidecar(t)
			identity := core.Identity()
			token := testRecentComputeToken(identity)
			body := testRecentComputeSpendBody(t, scenario.by, scenario.days)
			transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
				computeSpendRoute: func(request *http.Request, bodyIn []byte) (int, string) {
					if scenario.days == 0 {
						return http.StatusForbidden, `{"code":"consent_required","error":"unnamed server detail","retry_after_ms":4000}`
					}
					if scenario.days == 7 && request.URL.Query().Has("days") {
						return http.StatusBadRequest, testComputeSpendLegacyRefusal
					}
					return http.StatusOK, body
				},
			})
			core.sidecarApi = newTestSidecarApi(t, transport)
			core.sidecarApi.SetByJwt(token)
			client := newTestComputeClient(t, core, nil)
			daemon := newDispatchTestDaemon(t)
			if err := daemon.AddSidecar(identity.NetworkId, core); err != nil {
				t.Fatal(err)
			}
			for _, method := range DaemonComputeMethods(&DaemonComputeBackends{Client: func(*Sidecar) (*ComputeClient, error) {
				return client, nil
			}}) {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
			world := &testComputeDaemonWorld{daemon: daemon, networkId: identity.NetworkId, transport: transport}
			if reply := world.call(t, scenario.mode, DaemonMethodComputeSpend,
				map[string]any{"network": identity.NetworkId.String(), "by": string(scenario.by), "days": 30}, false); reply.Error == nil ||
				transport.requestCount() != 0 {
				t.Fatal("the daemon accepted a new wire field")
			}
			reply := world.call(t, scenario.mode, DaemonMethodComputeSpend,
				&DaemonComputeSpendParams{Network: identity.NetworkId.String(), By: string(scenario.by)}, false)
			if reply.Error != nil {
				t.Fatalf("daemon spend was refused as an RPC error: %v", reply.Error)
			}
			if scenario.days == 0 {
				if string(reply.Result) != `{"refusal":{"code":"consent_required","retry_after_ms":4000}}` {
					t.Fatal("the typed server refusal was not preserved")
				}
			} else {
				var view ComputeSpendView
				if err := json.Unmarshal(reply.Result, &view); err != nil {
					t.Fatal(err)
				}
				if view.By != scenario.by || !slices.Equal(view.Days, testRecentComputeSpendWindow(scenario.days)) ||
					view.FirstChargeDay != "2026-01-02" || view.HeldNanoUsd != 17 {
					t.Fatal("the wire lost its width, breakdown, or lifetime range")
				}
			}
			wantCount := 1
			if scenario.days == 7 {
				wantCount = 2
			}
			if transport.requestCount() != wantCount {
				t.Fatalf("the daemon used %d HTTP requests, want %d", transport.requestCount(), wantCount)
			}
			for index, request := range transport.requests {
				query := request.URL.Query()
				if request.Header.Get("Authorization") != "Bearer "+token || query.Get("by") != string(scenario.by) ||
					(index == 0 && query.Get("days") != "30") || (index != 0 && query.Has("days")) {
					t.Fatal("the daemon selected a different scope or width on the wire")
				}
			}
		}()
	}
}

// A plan can be charged immediately in place (QD-1983). Only the
// reviewed network, tier, current period and monthly rate may execute.
func TestDaemonComputeTierReviewBeforeCheckout(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	network := world.networkId.String()
	list := world.call(t, DaemonModeControl, DaemonMethodComputeTiers, &DaemonComputeParams{Network: network}, false)
	tiers := &ComputeTiers{}
	if list.Error != nil || json.Unmarshal(list.Result, tiers) != nil || tiers.NetworkId == nil || *tiers.NetworkId != world.networkId {
		t.Fatalf("missing resolved network: %s %v", list.Result, list.Error)
	}
	original := tiers.Review(ComputeTierPro)
	if original == nil {
		t.Fatal("missing review")
	}
	send := func(mode string, confirmed bool, review *ComputeTierReview) *daemonRpcResponse {
		return world.call(t, mode, DaemonMethodComputeCheckout, &DaemonComputeCheckoutParams{Network: network, Review: review, ComputeCheckoutArgs: ComputeCheckoutArgs{Tier: ComputeTierPro}}, confirmed)
	}
	otherNetwork, otherTier, otherPlan, otherPeriod := *original, *original, *original, *original
	otherNetwork.NetworkId = NewId()
	otherTier.Tier = ComputeTierMini
	otherPlan.NetworkPlan = "team"
	otherPeriod.Current.Market = "google_play"
	for _, sent := range []*ComputeTierReview{nil, &otherNetwork, &otherTier, &otherPlan, &otherPeriod} {
		if reply := send(DaemonModeControl, true, sent); reply.Error == nil {
			t.Fatalf("accepted wrong review %+v", sent)
		}
	}
	if send(DaemonModeControl, false, original).Error == nil || send(DaemonModeMcp, true, original).Error == nil || send(DaemonModeHook, true, original).Error == nil {
		t.Fatal("unconfirmed or non-person tier change")
	}
	world.price.Add(1)
	if send(DaemonModeControl, true, original).Error == nil || world.checkouts.Load() != 0 {
		t.Fatal("stale or mismatched price reached checkout")
	}
	world.price.Store(original.MonthNanoUsd)
	reply := send(DaemonModeControl, true, original)
	changed := &ComputeCheckout{}
	if reply.Error != nil || json.Unmarshal(reply.Result, changed) != nil || !changed.Changed || world.checkouts.Load() != 1 {
		t.Fatalf("matched review %s %v", reply.Result, reply.Error)
	}
}
