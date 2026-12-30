//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The daemon's compute methods (BAL-M12-17) on the dispatcher with no socket: redemption, subscriptions and
// refunds run only from a confirmed control call, an unconfirmed one or one from mcp reaching no route; the reads and
// a budget raise run unconfirmed; a refusal api answered is the reply, its code without its text; and a reply passes
// the walk that keeps secrets out of replies.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A daemon hosting one network's Sidecar, the compute methods registered over a client on a scripted api.
type testComputeDaemonWorld struct {
	daemon    *Daemon
	client    *ComputeClient
	networkId Id
	transport *scriptedApiTransport
	checkouts *atomic.Int32
	price     *atomic.Int64
	// the period the plans are read with, as JSON, nil for none
	period *atomic.Pointer[string]
}

// The world, its api answering redeem with a lot, or code_redeemed for the code the test names refused, and the
// tier checkout with a prorated change.
func newTestComputeDaemonWorld(t *testing.T) *testComputeDaemonWorld {
	t.Helper()
	return newTestComputeDaemonWorldAt(t, RealClock{}, nil)
}

// The same daemon on a clock that a storage deadline test can pin.
func newTestComputeDaemonWorldAt(t *testing.T, clock Clock, personal func(context.Context, *DaemonCall) bool) *testComputeDaemonWorld {
	t.Helper()
	lotId := NewId()
	checkouts := &atomic.Int32{}
	price := &atomic.Int64{}
	price.Store(29_990_000_000)
	period := &atomic.Pointer[string]{}
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/tiers": func(request *http.Request, body []byte) (int, string) {
			current := ""
			if held := period.Load(); held != nil {
				current = `,"period":` + *held
			}
			return http.StatusOK, fmt.Sprintf(`{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini"},{"plan":"pro","tier":"pro","month_nano_usd":%d},{"plan":"ultra"},{"plan":"team"}],"may_buy":true,"sales_open":true,"network_plan":"network_pro","paygo":{"state":"off"},"price_list":{}%s}`, price.Load(), current)
		},
		"POST /compute/checkout": func(request *http.Request, body []byte) (int, string) {
			checkouts.Add(1)
			if string(body) == `{"credits":25}` {
				return http.StatusOK, `{"url":"https://` + testComputeCheckoutHost + `/c/pay/cs_test_synthetic","expire_time_ms":1795003600000}`
			}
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
		"GET /compute/statement": func(request *http.Request, body []byte) (int, string) {
			if request.URL.RawQuery == "month=2026-11&part=lots" {
				return http.StatusOK, testComputeCreditsAnswer
			}
			return http.StatusOK, `{"month":"2026-11","rows":[],"lots":[]}`
		},
	})
	sidecar, _, _ := newIdentityTestSidecar(t)
	identity := sidecar.Identity()
	host := newTestComputeHost(t, transport)
	host.identity = identity
	host.networkId = identity.NetworkId
	host.api.SetByJwt(testRecentComputeToken(identity))
	client := newTestStorageWarningClient(t, host, clock)
	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(identity.NetworkId, withTestRuns(t, sidecar, identity.NetworkId)); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonComputeMethods(&DaemonComputeBackends{
		Personal: personal,
		Client:   func(*Sidecar) (*ComputeClient, error) { return client, nil },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return &testComputeDaemonWorld{daemon: daemon, networkId: identity.NetworkId, transport: transport, checkouts: checkouts, price: price, period: period, client: client}
}

// A balance read never purchases credit. The human prompt stays off the
// tool surfaces even when the daemon uses an Owner's device credential.
func TestDaemonComputeStorageWarning(t *testing.T) {
	clock := newTestComputeClock()
	// Two callers share a shell. Only one runs under the recorded harness.
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "ur")
	table.add(40, 10, 400, "ur")
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "claude", ProcessId: 20, ProcessStartMillis: 200}); err != nil {
		t.Fatal(err)
	}
	ingest := DefaultSidecarSettings().Ingest
	world := newTestComputeDaemonWorldAt(t, clock, func(ctx context.Context, call *DaemonCall) bool {
		return !harnessAncestorOn(ctx, runs, table, ingest, int(call.Hello.PeerPid))
	})
	deadline := clock.Now().Add(24 * time.Hour)
	wire := testStorageWarningWire(deadline)
	world.transport.answer = testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, wire)
		},
		"GET /compute/reserve": func(*http.Request, []byte) (int, string) {
			return http.StatusOK, `{"reserves":[]}`
		},
	}).answer
	cases := []struct {
		mode string
		pid  int
		warn bool
	}{
		{mode: DaemonModeControl, pid: 40, warn: true},
		{mode: DaemonModeControl, pid: 30},
		{mode: DaemonModeControl, pid: 999},
		{mode: DaemonModeControl},
		{mode: DaemonModeMcp, pid: 40},
		{mode: DaemonModeHook, pid: 40},
	}
	for _, test := range cases {
		reply := world.callFromPeer(t, test.mode, test.pid, DaemonMethodComputeBalance, &DaemonComputeParams{Network: world.networkId.String()}, false)
		balance := &ComputeBalance{}
		if reply.Error != nil || json.Unmarshal(reply.Result, balance) != nil || balance.State != ComputeAccountStateSuspended {
			t.Fatalf("%s read returned %+v %s", test.mode, reply.Error, reply.Result)
		}
		if test.warn {
			if balance.StorageReserve == nil || balance.StorageReserve.HeldBytes != 37 || balance.Reserves == nil {
				t.Errorf("a personal read lost its storage and enclave reserves: %+v", balance)
			}
		} else if balance.StorageReserve != nil || balance.Reserves != nil {
			t.Errorf("mode %s peer %d received reserve details", test.mode, test.pid)
		}
		got := balance.StorageDeleteTime
		if (got != nil) != test.warn || got != nil && !got.Equal(deadline) {
			t.Errorf("unexpected deadline on %s for peer %d: %v", test.mode, test.pid, got)
		}
	}
	calls := func() []string {
		world.transport.stateLock.Lock()
		defer world.transport.stateLock.Unlock()
		var methods []string
		for _, request := range world.transport.requests {
			methods = append(methods, request.Method+" "+request.URL.Path)
		}
		return methods
	}()
	if !slices.Equal(calls, []string{computeBalanceRoute, "GET /compute/reserve", computeBalanceRoute, computeBalanceRoute, computeBalanceRoute, computeBalanceRoute, computeBalanceRoute}) {
		t.Errorf("expected only the six balance reads and one reserve view, got %v", calls)
	}
}

// A control-mode hello alone cannot establish who is using the socket.
func TestDaemonComputeStorageWarningNeedsPersonalControl(t *testing.T) {
	clock := newTestComputeClock()
	wire := testStorageWarningWire(clock.Now().Add(24 * time.Hour))
	transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, wire)
		},
	})
	client := newTestStorageWarningClient(t, newTestComputeHost(t, transport), clock)
	host, _, _ := newIdentityTestSidecar(t)
	accept := func(context.Context, *DaemonCall) bool { return true }
	refuse := func(context.Context, *DaemonCall) bool { return false }
	cases := []struct {
		name     string
		personal func(context.Context, *DaemonCall) bool
		hello    *DaemonHello
		agent    *SidecarAgent
	}{
		{name: "unknown ancestry", hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40}},
		{name: "harness ancestor", personal: refuse, hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40}},
		{name: "named agent", personal: accept, hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40, Agent: "agent"}},
		{name: "named harness", personal: accept, hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40, Harness: "harness"}},
		{name: "resolved agent", personal: accept, hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40}, agent: &SidecarAgent{}},
		{name: "missing hello", personal: accept},
		{name: "missing peer", personal: accept, hello: &DaemonHello{Mode: DaemonModeControl, Pid: 40}},
	}
	for i, test := range cases {
		var balanceMethod *DaemonMethod
		for _, method := range DaemonComputeMethods(&DaemonComputeBackends{
			Personal: test.personal,
			Client:   func(*Sidecar) (*ComputeClient, error) { return client, nil },
		}) {
			if method.Name == DaemonMethodComputeBalance {
				balanceMethod = method
			}
		}
		if balanceMethod == nil {
			t.Fatal("missing compute.balance method")
		}
		reply, err := balanceMethod.Handler(t.Context(), &DaemonCall{
			Hello: test.hello, Agent: test.agent, Sidecar: host, Params: json.RawMessage(`{}`),
		})
		balance, ok := reply.(*ComputeBalance)
		if err != nil || !ok || balance == nil || balance.State != ComputeAccountStateSuspended ||
			balance.StorageDeleteTime != nil || balance.StorageReserve != nil || balance.Reserves != nil || transport.requestCount() != i+1 {
			t.Fatalf("%s received an unexpected balance or performed an extra read: %+v, %v", test.name, reply, err)
		}
	}
}

// One request line of method in mode from the test's own process, its params, confirmed as asked.
func (self *testComputeDaemonWorld) call(t *testing.T, mode string, method string, params any, confirmed bool) *daemonRpcResponse {
	t.Helper()
	return self.callFromPeer(t, mode, os.Getpid(), method, params, confirmed)
}

// Send a call with the peer PID that the daemon obtained from the socket.
func (self *testComputeDaemonWorld) callFromPeer(t *testing.T, mode string, peerPid int, method string, params any, confirmed bool) *daemonRpcResponse {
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
	return dispatchDirectoryTest(self.daemon, mode, peerPid, string(line))
}

// Provider decisions, redemption, plan requests, reserve changes and refunds are Confirm methods: an unconfirmed control call, or a confirmed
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
	if want := []string{DaemonMethodComputeAnswerOverrun, DaemonMethodComputeRedeem, DaemonMethodComputeRefund, DaemonMethodComputeRequest, DaemonMethodComputeReserve}; !slices.Equal(confirmed, want) {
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
		{method: DaemonMethodComputeAnswerOverrun, params: &DaemonComputeOverrunParams{Network: network, ComputeProviderDecision: ComputeProviderDecision{Provider: "engy", Answer: "keep", Revision: 1}}},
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

// A checkout can carry one reviewed purchase and its network. Refuse all
// renewal fields, aliases and ambiguous purchases before reaching a broker.
func TestDaemonComputeCheckoutRefusesLegacyRenewal(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	for _, fields := range []string{
		`"credits":25,"auto_renew":"threshold"`, `"credits":25,"below_nano_usd":1`,
		`"credits":25,"top_up_pack_credits":10`, `"credits":25,"month_limit_nano_usd":0`,
		`"tier":1,"Auto_Renew":"monthly"`, `"credits":25,"credits":50`, `"tier":1,"tier":2`,
		`"credits":25,"tier":0`, `"credits":25,"network":""`, `"CREDITS":50`,
	} {
		params := json.RawMessage(fmt.Sprintf(`{"network":%q,%s}`, world.networkId.String(), fields))
		if response := world.call(t, DaemonModeControl, DaemonMethodComputeCheckout, params, false); response.Error == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	if count := world.transport.requestCount(); count != 0 {
		t.Fatalf("a refused checkout made %d calls", count)
	}
	// The post-tier checkout requires the separately confirmed review.
	// An ordinary credit purchase still needs no review.
	for _, method := range []string{"compute.auto_renew.set", "compute.packs"} {
		params := &DaemonComputeParams{Network: world.networkId.String()}
		if response := world.call(t, DaemonModeControl, method, params, true); response.Error == nil {
			t.Fatalf("registered the old method %s", method)
		}
	}
	if world.transport.requestCount() != 0 {
		t.Fatal("a retired method made a request")
	}
	params := &DaemonComputeCheckoutParams{Network: world.networkId.String(), ComputeCheckoutArgs: ComputeCheckoutArgs{Credits: 25}}
	response := world.call(t, DaemonModeControl, DaemonMethodComputeCheckout, params, false)
	var checkout ComputeCheckout
	if response.Error != nil || json.Unmarshal(response.Result, &checkout) != nil || checkout.Url == "" || world.transport.requestCount() != 1 {
		t.Fatal("a one-time purchase failed")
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

const testComputeCreditsAnswer = `{"month":"2026-11","lots":[],"previous_lot_month":"2026-08"}`

// compute.statement answers the credits alone as the service pages them where they are asked for, else the whole month.
func TestDaemonComputeStatementAnswersTheCreditsAlone(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	for lots, expected := range map[bool]string{true: `"previous_lot_month":"2026-08"`, false: `"rows":[]`} {
		reply := world.call(t, DaemonModeControl, DaemonMethodComputeStatement, &DaemonComputeStatementParams{Network: world.networkId.String(), Month: "2026-11", Lots: lots}, false)
		if reply.Error != nil || !strings.Contains(string(reply.Result), expected) {
			t.Errorf("lots %v: %s, %v", lots, reply.Result, reply.Error)
		}
	}
	if world.transport.requestCount() != 2 {
		t.Errorf("%d requests for two statements", world.transport.requestCount())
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
			defer nameTestCase(t, scenario.name)()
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
	body, err := json.Marshal(&DaemonComputeCheckoutParams{Network: network, Review: original, ComputeCheckoutArgs: ComputeCheckoutArgs{Tier: ComputeTierPro}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mismatch := range []string{
		strings.Replace(string(body), `"tier":2`, `"tier":1,"tier":2`, 1),
		strings.Replace(string(body), `"current":{`, `"current":{"state":"wrong",`, 1),
		strings.Replace(string(body), `"review":`, `"Review":`, 1),
		strings.Replace(string(body), `"tier":2`, `"auto_renew":"monthly","tier":2`, 1),
	} {
		before := world.transport.requestCount()
		if mismatch == string(body) || world.call(t, DaemonModeControl, DaemonMethodComputeCheckout, json.RawMessage(mismatch), true).Error == nil || world.transport.requestCount() != before {
			t.Fatal("ambiguous review reached a peer")
		}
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
	// a store's plan names the sidecar that reported it and its device, and what it renews as
	reporter, store := NewId(), *original
	store.Current = ComputePeriod{Tier: "mini", State: "active", Market: "app_store", StartMs: 1, EndMs: 2, StoreSidecarId: &reporter, StoreDevice: "an iPhone",
		NextTier: "pro", NextStartMs: 2}
	body, err = json.Marshal(&DaemonComputeCheckoutParams{Network: network, Review: &store, ComputeCheckoutArgs: ComputeCheckoutArgs{Tier: ComputeTierPro}})
	if err != nil || !daemonComputeCheckoutValid(body) {
		t.Fatalf("the review of a store's plan does not read: %s, %v", body, err)
	}
}

// An app paired with this daemon changes a plan that a store sold: the review it sends back names the device whose app
// reported that plan, by its id and by its name in the network's config, and holds at the daemon's own read of it. A
// review that names another device does not.
func TestDaemonComputeTierReviewOfAStoresPlan(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	phoneId := NewId()
	world.client.host = &testComputeStoreHost{computeClientHost: world.client.host, names: map[Id]string{phoneId: "Dana's iPhone"}}
	period := fmt.Sprintf(`{"tier":"mini","state":"active","market":"app_store","start_ms":1,"end_ms":2,"store_sidecar_id":%q}`, phoneId)
	world.period.Store(&period)
	network := world.networkId.String()
	list := world.call(t, DaemonModeControl, DaemonMethodComputeTiers, &DaemonComputeParams{Network: network}, false)
	tiers := &ComputeTiers{}
	if list.Error != nil || json.Unmarshal(list.Result, tiers) != nil || tiers.Period == nil || tiers.Period.StoreSidecarId == nil || *tiers.Period.StoreSidecarId != phoneId {
		t.Fatalf("the plans %s, %v", list.Result, list.Error)
	}
	reviewed := tiers.Review(ComputeTierPro)
	elsewhere, otherId := *reviewed, NewId()
	elsewhere.Current.StoreSidecarId = &otherId
	send := func(review *ComputeTierReview) *daemonRpcResponse {
		return world.call(t, DaemonModeControl, DaemonMethodComputeCheckout, &DaemonComputeCheckoutParams{Network: network, Review: review, ComputeCheckoutArgs: ComputeCheckoutArgs{Tier: ComputeTierPro}}, true)
	}
	if send(&elsewhere).Error == nil || world.checkouts.Load() != 0 {
		t.Fatal("a review of another device's plan reached checkout")
	}
	if reply := send(reviewed); reply.Error != nil || world.checkouts.Load() != 1 {
		t.Fatalf("a change of a store's plan: %s, %v, %d checkouts", reply.Result, reply.Error, world.checkouts.Load())
	}
}

// The same change on a device whose config names the phone, as every device's of a network with a config does: the plans
// come with that name, so the review that goes back has it. It is a label, so a phone that is renamed before the person's
// yes is no other plan.
func TestDaemonComputeTierReviewNamesTheStoresDevice(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	phoneId := NewId()
	names := &testComputeStoreHost{computeClientHost: world.client.host, names: map[Id]string{phoneId: "Dana's iPhone"}}
	world.client.host = names
	period := fmt.Sprintf(`{"tier":"mini","state":"active","market":"app_store","start_ms":1,"end_ms":2,"store_sidecar_id":%q}`, phoneId)
	world.period.Store(&period)
	network := world.networkId.String()
	for count, name := range []string{"Dana's iPhone", "Dana's old iPhone", ""} {
		list := world.call(t, DaemonModeControl, DaemonMethodComputeTiers, &DaemonComputeParams{Network: network}, false)
		tiers := &ComputeTiers{}
		if list.Error != nil || json.Unmarshal(list.Result, tiers) != nil || tiers.Period == nil || tiers.Period.StoreDevice != "Dana's iPhone" {
			t.Fatalf("the plans %s, %v", list.Result, list.Error)
		}
		names.names[phoneId] = name
		reply := world.call(t, DaemonModeControl, DaemonMethodComputeCheckout, &DaemonComputeCheckoutParams{Network: network, Review: tiers.Review(ComputeTierPro),
			ComputeCheckoutArgs: ComputeCheckoutArgs{Tier: ComputeTierPro}}, true)
		if reply.Error != nil || int(world.checkouts.Load()) != count+1 {
			t.Fatalf("a change where the phone is named %q by now: %s, %v, %d checkouts", name, reply.Result, reply.Error, world.checkouts.Load())
		}
		names.names[phoneId] = "Dana's iPhone"
	}
}

// The daemon takes back each field of the review that its own plans can fill, and none that they don't have.
func TestDaemonComputeCheckoutTakesTheWholeReview(t *testing.T) {
	phoneId := NewId()
	review := &ComputeTierReview{NetworkId: NewId(), NetworkPlan: "community", Tier: ComputeTierPro, MonthNanoUsd: 1, AtRenewal: true, Current: ComputePeriod{
		Tier: "mini", State: "active", Market: "app_store", StartMs: 1, EndMs: 2, StoreSidecarId: &phoneId, StoreDevice: "Dana's iPhone", NextTier: "pro", NextStartMs: 2}}
	for _, value := range []reflect.Value{reflect.ValueOf(*review), reflect.ValueOf(review.Current)} {
		for index := range value.NumField() {
			if value.Field(index).IsZero() {
				t.Errorf("%s.%s is not in the fixture", value.Type(), value.Type().Field(index).Name)
			}
		}
	}
	body, err := json.Marshal(&DaemonComputeCheckoutParams{Network: "fixture", Review: review, ComputeCheckoutArgs: ComputeCheckoutArgs{Tier: ComputeTierPro}})
	if err != nil {
		t.Fatal(err)
	}
	if !daemonComputeCheckoutValid(body) {
		t.Errorf("a review with every field is refused: %s", body)
	}
	if other := bytes.Replace(body, []byte(`"store_device"`), []byte(`"store_name"`), 1); daemonComputeCheckoutValid(other) {
		t.Errorf("a review with another field is taken: %s", other)
	}
}

// compute.mismatches answers the call's own network with the charges its device disagrees with, in the shape the apps
// read, and asks api nothing: an empty list where there are none, and a watch that does not answer is an error.
func TestDaemonComputeMismatches(t *testing.T) {
	world := newTestComputeDaemonWorld(t)
	var kept []*InferChargeMismatch
	var refusal error
	var asked *Sidecar
	for _, method := range DaemonComputeMethods(&DaemonComputeBackends{Mismatches: func(sidecar *Sidecar) (*InferChargeMismatchesView, error) {
		asked = sidecar
		if refusal != nil {
			return nil, refusal
		}
		return &InferChargeMismatchesView{Mismatches: inferChargeMismatchViews(kept)}, nil
	}}) {
		if method.Name != DaemonMethodComputeMismatches {
			continue
		}
		if method.Confirm || !method.Network {
			t.Fatalf("a read of one network's charges is confirm %t, network %t", method.Confirm, method.Network)
		}
		network := world.networkId.String()
		read := func(params string) (string, error) {
			answer, err := method.Handler(t.Context(), &DaemonCall{Params: json.RawMessage(params), Sidecar: &Sidecar{}})
			if err != nil {
				return "", err
			}
			text, err := json.Marshal(answer)
			return string(text), err
		}
		if text, err := read(`{"network":"` + network + `"}`); err != nil || text != `{"mismatches":[]}` {
			t.Fatalf("with no mismatch the reply is %s, %v", text, err)
		}
		requestId := NewId()
		kept = []*InferChargeMismatch{{RequestId: requestId, Name: "testmodel-off", Provider: "engy", Disputed: true, At: time.Unix(1700000000, 0).UTC(),
			Charged: InferUsage{InputTokens: 4200, CachedTokens: 7, OutputTokens: 315}, Device: InferUsage{InputTokens: 4000, OutputTokens: 300}}}
		want := `{"mismatches":[{"request_id":"` + requestId.String() + `","name":"testmodel-off","provider":"engy",` +
			`"charged":{"input_tokens":4200,"cached_tokens":7,"output_tokens":315},"device":{"input_tokens":4000,"cached_tokens":0,"output_tokens":300},` +
			`"at":"2023-11-14T22:13:20Z","disputed":true}]}`
		if text, err := read(`{}`); err != nil || text != want {
			t.Fatalf("the reply is %s, %v, wanted %s", text, err, want)
		}
		if asked == nil {
			t.Fatal("no network's Sidecar was asked")
		}
		if _, err := read(`{"other":1}`); !errors.Is(err, errDaemonComputeParams) {
			t.Fatalf("unknown params: %v", err)
		}
		if _, err := method.Handler(t.Context(), &DaemonCall{Params: json.RawMessage(`{}`)}); !errors.Is(err, errDaemonComputeParams) {
			t.Fatalf("an unbound call: %v", err)
		}
		refusal = ErrComputeComponentUnavailable
		if _, err := read(`{}`); !errors.Is(err, ErrComputeComponentUnavailable) {
			t.Fatalf("a Sidecar with no watch: %v", err)
		}
		if count := world.transport.requestCount(); count != 0 {
			t.Fatalf("the read sent %d requests to api", count)
		}
		return
	}
	t.Fatal("the daemon serves no compute.mismatches")
}
