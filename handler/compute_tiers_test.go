package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The request is only an enum. Its sender cannot name a recipient or
// attach work, and the server never selects among conflicting actions.
func TestComputePlanRequestAction(t *testing.T) {
	for _, action := range []string{"model", "enclave", "search", "storage"} {
		actual, ok := computeRequestAction([]byte(`{"action":"` + action + `"}`))
		if !ok || actual != action {
			t.Fatalf("action %q: got %q, %t", action, actual, ok)
		}
	}
	for _, body := range []string{
		`{}`, `{"action":"unknown"}`, `{"action":"model","member":"other"}`,
		`{"action":"model","acti\u006fn":"search"}`, `{"action":"storage"} {}`,
		`{"action":{"work":"example"}}`, `{"Action":"model"}`,
	} {
		if _, ok := computeRequestAction([]byte(body)); ok {
			t.Fatalf("accepted request %s", body)
		}
	}
}

// An invoice accepts the rail's asset and step count without a destination.
func TestComputeInvoiceStepCount(t *testing.T) {
	for _, body := range []string{`{"quantity":1,"asset":"usdc_solana"}`, `{"asset":"btc","quantity":20}`} {
		if _, _, ok := computeInvoiceArgs([]byte(body)); !ok {
			t.Fatalf("refused invoice %s", body)
		}
	}
	for _, body := range []string{
		`{"asset":"btc","quantity":0}`, `{"asset":"btc","quantity":21}`,
		`{"asset":"btc","quantity":3,"quantity":2}`, `{"asset":"btc","quantity":1,"address":"other"}`,
		`{"asset":"btc","quantity":1.5}`, `{"asset":"usd","quantity":1}`,
	} {
		if _, _, ok := computeInvoiceArgs([]byte(body)); ok {
			t.Fatalf("accepted invoice %s", body)
		}
	}
}

// Public grants include the cheapest 730-hour average month. A private
// start instead reserves 720 hours with any verified seller.
func TestComputeTiersSellerReservesAndAverageGrant(t *testing.T) {
	list, err := model.ComputePriceListOf(&model.ComputePriceListArgs{
		Catalog: &protocol.InferCatalogAnswer{Version: 1},
		Shapes: []*model.ComputePriceListShapeOffer{
			{Provider: "hippius", ShapeId: "cpu-1", HourNanoUsd: 6_500_000},
			{Provider: "cathedral", ShapeId: "cpu-1", HourNanoUsd: 5_000_000},
			{Provider: "cathedral", ShapeId: "cpu-1", HourNanoUsd: 6_000_000},
			{Provider: "lium", ShapeId: "gpu-1", Gpu: true, HourNanoUsd: 2_000_000},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	public, err := ComputePublicTiersOf(nil, context.Background(), list)
	if err != nil {
		t.Fatal(err)
	}
	if len(public.PriceList.Enclaves) != 1 || public.Plans[2].GrantNanoUsd != 9_380_000_000 {
		t.Fatalf("public rows %+v, Mini %+v", public.PriceList.Enclaves, public.Plans[2])
	}
	prices, err := computePrivatePrices(list, model.DefaultComputeLedgerSettings())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(&computePrivateTiers{Plans: public.Plans, PriceList: prices})
	if err != nil {
		t.Fatal(err)
	}
	device := &sidecar.ComputeTiers{}
	if err := json.Unmarshal(data, device); err != nil {
		t.Fatal(err)
	}
	visible := &computePrivatePriceList{}
	if err := json.Unmarshal(device.PriceList, visible); err != nil {
		t.Fatal(err)
	}
	if len(visible.EnclaveOffers) != 2 || visible.EnclaveOffers[0].Provider != "cathedral" ||
		visible.EnclaveOffers[0].ReserveNanoUsd != 4_320_000_000 || visible.EnclaveOffers[1].Provider != "hippius" ||
		visible.EnclaveOffers[1].ReserveNanoUsd != 5_760_000_000 || visible.Enclaves[0].MonthNanoUsd != 4_380_000_000 {
		t.Fatalf("device offers %s", device.PriceList)
	}
	data, err = json.Marshal(public)
	if err != nil || bytes.Contains(data, []byte("enclave_offers")) || bytes.Contains(data, []byte("hippius")) {
		t.Fatalf("private seller leaked: %s, %v", data, err)
	}
}

// The network plans' prices are the server's, asked for each answer: a price that changes
// shows at once, and one the server has none of is left out, its plan still listed (§48.4).
func TestComputeTiersNetworkPlansAtTheServersPrices(t *testing.T) {
	previous := computeNetworkPlans
	t.Cleanup(func() { computeNetworkPlans = previous })
	computeNetworkPlans = nil
	settings := &ComputeNetworkPlanSettings{
		ProMonthNanoUsd: 6_000_000_000, ProYearNanoUsd: 48_500_000_000,
		TeamMonthNanoUsd: 11_000_000_000, TeamYearNanoUsd: 88_000_000_000, TeamIncludedSeats: 4,
		TeamSeatMonthNanoUsd: 7_000_000_000, TeamSeatYearNanoUsd: 56_000_000_000, TeamTransferTibNanoUsd: 2_500_000_000,
		ProStorageByteCount: 12_000_000_000, ComputeStorageByteCount: 11_000_000_000, TeamSeatStorageByteCount: 9_000_000_000,
	}
	RegisterComputeNetworkPlans(func() *ComputeNetworkPlanSettings { return settings })
	plans := func() map[string]string {
		public, err := ComputePublicTiersOf(nil, context.Background(), &model.ComputePriceList{})
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(public)
		if err != nil {
			t.Fatal(err)
		}
		answer := &struct {
			Plans []json.RawMessage `json:"plans"`
		}{}
		if err := json.Unmarshal(data, answer); err != nil || len(answer.Plans) != 6 {
			t.Fatalf("plans %s, %v", data, err)
		}
		return map[string]string{"community": string(answer.Plans[0]), "network_pro": string(answer.Plans[1]), "team": string(answer.Plans[5]), "mini": string(answer.Plans[2])}
	}
	check := func(expected map[string]string) {
		t.Helper()
		actual := plans()
		for plan, row := range expected {
			if actual[plan] != row {
				t.Errorf("%s:\n got %s\nwant %s", plan, actual[plan], row)
			}
		}
	}
	check(map[string]string{
		"community":   `{"plan":"community","name":"Community","month_nano_usd":0}`,
		"network_pro": `{"plan":"network_pro","name":"Pro","month_nano_usd":6000000000,"year_nano_usd":48500000000,"storage_byte_count":12000000000}`,
		"team":        `{"plan":"team","name":"Team","month_nano_usd":11000000000,"year_nano_usd":88000000000,"included_seats":4,"seat_month_nano_usd":7000000000,"seat_year_nano_usd":56000000000,"transfer_tib_nano_usd":2500000000,"storage_byte_count":9000000000}`,
	})
	if row := plans()["mini"]; !strings.Contains(row, `"storage_byte_count":11000000000`) {
		t.Errorf("a compute plan includes its own storage: %s", row)
	}
	settings = &ComputeNetworkPlanSettings{TeamMonthNanoUsd: 12_000_000_000}
	check(map[string]string{
		"network_pro": `{"plan":"network_pro","name":"Pro"}`,
		"team":        `{"plan":"team","name":"Team","month_nano_usd":12000000000}`,
	})
	// no source and no answer of it are no price, never the decided ones
	settings = nil
	check(map[string]string{"network_pro": `{"plan":"network_pro","name":"Pro"}`, "team": `{"plan":"team","name":"Team"}`})
	computeNetworkPlans = nil
	check(map[string]string{"network_pro": `{"plan":"network_pro","name":"Pro"}`, "team": `{"plan":"team","name":"Team"}`})
}

func TestComputeNetworkPlansTakeOneSource(t *testing.T) {
	previous := computeNetworkPlans
	t.Cleanup(func() { computeNetworkPlans = previous })
	refused := func(plans ComputeNetworkPlans) (refused bool) {
		defer func() { refused = recover() != nil }()
		RegisterComputeNetworkPlans(plans)
		return
	}
	computeNetworkPlans = nil
	if !refused(nil) {
		t.Error("took no source")
	}
	if refused(DefaultComputeNetworkPlanSettings) || !refused(DefaultComputeNetworkPlanSettings) {
		t.Error("did not take exactly one source")
	}
}

// Send request takes a member's own device and the member signed in on ur.io, and nobody a credential alone names.
func TestComputeRequestCallers(t *testing.T) {
	var route *ComputeApiRoute
	for _, next := range ComputeApiRoutes(nil) {
		if next.Method == http.MethodPost && next.Path == "/compute/request" {
			route = next
		}
	}
	device := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	web := *device
	web.Credential, web.SidecarId, web.WebSignedIn = ComputeApiCredentialNetwork, nil, true
	apiKey, unnamed, tagged := web, web, *device
	apiKey.WebSignedIn = false
	unnamed.MemberId = nil
	tagged.Tagged = true
	for _, test := range []struct {
		name   string
		caller *ComputeApiCaller
		may    bool
	}{
		{"a member's device", device, true}, {"signed in on the web", &web, true}, {"an API key", &apiKey, false},
		{"a login that names no member", &unnamed, false}, {"a tagged device", &tagged, false},
	} {
		if (route.authorize(test.caller) == nil) != test.may {
			t.Errorf("%s: may request %t", test.name, !test.may)
		}
	}
}

// A network with no plan is marked Community wherever its log is kept, never Pro.
func TestComputeNetworkPlanMarksNoPlanAsCommunity(t *testing.T) {
	for _, c := range []struct {
		caller *ComputeApiCaller
		plan   string
	}{
		{caller: &ComputeApiCaller{NetworkTier: "free"}, plan: "community"},
		{caller: &ComputeApiCaller{NetworkTier: "free", Community: true}, plan: "community"},
		{caller: &ComputeApiCaller{NetworkTier: "pro", Community: true}, plan: "network_pro"},
		{caller: &ComputeApiCaller{NetworkTier: "pro"}, plan: "network_pro"},
		{caller: &ComputeApiCaller{NetworkTier: "team", Team: true}, plan: "team"},
	} {
		if plan, ok := computeNetworkPlanOf(c.caller, 0); !ok || plan != c.plan {
			t.Errorf("%+v is marked %q, want %q", c.caller, plan, c.plan)
		}
	}
}
