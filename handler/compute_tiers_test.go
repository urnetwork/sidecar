package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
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

// A network with no plan is marked Community wherever its log is kept, never Pro.
func TestComputeNetworkPlanMarksNoPlanAsCommunity(t *testing.T) {
	for _, c := range []struct {
		caller *ComputeApiCaller
		plan   string
	}{
		{caller: &ComputeApiCaller{NoPlan: true}, plan: "community"},
		{caller: &ComputeApiCaller{NoPlan: true, Community: true}, plan: "community"},
		{caller: &ComputeApiCaller{Community: true}, plan: "community"},
		{caller: &ComputeApiCaller{}, plan: "network_pro"},
		{caller: &ComputeApiCaller{Team: true}, plan: "team"},
	} {
		if plan := computeNetworkPlanOf(c.caller); plan != c.plan {
			t.Errorf("%+v is marked %q, want %q", c.caller, plan, c.plan)
		}
	}
}
