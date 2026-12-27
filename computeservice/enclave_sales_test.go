//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// Enclaves among the services that can spend a network's credit (enclave_sales.go), over the test policy and the
// synthetic price reads of enclave_authority_test.go.
package computeservice

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// A shape the policy places, at a price the seller's read gives, opens sales alone for a network one of whose devices may
// create it, and the Compute plans also for one whose devices may not, but never while no enclave may be given the
// network's mail.
func TestComputeSalesEnclaves(t *testing.T) {
	fixture := newTestEnclaveAuthority(t)
	engine := fixture.engine.engine
	rooms := engine.deps.enclaves.rooms
	rooms.chainStop = &testEnclaveChainStop{}
	offers := []*model.ComputePriceListShapeOffer{}
	for _, read := range fixture.records.reads {
		cost, err := computeNanoGammaToNanoUsd(read.HourNanoGamma, read.GammaNanoUsd)
		if err != nil {
			t.Fatal(err)
		}
		offers = append(offers, &model.ComputePriceListShapeOffer{Provider: string(ComputeProviderIdCathedral), ShapeId: read.ItemId, HourNanoUsd: cost})
	}
	prices, err := NewComputePriceListSource(&ComputePriceListSourceArgs{
		testStore:  &fakeComputeCatalogStore{},
		testShapes: func(context.Context, time.Time) ([]*model.ComputePriceListShapeOffer, error) { return offers, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	permitted := true
	rooms.installation.provider.args.Credentials = func() ([]byte, error) {
		return []byte("api_key: " + testCathedralApiKey + "\napi_base_url: https://rooms.example\nimage_repository: registry.example/room\n"), nil
	}
	rooms.installation.testPrices = prices
	rooms.installation.testPermission = func(caller *ComputeCaller, check EnclaveBrokerCheck) bool {
		return permitted && caller.NetworkId == fixture.engine.networkId && check.Route == ComputeRouteEnclaveCreate
	}
	engine.settings.Sales = DefaultComputeSalesSettings()
	if built := engine.settings.Sales.EnclaveMail; built != sidecar.DefaultEnclaveSettings().IndexerMail {
		t.Fatalf("the plans find the enclaves' mail %t, and the build has it %t", built, !built)
	}
	engine.settings.Sales.EnclaveMail = true
	sales := newTestSales(t, fixture.engine)
	plans := func(label string, want bool) {
		t.Helper()
		open := controller.ComputePlanSalesOpen(sales.env, t.Context(), sales.networkId)
		if shown := controller.ComputePlanSalesShown(sales.env, t.Context(), sales.networkId); open != want || shown != want {
			t.Fatalf("%s: a plan's payment finds %t and a page %t, want %t; the broker's reasons: %v", label, open, shown, want, sales.reasons())
		}
	}
	sales.require("a route nobody serves")
	plans("a route nobody serves", false)
	for _, route := range engine.routes {
		if route.Name == ComputeRouteEnclaveCreate {
			route.handler = (&countingComputeHandler{}).serve
		}
	}
	sales.require("a room the network may make", ComputeSalesEnclaves)
	plans("a room the network may make", true)
	engine.settings.Sales.EnclaveMail = false
	sales.require("a room that gets no mail", ComputeSalesEnclaves)
	plans("a room that gets no mail", false)
	engine.settings.Sales.EnclaveMail = true
	permitted = false
	sales.require("no device that may make one")
	plans("no device that may make one", true)
	permitted = true
	rooms.chainStop = &testEnclaveChainStop{stopped: true}
	sales.require("payments stopped")
	plans("payments stopped", false)
	rooms.chainStop = &testEnclaveChainStop{}
	offers = offers[:0]
	sales.require("no price of the seller's")
	held := fixture.held
	fixture.held = testEnclavePolicy(t, sales.clock.Now(), "")
	sales.require("a policy that places no room")
	plans("a policy that places no room", false)
	fixture.held = held
	sales.clock.Advance(time.Hour)
	sales.require("an image past its end")
	plans("an image past its end", false)
}
