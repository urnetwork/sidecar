//go:build !ios_extension && !sidecar_http

// The fixture API imports sidecar. Exercise the real router and store across
// that package boundary without exporting a production sign-in override.
package sidecar

import (
	"context"
	"testing"
)

// A device's router, model rules, and counters for priced services.
type PlanRouterForTest struct {
	InferRouter
	world   *testInferCheckWorld
	Key     *HarnessModelsKey
	Network *ComputeNetworkModels
	Reads   int
}

// Count broker catalog lookups, including any made during direct selection.
func (self *PlanRouterForTest) Entries(ctx context.Context) ([]*InferCatalogEntry, error) {
	self.Reads++
	return nil, nil
}

// Restrict a run and also list the plan in the other providers' exception list.
func (self *PlanRouterForTest) Limit(run Id) {
	self.world.marks.runs[run] = []string{inferMarkLimitedUse}
	self.world.policy.policy.Direct.LimitedUse = append(self.world.policy.policy.Direct.LimitedUse, "grok-plain")
}

// Any ticket request, budget ask or dispatch to a priced model.
func (self *PlanRouterForTest) Priced() int {
	return self.world.budgets.asked + len(self.world.policy.operations) + self.world.dispatched()
}

// Attach a real personal catalog and path to the check world's router.
func (self *PlanDeviceForTest) RouterForTest(t *testing.T, version uint64, signin *PlanSignin) *PlanRouterForTest {
	t.Helper()
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy.Version = version
		for _, id := range []string{PlanIdChatGpt, PlanIdGrok} {
			name := PlanDisclosureId(id)
			world.policy.policy.Disclosures = append(world.policy.policy.Disclosures, &ComputePolicyDisclosure{Id: name, Version: 1})
			world.acks.acknowledge(name, 1)
		}
	})
	router := &PlanRouterForTest{InferRouter: world.router, world: world, Key: world.key.read.Key, Network: world.block.network}
	world.router.remoteCatalog = router
	settings := DefaultPlanSettings()
	settings.SignInOn = true
	path := &planPath{settings: settings, infer: world.settings, clock: self.Device.world.Clock(), checker: world.checker.(*inferSourceChecker),
		store:  func() (*PlanStore, error) { return self.Plans, nil },
		tokens: func() (PlanTokenSource, error) { return self.Renewal, nil }, http: self.Renewal.http}
	world.router.remotePaths.paths[InferCatalogKindPlan] = path
	if signin != nil {
		signin.signedIn = path.signedIn
	}
	return router
}

// A device's tokens, with another device's act after each read.
type planTokensForTest struct {
	PlanTokenSource
	then func()
}

// See PlanTokenSource.
func (self *planTokensForTest) PlanToken(ctx context.Context, planId string) (*PlanAccess, error) {
	access, err := self.PlanTokenSource.PlanToken(ctx, planId)
	self.then()
	return access, err
}

// Runs then between each token's read and the call that uses it.
func (self *PlanRouterForTest) AfterEachToken(then func()) {
	path := self.world.router.remotePaths.paths[InferCatalogKindPlan].(*planPath)
	tokens := path.tokens
	path.tokens = func() (PlanTokenSource, error) {
		source, err := tokens()
		if err != nil {
			return nil, err
		}
		return &planTokensForTest{PlanTokenSource: source, then: then}, nil
	}
}

// The picker over this router's catalog and table, as Sidecar.InferModels joins them.
func (self *PlanRouterForTest) Picker(t *testing.T, table *PickerTable, all bool, selected string) *InferPicker {
	t.Helper()
	catalog, err := self.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listing := InferModelsListingOf(catalog, nil, self.world.policy.policy, nil)
	table.vouchPlans(listing)
	listing.planOffers = self.world.router.remotePaths.paths[InferCatalogKindPlan].(*planPath).offers(t.Context(), table)
	view, err := BuildInferPicker(listing, table, PickerFiles, all, selected)
	if err != nil {
		t.Fatal(err)
	}
	return view
}
