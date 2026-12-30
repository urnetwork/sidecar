//go:build !ios_extension && !sidecar_http

// The fixture API imports sidecar. Exercise the real router and store across
// that package boundary without exporting a production sign-in override.
package sidecar

import (
	"context"
	"errors"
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

// Asks as the person's own agent does, which says whose work a call is (plan_work.go). InferRouter itself takes one that says nothing.
func (self *PlanRouterForTest) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	if request.planWork == nil {
		request.planWork = &planWork{}
	}
	return self.InferRouter.Infer(ctx, request)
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

// Limit, name in the signed line too the key of the company whose plan this is, and give the person's yes to that key in
// run's session.
func (self *PlanRouterForTest) LimitWithKeyYes(run Id) {
	self.Limit(run)
	self.world.policy.policy.Direct.LimitedUse = append(self.world.policy.policy.Direct.LimitedUse, providerKeyDisclosurePrefix+ProviderKeyXai)
	self.world.acks.acknowledge(limitedUseYesId(ProviderKeyXai, run), 1)
}

// Breaks a source the checks read, or the yes to the plans' texts, until it is called with false.
func (self *PlanRouterForTest) Broken(source string, broken bool) {
	failure := error(nil)
	if broken {
		failure = errors.New("broken")
	}
	switch source {
	case "policy":
		if broken {
			self.world.policy.policy.Version++
		} else {
			self.world.policy.policy.Version--
		}
	case "key":
		self.world.key.err = failure
	case "network":
		self.world.block.err = failure
	case "marks":
		self.world.marks.err = failure
	case "disclosure":
		version := uint32(1)
		if broken {
			version = 0
		}
		self.world.acks.acknowledge(PlanDisclosureId(PlanIdGrok), version)
	}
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
	path := &planPath{settings: DefaultPlanSettings(), infer: world.settings, clock: self.Device.world.Clock(), checker: world.checker.(*inferSourceChecker),
		store:  func() (*PlanStore, error) { return self.Plans, nil },
		tokens: func() (PlanTokenSource, error) { return self.Renewal, nil }, http: self.Renewal.http}
	world.router.remotePaths.paths[InferCatalogKindPlan] = path
	// The person's choice as PlanTokenSource reads it, for a device of this leg.
	self.Renewal.choice = func(ctx context.Context, planId string) (ModelEgress, error) {
		return router.Key.modelEgressOnLeg(planId, true, false), nil
	}
	self.Renewal.page = func() bool { return modelEgressInPage }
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

// ctx watching the bytes that a call under it sends, as the Harness's calls run, and those bytes' prefix.
func PlanWatchForTest(ctx context.Context) (context.Context, func() *InferCachePrefix) {
	ctx, watch := harnessWatchCacheBody(ctx)
	return ctx, watch.prefix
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
