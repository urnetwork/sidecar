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
	settings := DefaultPlanSettings()
	settings.SignInOn = true
	path := &planPath{settings: settings, infer: world.settings, clock: self.Device.world.Clock(), checker: world.checker.(*inferSourceChecker),
		store:  func() (*PlanStore, error) { return self.Plans, nil },
		tokens: func() (PlanTokenSource, error) { return self.Renewal, nil }, http: self.Renewal.http}
	world.router.remotePaths.paths[InferCatalogKindPlan] = path
	// The person's choice as PlanTokenSource reads it, on each leg. A page moves a login that a device saved to auto
	// before it takes the token.
	self.Renewal.choice = func(ctx context.Context, planId string) (ModelEgress, error) {
		return router.Key.ModelEgressFor(planId, true), nil
	}
	if signin != nil {
		signin.signedIn = path.signedIn
	}
	return router
}
