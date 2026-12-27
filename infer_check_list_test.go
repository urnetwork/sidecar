//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// The acknowledgments of world, with those last read beside those read now, counting each read.
type testInferCountedAcknowledgments struct {
	*testInferAcknowledgments
	// what the last read left, and how often each way was asked
	last          *InferAcknowledgmentSet
	kept, current int
}

// See InferAcknowledgments.
func (self *testInferCountedAcknowledgments) Covering(ctx context.Context) (*InferAcknowledgmentSet, error) {
	self.current++
	return self.testInferAcknowledgments.Covering(ctx)
}

// See inferAcknowledgmentsKept.
func (self *testInferCountedAcknowledgments) CoveringKept(ctx context.Context) (*InferAcknowledgmentSet, error) {
	self.kept++
	if self.last == nil {
		return nil, errors.New("nothing was read yet")
	}
	return self.last, nil
}

// A list of a plan's models reads the acknowledgments once each way, however many models wait on the plan's one
// disclosure; the next list and each call read them again.
func TestInferCatalogListReadsTheAcknowledgmentsOnce(t *testing.T) {
	ctx := t.Context()
	_, _, source, desktop := newTestPlanWorld(t)
	raw := []byte("[" + testPlanGrokDefinition + "]")
	definitions, err := ParsePlanDefinitions(raw, testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	source.definitions = definitions
	saved, err := desktop.plans.Save(ctx, testPlanGrokSave("renewal-fixture", "access-fixture", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	current, err := desktop.plans.Update(ctx, saved.RepoId, func(connection *Connection) (*Connection, error) {
		connection.Plan.Models = nil
		for _, id := range []string{"one", "two", "three", "four"} {
			connection.Plan.Models = append(connection.Plan.Models, planListedModel{Id: id, Visible: true, ContextWindow: 8192})
		}
		connection.Plan.ModelsAtMs++
		return connection, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	disclosureId := PlanDisclosureId(PlanIdGrok)
	acks := &testInferCountedAcknowledgments{}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy.Version = testPlanPolicyVersion
		world.policy.policy.Plans = raw
		world.policy.policy.Disclosures = append(world.policy.policy.Disclosures, &ComputePolicyDisclosure{Id: disclosureId, Version: 1})
		acks.testInferAcknowledgments = world.acks
		world.sources.Acknowledgments = acks
	})
	path := &planPath{settings: DefaultPlanSettings(), infer: world.settings, checker: world.checker.(*inferSourceChecker),
		store: func() (*PlanStore, error) { return desktop.plans, nil }}
	path.settings.SignInOn = true
	rows := path.planLoginEntries(&planSelection{path: path, repoId: saved.RepoId, version: testPlanPolicyVersion}, definitions.Get(PlanIdGrok), current)
	catalog, err := newInferCatalog(rows, nil, "", world.settings)
	if err != nil {
		t.Fatal(err)
	}
	list := func(name string, usable bool, kept, current int) {
		t.Helper()
		acks.kept, acks.current = 0, 0
		entries := path.checker.limit(ctx, catalog).Entries()
		if len(entries) != 4 {
			t.Fatalf("%s: %d models listed, want 4", name, len(entries))
		}
		for _, entry := range entries {
			if (entry.Unavailable == "") != usable {
				t.Errorf("%s: %s is listed %q", name, entry.Model, entry.Unavailable)
			}
		}
		if acks.kept != kept || acks.current != current {
			t.Errorf("%s: the acknowledgments were read %d and %d times, want %d and %d", name, acks.kept, acks.current, kept, current)
		}
	}
	// nothing acknowledged: each model stays listed, so its call can ask
	list("waiting", true, 1, 1)
	world.acks.acknowledge(disclosureId, 1)
	list("acknowledged since", true, 1, 1)
	acks.last = &InferAcknowledgmentSet{Scope: InferAcknowledgmentPerson, Versions: map[string]uint32{disclosureId: 1}}
	list("acknowledged at the last read", true, 1, 0)
	// a failed read is the whole list's too
	acks.last, world.acks.err = nil, errors.New("the store is away")
	list("no read answers", false, 1, 1)
	world.acks.err = nil
	list("the next list", true, 1, 1)

	// a call takes no list's read
	acks.kept, acks.current = 0, 0
	entry := rows[0]
	for range 2 {
		name := entry.Name(entry.DefaultEffort)
		if err := path.checker.checkPlan(ctx, &InferCall{Entry: entry, Name: name, Effort: entry.DefaultEffort, Request: &InferRequest{Model: name}}); err != nil {
			t.Fatal(err)
		}
	}
	if acks.kept != 2 || acks.current != 2 {
		t.Errorf("two calls read the acknowledgments %d and %d times", acks.kept, acks.current)
	}
}
