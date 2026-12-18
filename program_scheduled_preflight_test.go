//go:build !ios_extension && !sidecar_http && !js

// The model exists in a local synthetic catalog. Only eligibility
// changes. No inference or account lookup occurs in this fixture.
package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// A failed plan or provider check cannot turn into consent merely
// because the selected model remains visible in the catalog.
func TestScheduledModelNeedsCurrentEligibility(t *testing.T) {
	program := testRunProgram(true)
	world := newTestProgramRunWorld(t, program, nil)
	spec := &program.Agents[0].Spec
	start := testScheduledOrigin()
	start.Approval.Agents = []*ProgramStandingAgent{{Name: spec.Name, Model: spec.Model, Label: "local"}}
	start.Approval.Tools = nil
	origin := start.origin()
	ctx := origin.bind(t.Context())
	if err := world.harness.programAgentCheck(ctx, spec); err != nil {
		t.Fatal("eligible scheduled model", err)
	}
	missing := errors.New("synthetic ended login")
	world.router.check = func(request *InferRequest) error {
		if request.Model != spec.Model {
			t.Fatal("checked another model", request.Model)
		}
		return missing
	}
	if err := world.harness.programAgentCheck(t.Context(), spec); err != nil {
		t.Fatal("ordinary catalog selection changed", err)
	}
	err := world.harness.programAgentCheck(ctx, spec)
	var refused *ProgramRunRefusedError
	if !errors.As(err, &refused) || refused.Code != ProgramRunRefusedModel || refused.Agent != spec.Name ||
		!errors.Is(err, missing) || strings.Contains(refused.Message, missing.Error()) {
		t.Fatal("a failed scheduled eligibility check must stop with a safe personal notice", err)
	}
	world.nothingStarted(t, "unverified schedule")
}
