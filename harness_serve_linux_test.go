//go:build linux && (ur_enclave || sidecar_testhooks) && !ios_extension && !sidecar_http && !sdk_mobile_bind && !android

// The measured daemon's own Harness, which only an enclave's build and a test's have.
package sidecar

import (
	"context"
	"slices"
	"testing"
)

// DESIGN-COMPUTE 11.7. A store that does not give another agent's card fails the first try after the enclave's own card
// was taken over, and the second finds nothing left to take. The first try's receipt still has the held runs of that
// agent looked for, once, and not before every card was read.
func TestEnclaveSshBindingReopensPastAFailedTakeover(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	second := testConfigId("agents build1 incarnation 2")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	client := world.client(second)
	away := loseTestAgentCard(t, world, client, "fix")

	role := &enclaveHarnessRole{}
	harness := &sidecarHarness{harness: &Harness{container: role, sessionClaims: &harnessSessionClaims{}}}
	// the Sidecar has no loop for the Harness's own component
	harness.addOnce.Do(func() {})
	core := &Sidecar{}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		testAreasEntry(agentsComponentName, client), testAreasEntry(harnessComponentName, harness),
	}})
	// the reopening reads what the enclave may cross first; this one may nothing, so it ends there
	reopened := 0
	service := &enclaveHarnessService{
		ctx: t.Context(), container: newTestHarnessBashContainer(), mark: func() {}, check: func(context.Context) error { return nil },
		observe: func(context.Context) (*harnessCrossingView, error) {
			reopened++
			return nil, ErrConnectionPrivateContainer
		},
	}
	stop, err := role.start(service)
	if err != nil {
		t.Fatal(err)
	}
	binding := &EnclaveSshBinding{bridge: &sshDeviceBridge{owner: core}}
	if err := binding.TakeOverCards(t.Context()); err == nil {
		t.Fatal("a takeover ended beside a card that its store did not give")
	}
	away.Store(false)
	cards, err := client.Cards(world.ctx, false)
	if err != nil || !slices.ContainsFunc(cards, func(card *AgentCardView) bool {
		return card.Card.Name == "builder" && card.Card.SidecarId == second
	}) {
		t.Fatalf("the first try did not take the enclave's own card over: %d cards, %v", len(cards), err)
	}
	if reopened != 0 {
		t.Fatal("a failed takeover looked for held runs")
	}
	if err := binding.TakeOverCards(t.Context()); err != nil {
		t.Fatal(err)
	}
	// stop puts the service away before it joins the reopening, which would then look for nothing
	service.reopening.Wait()
	stop()
	if reopened != 1 {
		t.Fatalf("the held runs of the card taken by the first try were looked for %d times", reopened)
	}
}
