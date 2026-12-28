//go:build !js && !ios_extension && !sidecar_http

// DUE-19 and DUE-20's plans: where a plan's builds count, and what one more
// enclave would save them.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The saving is the simulated schedule's, with builds and shards on enclaves
// and everything else on the device.
func TestHarnessHostsEnclaveSaving(t *testing.T) {
	world := newTestCommandWorld(t, .1, .1)
	pool := world.world.harness.hosts
	plan := &AgentWorkPlan{Goal: "Check it", Steps: []AgentWorkStep{
		{Id: "design", Title: "Design", Estimate: 10},
		{Id: "test", Title: "Test", Estimate: 20, Width: 48, Shards: true, After: []string{"design"}},
	}}
	if saving, err := pool.enclaveSaving(plan); err != nil || saving != nil {
		t.Fatalf("a saving with no enclave to compare: %+v, %v", saving, err)
	}
	placed := <-world.place(t, false)
	if placed.err != nil {
		t.Fatal(placed.err)
	}
	placed.lease.close()
	saving, err := pool.enclaveSaving(plan)
	if err != nil || saving == nil || saving.cores != 16 || saving.before != 50 || saving.after != 30 {
		t.Fatalf("two 16-core enclaves and one more: %+v, %v", saving, err)
	}
	plan.Steps[1].Width = 16
	if saving, err := pool.enclaveSaving(plan); err != nil || saving != nil {
		t.Fatalf("one more enclave shortens nothing here: %+v, %v", saving, err)
	}
	plan.Steps = plan.Steps[:1]
	if saving, err := pool.enclaveSaving(plan); err != nil || saving != nil {
		t.Fatalf("a plan that runs no command needs no enclave: %+v, %v", saving, err)
	}
	if text := world.agent.enclaveProposal(); strings.Contains(text, "enclave") {
		t.Fatalf("an agent with no plan proposed %q", text)
	}
}

// Each enclave takes work up to the target measured for its class (D-DUE-21),
// so the plan's schedule counts no core past that. Half of 16 cores is 8, and
// the 48 shards take three rounds on two such enclaves and two on three.
func TestHarnessHostsEnclaveSavingTakesTheClassTarget(t *testing.T) {
	world := newTestCommandWorld(t, .1, .1)
	pool := world.world.harness.hosts
	pool.settings.ClassCpuTargets = map[HarnessHostClass]float64{HarnessHostEnclave: .5}
	plan := &AgentWorkPlan{Goal: "Check it", Steps: []AgentWorkStep{
		{Id: "design", Title: "Design", Estimate: 10},
		{Id: "test", Title: "Test", Estimate: 20, Width: 48, Shards: true, After: []string{"design"}},
	}}
	placed := <-world.place(t, false)
	if placed.err != nil {
		t.Fatal(placed.err)
	}
	placed.lease.close()
	saving, err := pool.enclaveSaving(plan)
	if err != nil || saving == nil || saving.cores != 16 || saving.before != 70 || saving.after != 50 {
		t.Fatalf("two 16-core enclaves used by half, and one more: %+v, %v", saving, err)
	}
}

// DUE-20. A plan's builds count only on hosts its agent's commands run on. A
// device's take the enclaves that report for them, one after another on one
// and at once on two. An enclave's take that enclave, however many others
// take helpers.
func TestHarnessHostsForecastPlacesCommands(t *testing.T) {
	plan := &AgentWorkPlan{Goal: "Ship it", Steps: []AgentWorkStep{{Id: "design", Title: "Design", Estimate: 5},
		{Id: "build-a", Title: "Build a", Estimate: 20, Width: 16, After: []string{"design"}},
		{Id: "build-b", Title: "Build b", Estimate: 20, Width: 16, After: []string{"design"}},
	}}
	check := func(world *testCommandWorld, minutes int) {
		t.Helper()
		forecast, err := world.agent.forecast(plan)
		if err != nil || forecast.Minutes != minutes || forecast.Minutes < forecast.Floor || forecast.Ceiling < forecast.Minutes {
			t.Fatalf("wanted %d minutes, got %+v, %v", minutes, forecast, err)
		}
	}
	for _, enclaves := range []struct{ minutes, asleep int }{{minutes: 45, asleep: 1}, {minutes: 25, asleep: -1}} {
		world := newTestCommandWorld(t, .1, .1)
		if enclaves.asleep >= 0 {
			world.asleep[enclaves.asleep] = true
		}
		// The person's own session with an enclave is the link in use, and the
		// enclave still reports for the agent's commands.
		pool := world.world.harness.hosts
		release, err := pool.attach(world.hosts[1].source)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		placed := <-world.place(t, false)
		if placed.err != nil {
			t.Fatal(placed.err)
		}
		if placed.lease != nil {
			placed.lease.close()
		}
		check(world, enclaves.minutes)
	}

	clock := newHarnessTestClock()
	own, other := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
	own.Physical, own.Logical, other.Physical, other.Logical = 16, 16, 16, 16
	pool := testHarnessHostPool(t, clock, &own, &other).hosts
	pool.hosts[other.SidecarId].source.launch = func(context.Context, *harnessAgent, *HarnessLaunchSpec) (harnessPlacedChild, error) {
		return nil, errors.New("a forecast started a child")
	}
	if forecast, err := pool.forecast(nil, plan, true, false); err != nil || forecast.Minutes != 45 {
		t.Fatalf("an enclave's builds ran elsewhere in the forecast: %+v, %v", forecast, err)
	}
}
