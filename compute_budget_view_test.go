//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The device's own budgets come first, then each agent's that runs here with its holds and charges off what is left;
// another device's agent and the person's me card hold no budget on this one.
func TestComputeBudgetsListTheDeviceAndItsAgents(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	settings := sidecar.DefaultBudgetSettings()
	device := running.Identity().SidecarId
	busy, idle := sidecar.NewId(), sidecar.NewId()
	ledger, err := running.BudgetLedger()
	if err != nil {
		t.Fatal(err)
	}
	day := &sidecar.ComputeBudget{Name: sidecar.ComputeBudgetNameAgent, SubjectId: busy, Period: sidecar.ComputeBudgetPeriodDay,
		CapNanoUsd: settings.AgentDayNanoUsd, DeviceCounts: true}
	const charged, held = 1_250_000_000, 300_000_000
	for index, amount := range []uint64{charged, held} {
		call := sidecar.NewId()
		if err := ledger.Hold(call, []*sidecar.ComputeBudget{day}, amount); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			if err := ledger.Settle(call, amount); err != nil {
				t.Fatal(err)
			}
		}
	}
	card := func(name string, agentId sidecar.Id, sidecarId sidecar.Id) *sidecar.AgentCardView {
		return &sidecar.AgentCardView{AgentCardRead: &sidecar.AgentCardRead{Card: &sidecar.AgentCard{Name: sidecar.AgentName(name), AgentId: agentId, SidecarId: sidecarId}}}
	}
	views, err := running.ComputeBudgetViewsForTest([]*sidecar.AgentCardView{
		card("busy", busy, device), card("elsewhere", sidecar.NewId(), sidecar.NewId()), card("idle", idle, device),
		{AgentCardRead: &sidecar.AgentCardRead{Card: &sidecar.AgentCard{Name: "me", MemberId: sidecar.NewId()}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []sidecar.ComputeBudgetView{
		{Subject: sidecar.ComputeBudgetSubjectDevice, SubjectId: device, Period: "day", CapNanoUsd: int64(min(settings.DeviceDayNanoUsd, settings.DeviceCeilingDayNanoUsd))},
		{Subject: sidecar.ComputeBudgetSubjectDevice, SubjectId: device, Period: "month", CapNanoUsd: int64(settings.DeviceMonthNanoUsd)},
		{Subject: sidecar.ComputeBudgetSubjectAgent, SubjectId: busy, Name: "busy", Period: "day", CapNanoUsd: int64(settings.AgentDayNanoUsd)},
		{Subject: sidecar.ComputeBudgetSubjectAgent, SubjectId: busy, Name: "busy", Period: "month", CapNanoUsd: int64(settings.AgentMonthNanoUsd)},
		{Subject: sidecar.ComputeBudgetSubjectAgent, SubjectId: idle, Name: "idle", Period: "day", CapNanoUsd: int64(settings.AgentDayNanoUsd)},
		{Subject: sidecar.ComputeBudgetSubjectAgent, SubjectId: idle, Name: "idle", Period: "month", CapNanoUsd: int64(settings.AgentMonthNanoUsd)},
	}
	if len(views) != len(want) {
		t.Fatalf("%d budgets, want %d", len(views), len(want))
	}
	for index, expected := range want {
		expected.LeftNanoUsd = expected.CapNanoUsd
		if expected.Name == "busy" && expected.Period == "day" {
			expected.LeftNanoUsd -= charged + held
		}
		if *views[index] != expected {
			t.Errorf("budget %d: %+v, want %+v", index, *views[index], expected)
		}
	}
}
