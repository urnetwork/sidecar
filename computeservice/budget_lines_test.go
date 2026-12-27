// A call's budget lines at the broker (budget_lines.go): the defaults, what a policy's rows change of them, and that a
// rebuild and a late settlement count to every line a hold carries.

package computeservice

import (
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The lines something caps, in order.
func testCappedBudgetLines(lines []*model.ComputeBudgetLine) []*model.ComputeBudgetLine {
	return slices.DeleteFunc(slices.Clone(lines), func(line *model.ComputeBudgetLine) bool {
		return line.CapNanoUsd == model.ComputeBudgetUncappedNanoUsd
	})
}

// A policy's row in whole dollars.
func testBudgetRow(per sidecar.AclComputeBudgetPer, dayUsd uint64, monthUsd uint64) *protocol.AclComputeBudgetRow {
	return &protocol.AclComputeBudgetRow{Per: uint32(per), DayNanoUsd: dayUsd * 1_000_000_000, MonthNanoUsd: monthUsd * 1_000_000_000}
}

// Each caller is held to the defaults a policy leaves, to the policy's in place of the rest, and to the smallest of two
// that cap one budget; and whatever caps them, a hold counts to each of its budgets once, all of which a rebuild counts
// to as well.
func TestComputeCallBudgetsFollowThePolicy(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId, deviceId, agentId, memberId := testComputeId("network-a"), testComputeId("device"), testComputeId("agent"), testComputeId("member")
	names := map[sidecar.Id]string{networkId: "network", deviceId: "device", agentId: "agent", memberId: "member"}
	key := func(line *model.ComputeBudgetLine) string {
		return fmt.Sprintf("%s:%s:%s", names[line.SubjectId], line.Budget, line.Period)
	}
	agentCall := &model.ComputeBudgetCaller{SidecarId: deviceId, AgentId: &agentId}
	deviceCall := &model.ComputeBudgetCaller{SidecarId: deviceId}
	taggedCall := &model.ComputeBudgetCaller{SidecarId: deviceId, Tagged: true}
	cases := []struct {
		name     string
		caller   *model.ComputeBudgetCaller
		memberId *sidecar.Id
		policy   []*protocol.AclComputeBudgetRow
		want     []string
	}{
		{name: "an agent's call with no policy", caller: agentCall, memberId: &memberId,
			want: []string{"agent:agent:day=5", "agent:agent:month=50", "device:ceiling:day=50"}},
		{name: "a device's call with no policy", caller: deviceCall, memberId: &memberId,
			want: []string{"device:device:day=20", "device:device:month=200", "device:ceiling:day=50"}},
		{name: "budgets beside the defaults", caller: agentCall, memberId: &memberId,
			policy: []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerMember, 0, 100), testBudgetRow(sidecar.AclComputeBudgetPerNetwork, 7, 70)},
			want:   []string{"agent:agent:day=5", "agent:agent:month=50", "device:ceiling:day=50", "member:member:month=100", "network:network:day=7", "network:network:month=70"}},
		{name: "an agent's in place of its default, a raise and a period left alone", caller: agentCall, memberId: &memberId,
			policy: []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerAgent, 9, 0)},
			want:   []string{"agent:agent:day=9", "agent:agent:month=50", "device:ceiling:day=50"}},
		{name: "a device's in place of its own and its ceiling", caller: deviceCall, memberId: &memberId,
			policy: []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerSubject, 80, 0)},
			want:   []string{"device:device:month=200", "device:subject:day=80"}},
		{name: "two rows over one budget", caller: deviceCall, memberId: &memberId,
			policy: []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerMember, 30, 0), testBudgetRow(sidecar.AclComputeBudgetPerMember, 10, 0), testBudgetRow(sidecar.AclComputeBudgetPerMember, 20, 0)},
			want:   []string{"device:device:day=20", "device:device:month=200", "device:ceiling:day=50", "member:member:day=10"}},
		{name: "an enclave's own and its sponsor's", caller: taggedCall, memberId: &memberId,
			policy: []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerSubject, 3, 0), testBudgetRow(sidecar.AclComputeBudgetPerMember, 4, 0)},
			want:   []string{"device:tagged:day=3", "device:tagged:month=50", "member:member:day=4"}},
		{name: "a server's, which counts to no member", caller: taggedCall,
			policy: []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerMember, 4, 0), testBudgetRow(sidecar.AclComputeBudgetPerNetwork, 6, 0)},
			want:   []string{"device:tagged:day=5", "device:tagged:month=50", "network:network:day=6"}},
	}
	for _, c := range cases {
		lines, err := (&computeCallBudgets{networkId: networkId, caller: c.caller, memberId: c.memberId, policy: c.policy}).capped(settings)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := []string{}
		for _, line := range testCappedBudgetLines(lines) {
			got = append(got, fmt.Sprintf("%s=%d", key(line), line.CapNanoUsd/1_000_000_000))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: capped at %v, want %v", c.name, got, c.want)
		}
		counted, err := computeCountedBudgets(settings)(t.Context(), &controller.ComputeBudgetSubjects{
			NetworkId: networkId, Kind: model.ComputeChargeKindInference, SidecarId: deviceId, AgentId: c.caller.AgentId, MemberId: c.memberId,
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		countedKeys, keys := []string{}, []string{}
		for _, line := range counted {
			countedKeys = append(countedKeys, key(line))
		}
		for _, line := range lines {
			if slices.Contains(keys, key(line)) {
				t.Errorf("%s: a hold counts twice to %s", c.name, key(line))
			}
			keys = append(keys, key(line))
			if !slices.Contains(countedKeys, key(line)) {
				t.Errorf("%s: a rebuild does not count to %s", c.name, key(line))
			}
		}
		for _, budget := range []string{"network:network:day", "network:network:month"} {
			if !slices.Contains(keys, budget) {
				t.Errorf("%s: a hold does not count to %s", c.name, budget)
			}
		}
		slices.Sort(countedKeys)
		if len(slices.Compact(slices.Clone(countedKeys))) != len(countedKeys) {
			t.Errorf("%s: a rebuild counts twice: %v", c.name, countedKeys)
		}
	}
}
