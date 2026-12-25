//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Which of its sponsor's budgets bind an agents' enclave.

import (
	"slices"
	"testing"
)

// An agents' enclave's calls are its sponsor's spend, so the budgets that bind its sponsor bind them, but for a budget
// of each device's own, which is the sponsor's devices'. The enclave's own is a tagged subject's: one written for every
// tagged sidecar, for enclaves or for this one binds it, and one for another tag does not.
func TestAclEnclaveHoldsItsSponsorsBudgets(t *testing.T) {
	team := newTestAclEnclaveTeam(t)
	team.world.setPolicy(t, `{"tagOwners": {"tag:printer": ["autogroup:admin"]}, "compute": {"budgets": [
		{"subjects": ["user:builder@example.com"], "per": "member", "month_usd": 1},
		{"subjects": ["user:builder@example.com"], "per": "agent", "day_usd": 2},
		{"subjects": ["autogroup:member"], "per": "network", "day_usd": 3},
		{"subjects": ["user:builder@example.com"], "per": "subject", "day_usd": 4},
		{"subjects": ["autogroup:tagged"], "per": "subject", "day_usd": 5},
		{"subjects": ["tag:enclave"], "per": "subject", "day_usd": 7},
		{"subjects": ["tag:printer"], "per": "subject", "day_usd": 8},
		{"subjects": ["user:billing@example.com"], "per": "member", "day_usd": 6}]}}`)
	state := team.state(t)
	usd := func(subject AclSubject) []uint64 {
		amounts := []uint64{}
		for _, row := range ComputePolicyBudgetsBinding(state, subject, aclTestNow) {
			amounts = append(amounts, (row.GetDayNanoUsd()+row.GetMonthNanoUsd())/1_000_000_000)
		}
		slices.Sort(amounts)
		return amounts
	}
	if got := usd(AclSidecarSubject(team.incarnation)); !slices.Equal(got, []uint64{1, 2, 3, 5, 7}) {
		t.Errorf("the enclave is bound by the budgets %v", got)
	}
	if got := usd(AclSidecarSubject(team.laptop)); !slices.Equal(got, []uint64{1, 2, 3, 4}) {
		t.Errorf("its sponsor's device is bound by the budgets %v", got)
	}
	team.row(team.incarnation).NotAfter = aclTestNow.UnixMilli() - 1
	state = team.state(t)
	if got := usd(AclSidecarSubject(team.incarnation)); len(got) != 0 {
		t.Errorf("a lapsed enclave is bound by the budgets %v", got)
	}
}
