// The status display names the enclave whose reserved month the balance
// cannot renew, and what the next one needs (TIER-10).

package main

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person's own name is shown. Another member's enclave keeps its id.
func TestUrComputeStatusNamesAMonthDue(t *testing.T) {
	own, other := sidecar.NewId(), sidecar.NewId()
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&sidecar.ComputeBalance{
		AvailableNanoUsd: 3 * urComputeNanoUsdPerUsd, State: sidecar.ComputeAccountStateActive, MayBuy: true, SalesOpen: true,
		MonthsDue: []*sidecar.ComputeMonthDue{
			{EnclaveId: own, NeedNanoUsd: 4_320_000_000, PeriodEndMs: 1_795_786_200_000},
			{EnclaveId: other, NeedNanoUsd: 8_640_000_000, PeriodEndMs: 1_795_786_200_000},
		},
	}}
	stand.replies[urEnclaveSummaryMethod] = []any{&urEnclaveSummaryReply{Cards: []*sidecar.EnclaveSummary{{EnclaveId: own, Name: "mail-indexer"}}}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "compute", "status"}); code != urExitOk {
		t.Fatalf("status failed %d: %s", code, output.stderr.String())
	}
	for _, line := range []string{
		"mail-indexer's next month needs $4.32. Add compute to keep it reserved.\n",
		"Enclave " + other.String() + "'s next month needs $8.64. Add compute to keep it reserved.\n",
	} {
		if !strings.Contains(output.stdout.String(), line) {
			t.Errorf("status lacks %q:\n%s", line, output.stdout.String())
		}
	}
}

// Status names whom a purchase is open to: this person, this network's owner with their own sign-in where the network's
// log is on its own devices and api tells no device for the owner's, or neither.
func TestUrComputeStatusSaysWhoMayBuy(t *testing.T) {
	for _, c := range []struct {
		mayBuy, ownerSignIn, salesOpen bool
		want                           string
	}{
		{true, false, true, "buy        open to this person: ur compute buy <usd>\n"},
		{false, true, true, "buy        open to this network's owner, who signs in for it: ur compute buy <usd>\n"},
		{false, true, false, "buy        closed: "},
		{false, false, true, "buy        not this person: "},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&sidecar.ComputeBalance{
			State: sidecar.ComputeAccountStateActive, MayBuy: c.mayBuy, OwnerSignIn: c.ownerSignIn, SalesOpen: c.salesOpen,
		}}
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), []string{"ur", "compute", "status"}); code != urExitOk {
			t.Fatalf("status failed %d: %s", code, output.stderr.String())
		}
		if !strings.Contains(output.stdout.String(), c.want) {
			t.Errorf("status with may_buy %t, owner_sign_in %t and sales_open %t lacks %q:\n%s", c.mayBuy, c.ownerSignIn, c.salesOpen, c.want, output.stdout.String())
		}
	}
}
