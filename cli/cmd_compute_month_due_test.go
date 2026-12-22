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
