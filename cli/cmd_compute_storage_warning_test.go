// The status display gives the operator a choice. Neither option runs
// until the operator invokes a separate command.

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon's deadline and sales flag select the two available remedies.
func TestUrComputeStorageWarning(t *testing.T) {
	now := time.Date(2027, time.January, 16, 8, 30, 0, 0, time.UTC)
	original := urComputeNow
	urComputeNow = func() time.Time { return now }
	t.Cleanup(func() { urComputeNow = original })
	for _, test := range []struct {
		state  sidecar.ComputeAccountState
		sales  bool
		mayBuy bool
		delay  time.Duration
		warn   bool
	}{
		{state: sidecar.ComputeAccountStateSuspended, sales: true, mayBuy: true, delay: 24 * time.Hour, warn: true},
		{state: sidecar.ComputeAccountStateSuspended, mayBuy: true, delay: time.Minute, warn: true},
		{state: sidecar.ComputeAccountStateSuspended, sales: true, mayBuy: true},
		{state: sidecar.ComputeAccountStateSuspended, sales: true, delay: time.Hour},
		{state: sidecar.ComputeAccountStateActive, sales: true, mayBuy: true, delay: time.Hour},
	} {
		deadline := now.Add(test.delay)
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&sidecar.ComputeBalance{
			State: test.state, MayBuy: test.mayBuy, SalesOpen: test.sales, StorageDeleteTime: &deadline,
		}}
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), []string{"ur", "compute", "status"}); code != urExitOk {
			t.Fatalf("status failed %d: %s", code, output.stderr.String())
		}
		shown := output.stdout.String()
		if strings.Contains(shown, deadline.Format(time.RFC3339)) != test.warn || strings.Contains(shown, "ur storage migrate") != test.warn ||
			strings.Contains(shown, "Add credits") != (test.warn && test.sales) {
			t.Fatalf("%+v: status %s", test, shown)
		}
		methods, confirmed, _ := stand.recorded()
		if !slices.Equal(methods, []string{sidecar.DaemonMethodComputeBalance}) || !slices.Equal(confirmed, []bool{false}) || len(output.opened) != 0 {
			t.Fatalf("unexpected side effects %v %v %v", methods, confirmed, output.opened)
		}
	}
}
