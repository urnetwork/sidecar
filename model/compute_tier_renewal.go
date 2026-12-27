package model

import (
	operator "github.com/urnetwork/operator-core"
)

// After every earlier step: when the plan that renews next begins, where it was chosen for a renewal that is to come
// (DESIGN-COMPUTE §48.6; controller/compute_tier_renewal.go). NULL for every other row, and for every row written before
// the column. compute-6's row names the auto-renew settings, of which it is one.
func computeMonthlyStartMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_auto_renew_monthly_start",
			Sql: `
				ALTER TABLE compute_auto_renew ADD COLUMN monthly_start_time timestamptz
			`,
		},
	}
}
