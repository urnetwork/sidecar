// compute_credit_expiry's work (DESIGN-SECOND-PASS.md §48.7, D-TIER-39, CO-140; tier-credit-expiry): taskworker's job,
// daily at the settings' CreditExpiryInterval, beside compute_promo_lapse. A run reads the process's global Env (owner
// decision 594) and passes it to sidecar/controller's ComputeExpireCredits, which does nothing until the settings or
// the host (ComputeCreditTermsOf) carry the new terms' effective time, and then owes the 30- and 7-day notices and
// lapses each free balance past its date, reserves kept, never as a charge. A network that failed waits for the next
// run, which lists it again.

package work

import (
	"context"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// One run of compute_credit_expiry, on the process's Env.
func ComputeCreditExpiryTask(ctx context.Context, settings *model.ComputeLedgerSettings) error {
	_, err := controller.ComputeExpireCredits(operator.GlobalEnv(), ctx, controller.ComputeCreditTermsOf(settings))
	return err
}
