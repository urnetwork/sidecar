// ur compute plan <tier> --at-renewal and ur compute plan --keep: another monthly plan from the next renewal, and taking
// that back (DESIGN-COMPUTE §48.6, the core's compute_tier_renewal.go). Nothing is charged by either. A smaller plan
// always goes this way, since the month that was paid for runs to its end; a larger one starts at once without
// --at-renewal, and its difference is charged then.

package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// The change from the next renewal that options ask for: the plan, and whether there is one. A plan that nothing renews
// by card has none: a store changes its own, and without a plan the first one is bought.
func urComputePlanAtRenewal(options docopt.Opts, plans *sidecar.ComputeTiers, tier sidecar.ComputeTier) (sidecar.ComputeTier, bool, error) {
	keep, _ := options["--keep"].(bool)
	atRenewal, _ := options["--at-renewal"].(bool)
	period := plans.Period
	if !keep && !atRenewal && (period == nil || tier == 0) {
		return 0, false, nil
	}
	if period == nil || period.State == "ended" {
		return 0, false, errors.New("this network has no compute plan to change. Start one: ur compute plan <tier>")
	}
	current, ok := sidecar.ParseComputeTier(period.Tier)
	if !ok {
		return 0, false, errUrComputeNoReview
	}
	if keep {
		tier = current
	}
	if !keep && !atRenewal && current <= tier {
		return 0, false, nil
	}
	return tier, true, nil
}

func runUrComputePlanAtRenewal(ctx context.Context, cli *urCli, network string, plans *sidecar.ComputeTiers, tier sidecar.ComputeTier) error {
	switch plans.Period.Market {
	case "app_store":
		cli.printf("The App Store bills this plan: choose another one in your Apple subscriptions. Nothing changed.\n")
		return nil
	case "google_play":
		cli.printf("Google Play bills this plan: change it in the URnetwork app from Google Play. Nothing changed.\n")
		return nil
	}
	if tier.String() == plans.Period.RenewsTier() {
		cli.printf("%s renews on %s already. Nothing changed.\n", tier.Name(), urComputeDay(plans.Period.RenewTime()))
		return nil
	}
	sale := &urComputeSale{network: network, plans: plans, args: &sidecar.ComputeCheckoutArgs{Tier: tier}}
	if !plans.MayBuy && plans.BuysSignedIn {
		return runUrComputeSaleAsPerson(ctx, cli, sale, func(person *urComputePerson) error {
			if err := person.plans.RenewalRefusal(tier); err != nil {
				return urComputePersonRefusal(err)
			}
			return urComputeChangeAtRenewal(ctx, cli, sale, person.plans.ReviewAtRenewal(tier), person.checkout)
		})
	}
	if err := plans.RenewalRefusal(tier); err != nil {
		return urComputePersonRefusal(err)
	}
	return urComputeChangeAtRenewal(ctx, cli, sale, plans.ReviewAtRenewal(tier), sale.deviceCheckout)
}

// Asks the person about the change as it is, and makes it.
func urComputeChangeAtRenewal(ctx context.Context, cli *urCli, sale *urComputeSale, review *sidecar.ComputeTierReview, ask urComputeCheckoutAsk) error {
	if review == nil {
		return errUrComputeNoReview
	}
	sale.args = review.CheckoutArgs()
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Network %s: %s Change it?", review.NetworkId.String(), review.AtRenewalLine()))
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("not confirmed: nothing changed")
	}
	checkout, err := ask(ctx, cli, review)
	var refused *urComputeRefusalError
	switch {
	case errors.As(err, &refused):
		return err
	case err != nil:
		// the answer may have got lost
		return fmt.Errorf("%w. This change charges nothing. See whether it was made: ur compute plan", err)
	}
	cli.printf("%s\n", review.AtRenewalDoneLine(time.UnixMilli(checkout.StartMs)))
	return nil
}

func urComputeDay(at time.Time) string {
	return at.UTC().Format("Jan 2, 2006")
}
