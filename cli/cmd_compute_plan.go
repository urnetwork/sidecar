package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// The price list travels through the daemon unchanged. Only columns this
// terminal shows need to be decoded here.
type urComputePriceList struct {
	LocalModel *struct {
		Label     string `json:"label"`
		RemoteUse bool   `json:"remote_use"`
		Devices   []struct {
			DeviceClass   string   `json:"device_class"`
			Variants      []string `json:"variants"`
			ContextWindow int64    `json:"context_window"`
			MemoryGib     int64    `json:"memory_gib"`
		} `json:"devices"`
	} `json:"local_model"`
	CatalogVersion        uint64 `json:"catalog_version"`
	TokenCount            int64  `json:"token_count"`
	StorageGbMonthNanoUsd int64  `json:"storage_gb_month_nano_usd"`
	SearchNanoUsd         int64  `json:"search_nano_usd"`
	Enclaves              []struct {
		ShapeId      string `json:"shape_id"`
		Provider     string `json:"provider"`
		HourNanoUsd  int64  `json:"hour_nano_usd"`
		DayNanoUsd   int64  `json:"day_nano_usd"`
		MonthNanoUsd int64  `json:"month_nano_usd"`
	} `json:"enclaves"`
	Models []struct {
		Model               string `json:"model"`
		Provider            string `json:"provider"`
		ContextWindow       int64  `json:"context_window"`
		MaxOutput           int64  `json:"max_output"`
		BlendedInputNanoUsd int64  `json:"blended_input_nano_usd"`
		InputNanoUsd        int64  `json:"input_nano_usd"`
		CachedNanoUsd       int64  `json:"cached_nano_usd"`
		OutputNanoUsd       int64  `json:"output_nano_usd"`
		CacheUseBasisPoints int64  `json:"cache_use_basis_points"`
		CacheUseMeasured    bool   `json:"cache_use_measured"`
		CommunityBuild      bool   `json:"community_build"`
	} `json:"models"`
}

// Exact decimal credits including prices below a cent.
func urComputeCredits(nano int64) string {
	if nano < 0 {
		return "—"
	}
	value := fmt.Sprintf("%d.%09d", nano/urComputeNanoUsdPerUsd, nano%urComputeNanoUsdPerUsd)
	return strings.TrimSuffix(strings.TrimRight(value, "0"), ".")
}

// Binary units on the context and output columns, never a made-up limit.
func urComputeTokenLimit(tokens int64) string {
	switch {
	case tokens <= 0:
		return "—"
	case tokens >= 1024*1024 && tokens%(1024*1024) == 0:
		return fmt.Sprintf("%dM", tokens/(1024*1024))
	case tokens >= 1024:
		return fmt.Sprintf("%dK", tokens/1024)
	default:
		return fmt.Sprint(tokens)
	}
}

// One catalog version for every price. Show both the blend and its inputs.
func printUrComputePrices(cli *urCli, data json.RawMessage) error {
	list := &urComputePriceList{}
	if err := json.Unmarshal(data, list); err != nil {
		return err
	}
	cli.printf("Catalog %d • prices in credits\n", list.CatalogVersion)
	if local := list.LocalModel; local != nil && len(local.Devices) > 0 {
		first, last := local.Devices[0].ContextWindow, local.Devices[0].ContextWindow
		devices := []string{}
		for _, device := range local.Devices {
			first = min(first, device.ContextWindow)
			last = max(last, device.ContextWindow)
			devices = append(devices, strings.Join(device.Variants, " or ")+" on "+device.DeviceClass+"s")
		}
		window := urComputeTokenLimit(first)
		if last != first {
			window += "–" + urComputeTokenLimit(last)
		}
		cli.printf("%s  Local · free  Context %s  Max output —\n", local.Label, window)
		cli.printf("  %s\n", strings.Join(devices, " · "))
		if local.RemoteUse {
			cli.printf("  Use it from your other devices too, while it's connected to your network.\n")
		}
	}
	cli.printf("Private models per %d tokens\n", list.TokenCount)
	cli.printf("%-38s %10s %12s %14s %11s %11s %11s  %s\n", "Model", "Context", "Max output", "Input (blend)", "Output", "Input", "Cached", "Cache use")
	for _, model := range list.Models {
		source := "projected"
		if model.CacheUseMeasured {
			source = "measured"
		}
		label := model.Provider + "/" + model.Model
		if model.CommunityBuild {
			label += " (community build)"
		}
		cli.printf("%-38s %10s %12s %14s %11s %11s %11s  %d.%02d%% %s\n", label,
			urComputeTokenLimit(model.ContextWindow), urComputeTokenLimit(model.MaxOutput),
			urComputeCredits(model.BlendedInputNanoUsd), urComputeCredits(model.OutputNanoUsd), urComputeCredits(model.InputNanoUsd), urComputeCredits(model.CachedNanoUsd),
			model.CacheUseBasisPoints/100, model.CacheUseBasisPoints%100, source)
	}
	for _, shape := range list.Enclaves {
		cli.printf("%s (%s)  %s per hour, %s a day, about %s a month\n", shape.ShapeId, shape.Provider, urComputeCredits(shape.HourNanoUsd), urComputeCredits(shape.DayNanoUsd), urComputeCredits(shape.MonthNanoUsd))
	}
	if list.SearchNanoUsd > 0 {
		cli.printf("Web search  %s each\n", urComputeCredits(list.SearchNanoUsd))
	}
	cli.printf("Hosted storage  %s per GB a month\n", urComputeCredits(list.StorageGbMonthNanoUsd))
	return nil
}

// Show all plans in the response's order or subscribe on the current market.
func runUrComputePlan(ctx context.Context, cli *urCli, options docopt.Opts) error {
	word := urOptionString(options, "<tier>")
	tier, ok := sidecar.ParseComputeTier(word)
	if word != "" && !ok {
		return errors.New("choose mini, pro or ultra")
	}
	network := urOptionString(options, "--network")
	plans := &sidecar.ComputeTiers{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTiers, &sidecar.DaemonComputeParams{Network: network}, false, plans); err != nil {
		return err
	}
	if tier, asked, err := urComputePlanAtRenewal(options, plans, tier); err != nil {
		return err
	} else if asked {
		return runUrComputePlanAtRenewal(ctx, cli, network, plans, tier)
	}
	if word != "" {
		if line := plans.Period.StoreChangeLine(); line != "" {
			cli.printf("%s.\n", line)
			return nil
		}
		signedIn := !plans.MayBuy && plans.BuysSignedIn
		var signInNetworkId *sidecar.Id
		if !plans.MayBuy && !signedIn {
			var err error
			if signInNetworkId, err = urComputeSignInNetwork(ctx, cli, options, &urComputeRefusalError{code: "may_not_buy"}); err != nil {
				return err
			}
			// api asks who buys at the owner's own sign-in
			plans.MayBuy = true
		}
		if !plans.SalesOpen {
			if plans.NotForSale == sidecar.ComputeRefusalOwnStorage {
				return &urComputeRefusalError{code: plans.NotForSale}
			}
			return &urComputeRefusalError{code: sidecar.ComputeRefusalPlansClosed}
		}
		sale := &urComputeSale{network: network, plans: plans, args: &sidecar.ComputeCheckoutArgs{Tier: tier}}
		if signedIn {
			if may, err := sale.mayOpen(ctx, cli); !may {
				return err
			}
			return runUrComputeSaleAsPerson(ctx, cli, sale, func(person *urComputePerson) error {
				if err := person.plans.PlanRefusal(); err != nil {
					return urComputePersonRefusal(err)
				}
				return urComputeSubscribe(ctx, cli, sale, person.plans.Review(tier), person.checkout)
			})
		}
		review := plans.Review(tier)
		if review == nil {
			return errUrComputeNoReview
		}
		if may, err := sale.mayOpen(ctx, cli); !may {
			return err
		}
		if signInNetworkId != nil {
			return urComputeSubscribe(ctx, cli, sale, review, sale.signedInCheckout(options, *signInNetworkId))
		}
		return urComputeSubscribe(ctx, cli, sale, review, sale.deviceCheckout)
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, plans)
	}
	current := plans.NetworkPlan
	if plans.Period != nil {
		current = plans.Period.Tier
	}
	for _, plan := range plans.Plans {
		marker := " "
		if plan.Plan == current {
			marker = "*"
		}
		price := urComputePlanPrice(plan)
		description := "Local models and local islands"
		switch plan.Plan {
		case "network_pro":
			description = "Pro network features and local islands"
		case "team":
			description = urComputeTeamDescription(plan)
		default:
			if plan.Tier != "" {
				description = fmt.Sprintf("Includes Pro, a mail enclave and %d compute credits a month", plan.ComputeCredits)
			}
		}
		if 0 < plan.StorageByteCount {
			description += fmt.Sprintf(", %s of storage with URnetwork", urStorageGbText(plan.StorageByteCount))
			if plan.Plan == "team" {
				description += " for each seat"
			}
		}
		if plan.Tier != "" && plan.Plan != current && !plans.SalesOpen && plans.NotForSale == "" {
			description += ". " + urComputeRefusalFix(sidecar.ComputeRefusalPlansClosed)
		}
		cli.printf("%s %-16s %-30s %s\n", marker, plan.Name, price, description)
	}
	if plans.Period != nil {
		cli.printf("Current period ends %s (%s)\n", time.UnixMilli(plans.Period.EndMs).UTC().Format("Jan 2, 2006"), plans.Period.Market)
		if line := plans.Period.NextLine(); line != "" {
			cli.printf("%s\n", line)
			if plans.Period.Market == "stripe" {
				cli.printf("Take that back: ur compute plan --keep\n")
			}
		}
		if plans.Period.Market == "stripe" {
			cli.printf("Its invoices, its card and its end: ur compute billing\n")
		}
	}
	if prices, _ := options["--prices"].(bool); prices {
		return printUrComputePrices(cli, plans.PriceList)
	}
	return nil
}

var errUrComputeNoReview = errors.New("the current tier price or network is unavailable")

// Asks the person about the plan as it is, and takes it.
func urComputeSubscribe(ctx context.Context, cli *urCli, sale *urComputeSale, review *sidecar.ComputeTierReview, ask urComputeCheckoutAsk) error {
	if review == nil {
		return errUrComputeNoReview
	}
	charge := "A prorated invoice may be charged immediately."
	if line := review.RenewalLine(); line != "" {
		charge = line + "; nothing is charged today."
	} else if line := review.RenewsAgainLine(); line != "" {
		charge += " " + line + "."
	}
	prompt := fmt.Sprintf("Subscribe network %s to %s at $%s a month? %s", review.NetworkId.String(), review.Tier.Name(), urComputeCredits(review.MonthNanoUsd), charge)
	confirmed, err := confirmOnTty(cli, prompt)
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("subscription change declined")
	}
	return urComputeCheckout(ctx, cli, sale, review, ask)
}

// The plan's price. A paid plan the server gave no price for says so.
func urComputePlanPrice(plan *sidecar.ComputePlan) string {
	if plan.Free() {
		return "Free"
	}
	price := ""
	if 0 < plan.MonthNanoUsd {
		price = sidecar.ComputeMoneyText(plan.MonthNanoUsd) + " a month"
	}
	if 0 < plan.YearNanoUsd {
		if price != "" {
			price += " or "
		}
		price += sidecar.ComputeMoneyText(plan.YearNanoUsd) + " a year"
	}
	if price == "" {
		return "Price not available"
	}
	return price
}

// What a Team has, with the seats its price covers where the server says them.
func urComputeTeamDescription(plan *sidecar.ComputePlan) string {
	description := "Roles and a shared balance"
	if 0 < plan.IncludedSeats {
		description = fmt.Sprintf("%d seats, roles and a shared balance", plan.IncludedSeats)
	}
	switch month, year := sidecar.ComputeMoneyText(plan.SeatMonthNanoUsd), sidecar.ComputeMoneyText(plan.SeatYearNanoUsd); {
	case 0 < plan.SeatMonthNanoUsd && 0 < plan.SeatYearNanoUsd:
		description += fmt.Sprintf(", %s a month or %s a year for each further seat", month, year)
	case 0 < plan.SeatMonthNanoUsd:
		description += fmt.Sprintf(", %s a month for each further seat", month)
	case 0 < plan.SeatYearNanoUsd:
		description += fmt.Sprintf(", %s a year for each further seat", year)
	}
	return description
}

// The command cannot change a payment mandate.
func runUrComputePaygo(ctx context.Context, cli *urCli, options docopt.Opts) error {
	row := &sidecar.ComputePaygo{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputePaygo, &sidecar.DaemonComputeParams{Network: urOptionString(options, "--network")}, false, row); err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, row)
	}
	cli.printf("Pay as you go  %s\n", row.State)
	if row.BlockNanoUsd > 0 {
		cli.printf("This month  %d blocks of %s, %s of %s\n", row.PeriodBlocksNanoUsd/row.BlockNanoUsd, sidecar.ComputeMoneyText(row.BlockNanoUsd), sidecar.ComputeMoneyText(row.PeriodBlocksNanoUsd), sidecar.ComputeMoneyText(row.CapNanoUsd))
	}
	if row.SetupRefused != "" {
		cli.printf("%s.\n", urComputePaygoRefusedText(row.SetupRefused))
	}
	cli.printf("Manage on the web  %s\n", urComputeCommandSettings.PaygoUrl)
	cli.printf("Or here: ur compute paygo on, ur compute paygo off\n")
	return nil
}

// Asks for an invoice, as urComputeCheckoutAsk does for a checkout.
type urComputeInvoiceAsk func(ctx context.Context, cli *urCli) (*sidecar.ComputeInvoice, error)

func (self *urComputeSale) deviceInvoice(ctx context.Context, cli *urCli) (*sidecar.ComputeInvoice, error) {
	usd, asset := self.args.Credits, self.asset
	quantity, err := sidecar.ComputeInvoiceQuantity(sidecar.DefaultComputeClientSettings(), usd, asset)
	if err != nil {
		return nil, err
	}
	args := &sidecar.DaemonComputeInvoiceParams{Network: self.network, Usd: usd, Asset: asset}
	var body json.RawMessage
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodComputeInvoice, args, false, &body); err != nil {
		return nil, err
	}
	return sidecar.ReadComputeInvoice(body, asset, quantity)
}

// The sale's invoice where api takes the owner's own sign-in for this one command (cmd_compute_sign_in.go).
func (self *urComputeSale) signedInInvoice(options docopt.Opts, networkId sidecar.Id) urComputeInvoiceAsk {
	return func(ctx context.Context, cli *urCli) (*sidecar.ComputeInvoice, error) {
		quantity, err := sidecar.ComputeInvoiceQuantity(sidecar.DefaultComputeClientSettings(), self.args.Credits, self.asset)
		if err != nil {
			return nil, err
		}
		command, err := sidecar.ComputeInvoiceCommand(networkId, self.asset, quantity)
		if err != nil {
			return nil, err
		}
		body, err := urComputeActSignedIn(ctx, cli, options, networkId, command, nil)
		if err != nil {
			return nil, err
		}
		return sidecar.ReadComputeInvoice(body, self.asset, quantity)
	}
}

// A crypto invoice shows only how and when to pay. The wallet remains
// under the person's control.
func urComputeBuyInvoice(ctx context.Context, cli *urCli, sale *urComputeSale, ask urComputeInvoiceAsk) error {
	usd := sale.args.Credits
	row, err := ask(ctx, cli)
	if err != nil {
		var refused *sidecar.SidecarApiError
		if errors.As(err, &refused) && refused.Code != "" {
			return &urComputeRefusalError{code: refused.Code, retryAfterMs: refused.RetryAfterMs}
		}
		return err
	}
	// kept before it shows, as a card's page is
	kept := sale.opened(cli, &urComputePage{Invoice: row, Expires: row.ExpiresAt})
	showUrComputeInvoice(cli, usd, row)
	if kept != nil {
		cli.printf("ur couldn't keep a note of this address. Before you buy again, make sure you haven't paid to it: %s\n", kept)
	}
	return nil
}

func showUrComputeInvoice(cli *urCli, usd int64, row *sidecar.ComputeInvoice) {
	cli.printf("%d compute credits\n", usd)
	cli.printf("Send %s %s on %s to %s\n", row.Amount, row.Asset, row.Network, row.Address)
	if row.Memo != "" {
		cli.printf("Memo  %s\n", row.Memo)
	}
	if row.NetworkWarning != "" {
		cli.printf("%s\n", row.NetworkWarning)
	}
	cli.printf("Expires %s\n", row.ExpiresAt.UTC().Format(time.RFC3339))
	if row.Uri != "" {
		cli.printf("%s\n", row.Uri)
	}
}

// A two-decimal estimate in dollars, keeping the full price for the admission test.
func urComputeEstimateUsd(nano int64) string {
	const cent = urComputeNanoUsdPerUsd / 100
	cents := nano / cent
	if nano%cent >= cent/2 {
		cents++
	}
	return fmt.Sprintf("$%d.%02d", cents/100, cents%100)
}

// One check before an aggregate copy to a hosted store. A move to an
// island never uses this path and remains available after suspension.
func urComputeStorageCheck(ctx context.Context, cli *urCli, network string, addedBytes int64) error {
	price := sidecar.DefaultComputeStoragePrice()
	estimate := price.Estimate(addedBytes)
	if estimate == nil {
		return nil
	}
	gb := addedBytes / price.GbByteCount
	if addedBytes%price.GbByteCount >= price.GbByteCount/2 {
		gb++
	}
	cli.printf("This adds about %d GB: %s set aside for retention, and %s a month to store\n",
		gb, urComputeEstimateUsd(estimate.RetentionNanoUsd), urComputeEstimateUsd(estimate.MonthNanoUsd))
	balance := &sidecar.ComputeBalance{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBalance, &sidecar.DaemonComputeParams{Network: network}, false, balance); err != nil {
		return err
	}
	if err := balance.CheckStorage(estimate); err != nil {
		// Failure to relay a prompt cannot authorize a refused write.
		_ = callUrCompute(ctx, cli, sidecar.DaemonMethodComputeNeeded, &sidecar.DaemonComputeNeededParams{Network: network, Action: sidecar.ComputeActionStorage}, false, &struct{}{})
		return err
	}
	return nil
}
