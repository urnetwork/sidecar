// What a card pays for compute by itself, managed from the terminal (COMPUTE §48.7, §48.9), as ur.io's compute page does it:
//
//	ur compute paygo on [--below=<usd>] [--bill-at=<usd>] [--cap=<usd>]
//	                       credit that is added by itself: the limits, a yes, then the card company's page, and ur says
//	                       what the server says of it. With no limit named, the ones that stand
//	ur compute paygo off   ends it at once. What was added is still billed
//	ur compute billing     the card company's page of the network's invoices, card and plans, where a compute plan ends
//
// Each is done with the person's own sign-in for this one command alone, as ur pro is. ur takes no card.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urComputePaygoPath  = "/compute/paygo"
	urComputePortalPath = "/stripe/customer-portal"

	urComputePaygoOn        = "on"
	urComputePaygoOff       = "off"
	urComputePaygoSuspended = "suspended"
)

// GET /compute/paygo's answer to a person: the meter, and what this person may do with it.
type urComputePaygoMeter struct {
	sidecar.ComputePaygo
	MayManage             bool   `json:"may_manage"`
	SalesOpen             bool   `json:"sales_open"`
	FirstBillAtMaxNanoUsd int64  `json:"first_bill_at_max_nano_usd"`
	ThresholdMaxNanoUsd   int64  `json:"threshold_max_nano_usd"`
	CheckoutUrl           string `json:"checkout_url"`
}

func (self *urComputePaygoMeter) sameLimits(other *urComputePaygoMeter) bool {
	return self.ThresholdNanoUsd == other.ThresholdNanoUsd && self.BillAtNanoUsd == other.BillAtNanoUsd && self.CapNanoUsd == other.CapNanoUsd
}

// Why the server would refuse these limits, by its own rules; nil when it takes them.
func (self *urComputePaygoMeter) check() error {
	block := self.BlockNanoUsd
	switch {
	case block <= 0:
		return errors.New("the server's answer names no amount to add, so nothing was set up. Try again later")
	case self.ThresholdNanoUsd <= 0 || 0 < self.ThresholdMaxNanoUsd && self.ThresholdMaxNanoUsd < self.ThresholdNanoUsd:
		return fmt.Errorf("--below is more than $0 and at most %s", sidecar.ComputeMoneyText(self.ThresholdMaxNanoUsd))
	case self.BillAtNanoUsd < block || self.BillAtNanoUsd%block != 0:
		return fmt.Errorf("--bill-at is a multiple of %s", sidecar.ComputeMoneyText(block))
	case self.CapNanoUsd < block || self.CapNanoUsd%block != 0:
		return fmt.Errorf("--cap is a multiple of %s", sidecar.ComputeMoneyText(block))
	case self.CapNanoUsd < self.PeriodBlocksNanoUsd:
		return fmt.Errorf("--cap must cover the %s already added this month", sidecar.ComputeMoneyText(self.PeriodBlocksNanoUsd))
	case !self.FirstPaid && self.FirstBillAtMaxNanoUsd < self.BillAtNanoUsd:
		return fmt.Errorf("until the first invoice is paid, --bill-at is at most %s", sidecar.ComputeMoneyText(self.FirstBillAtMaxNanoUsd))
	}
	return nil
}

func init() {
	for _, subcommand := range []*urComputeSubcommand{
		{words: []string{"paygo", "on"}, usage: "  ur compute paygo on [--below=<usd>] [--bill-at=<usd>] [--cap=<usd>] [--network=<net>]", run: runUrComputePaygoOn},
		{words: []string{"paygo", "off"}, usage: "  ur compute paygo off [--network=<net>]", run: runUrComputePaygoOff},
		{words: []string{"billing"}, usage: "  ur compute billing [--network=<net>]", run: runUrComputeBilling},
	} {
		registerUrComputeSubcommand(subcommand)
	}
}

func readUrComputePaygo(ctx context.Context, person *urPersonSignIn) (*urComputePaygoMeter, error) {
	meter := &urComputePaygoMeter{}
	if err := person.send(ctx, http.MethodGet, urComputePaygoPath, nil, meter); err != nil {
		return nil, err
	}
	switch meter.State {
	case urComputePaygoOn, urComputePaygoOff, urComputePaygoSuspended:
		return meter, nil
	}
	return nil, errors.New("the server didn't say whether credit is added by itself")
}

// A server that takes the change from ur.io's page alone refuses the sign-in itself, though this person may make the
// change: they hear where. Any other error stays as it is.
func urComputePaygoRefusal(err error) error {
	var refused *urPersonApiError
	if errors.As(err, &refused) && refused.status == http.StatusForbidden && refused.code == "credential_refused" {
		return fmt.Errorf("automatic credit is turned on and off on ur.io's page, signed in as the Owner or a Billing admin: %s", urComputeCommandSettings.PaygoUrl)
	}
	return err
}

// The meter, for someone who may change it.
func manageUrComputePaygo(ctx context.Context, person *urPersonSignIn) (*urComputePaygoMeter, error) {
	meter, err := readUrComputePaygo(ctx, person)
	if err == nil && !meter.MayManage {
		return nil, errors.New("only the Owner or a Billing admin can change these settings. Nothing changed")
	}
	return meter, err
}

func runUrComputePaygoOn(ctx context.Context, cli *urCli, options docopt.Opts) error {
	limits := map[string]int64{}
	for _, name := range []string{"--below", "--bill-at", "--cap"} {
		text := urOptionString(options, name)
		if text == "" {
			continue
		}
		nanoUsd, err := parseUrComputeUsd(text)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		limits[name] = nanoUsd
	}
	return runUrAsPerson(ctx, cli, "Setting up automatic credit", urOptionString(options, "--network"), func(person *urPersonSignIn) error {
		meter, err := manageUrComputePaygo(ctx, person)
		if err != nil {
			return err
		}
		switch {
		case meter.State == urComputePaygoSuspended:
			return errors.New("an unpaid invoice has paused automatic credit. ur compute billing opens the page to pay it. Nothing changed")
		case !meter.SalesOpen:
			return errors.New("new automatic credits are unavailable. Nothing changed")
		}
		next := *meter
		for name, limit := range map[string]*int64{"--below": &next.ThresholdNanoUsd, "--bill-at": &next.BillAtNanoUsd, "--cap": &next.CapNanoUsd} {
			if nanoUsd, ok := limits[name]; ok {
				*limit = nanoUsd
			}
		}
		if err := next.check(); err != nil {
			return err
		}
		if meter.State == urComputePaygoOn && next.sameLimits(meter) {
			printUrComputePaygoLimits(cli, meter)
			return nil
		}
		usd := sidecar.ComputeMoneyText
		confirmed, err := person.confirm(cli, "Open the card company's page to set this up?",
			fmt.Sprintf("When the balance falls below %s, %s in compute credit is added by itself, at most %s a month.", usd(next.ThresholdNanoUsd), usd(next.BlockNanoUsd), usd(next.CapNanoUsd)),
			fmt.Sprintf("Your card is billed for it when %s has come together, and at the month's end.", usd(next.BillAtNanoUsd)),
			fmt.Sprintf("It's for %s, and it counts once you finish on that page.", person.name()))
		if err != nil || !confirmed {
			return err
		}
		answer := &urComputePaygoMeter{}
		if err := person.send(ctx, http.MethodPost, urComputePaygoPath, map[string]any{
			"on": true, "threshold_nano_usd": next.ThresholdNanoUsd, "bill_at_nano_usd": next.BillAtNanoUsd, "cap_nano_usd": next.CapNanoUsd,
		}, answer); err != nil {
			return fmt.Errorf("no page opened, and nothing changed: %w", urComputePaygoRefusal(err))
		}
		if !isUrBillingPage(answer.CheckoutUrl) {
			return errors.New("the server gave no page to set it up on, and nothing changed. Try again later")
		}
		showUrComputePage(cli, &urComputePage{Url: answer.CheckoutUrl})
		cli.printf("Waiting for you to finish there. You can stop with Ctrl-C: what you do on that page still counts.\n")
		return awaitUrComputePaygo(ctx, cli, person, &next)
	})
}

// Asks the server until it has the limits that were set up. A read that fails is asked again.
func awaitUrComputePaygo(ctx context.Context, cli *urCli, person *urPersonSignIn, next *urComputePaygoMeter) error {
	settings := urProCommandSettings
	for waited, count := time.Duration(0), 0; waited < settings.ReportWaitTimeout; count += 1 {
		interval := settings.ReportQuickInterval
		if settings.ReportQuickCount <= count {
			interval = settings.ReportSlowInterval
		}
		if urComputeWait(ctx, interval) != nil {
			break
		}
		waited += max(interval, time.Millisecond)
		meter, err := readUrComputePaygo(ctx, person)
		switch {
		case err != nil:
		case meter.State == urComputePaygoOn && meter.sameLimits(next):
			printUrComputePaygoLimits(cli, meter)
			return nil
		case meter.SetupRefused != "":
			return errors.New(urComputePaygoRefusedText(meter.SetupRefused))
		}
	}
	return errors.New("it isn't set up yet. You can still finish on that page: it counts without ur, and ur compute paygo shows it")
}

// Why the last setup finished on the card company's page isn't used (sidecar.ComputePaygo.SetupRefused).
func urComputePaygoRefusedText(reason string) string {
	const unused = "The setup finished last on the card company's page isn't used"
	switch reason {
	case "changed":
		return unused + ": the settings or the plan changed after that page was opened. See how it stands with ur compute paygo, then set it up again"
	case "card":
		return unused + ": its card can't be billed. Set it up again with another card"
	}
	return unused + ". See how it stands with ur compute paygo, then set it up again"
}

func printUrComputePaygoLimits(cli *urCli, meter *urComputePaygoMeter) {
	usd := sidecar.ComputeMoneyText
	cli.printf("Automatic credit is on: %s when the balance falls below %s, at most %s a month, billed at %s and at the month's end.\n",
		usd(meter.BlockNanoUsd), usd(meter.ThresholdNanoUsd), usd(meter.CapNanoUsd), usd(meter.BillAtNanoUsd))
}

func runUrComputePaygoOff(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return runUrAsPerson(ctx, cli, "Turning off automatic credit", urOptionString(options, "--network"), func(person *urPersonSignIn) error {
		meter, err := manageUrComputePaygo(ctx, person)
		if err != nil {
			return err
		}
		if meter.State == urComputePaygoOff {
			cli.printf("Automatic credit is off already.\n")
			return nil
		}
		confirmed, err := person.confirm(cli, "Turn off automatic credit?", fmt.Sprintf("Turning this off stops new credits in %s. You still pay for credits already added.", person.name()))
		if err != nil || !confirmed {
			return err
		}
		answer := &urComputePaygoMeter{}
		if err := person.send(ctx, http.MethodPost, urComputePaygoPath, map[string]any{"on": false}, answer); err != nil {
			return urComputePaygoRefusal(err)
		}
		if answer.State != urComputePaygoOff || answer.CheckoutUrl != "" {
			return errors.New("the server didn't say that automatic credit is off. ur compute paygo shows how it stands")
		}
		cli.printf("Automatic credit is off. Nothing more is added, and what was added is still billed.\n")
		return nil
	})
}

func runUrComputeBilling(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return runUrAsPerson(ctx, cli, "Opening your billing page", urOptionString(options, "--network"), func(person *urPersonSignIn) error {
		answer := &struct {
			Url   string `json:"url"`
			Error *struct {
				Code string `json:"code"`
			} `json:"error"`
		}{}
		if err := person.send(ctx, http.MethodPost, urComputePortalPath, map[string]any{}, answer); err != nil {
			return urProRoleRefusal(err)
		}
		switch {
		case answer.Error != nil && answer.Error.Code == "no_customer":
			return fmt.Errorf("no card has paid for anything in %s, so there is no billing page", person.name())
		case answer.Error != nil || !isUrBillingPage(answer.Url):
			return errors.New("that page didn't open. Try again")
		}
		cli.printf("The card company's page for %s: your invoices, your card and the plans it pays, which you can end there. The link is yours alone and soon expires.\n", person.name())
		cli.printf("page       %s\n", answer.Url)
		if err := urComputeOpenBrowser(answer.Url); err != nil {
			cli.printf("No browser opened here. Open the address above in one.\n")
		}
		return nil
	})
}

// Whether text is a page a person can be sent to with their money.
func isUrBillingPage(text string) bool {
	page, err := url.Parse(text)
	return err == nil && page.Scheme == "https" && page.Hostname() != "" && page.User == nil
}
