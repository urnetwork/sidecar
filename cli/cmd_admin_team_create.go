// ur admin team create (DESIGN.md §20.4; owner decision 1430): a personal network becomes a Team in ur alone, but
// for the payment itself, which the payment service's own page takes.
//
//	sign in   the network's owner, on the terminal for this command alone (person_sign_in.go): the server makes a team
//	          for nobody else, never for an admin token
//	read      GET /network/team-billing: what the plan costs, what becomes of a Pro that runs, and why nothing is for sale
//	yes       on /dev/tty, since the network stays a team for good
//	make      POST /network/team-create, whose answer renews the sign-in as the team's first Owner. A team that has no
//	          plan yet, as one whose payment was left off, goes on from here
//	pay       POST /network/team-checkout: the page's link, which ur prints and opens. ur takes no card and no amount
//	wait      GET /network/team-billing each TeamPaidInterval until the plan is on. It ends with TeamPaidWait or Ctrl-C;
//	          the page takes the payment all the same, and the same command goes on with it later
//
// Nothing is sent a second time by itself where its answer was lost: the command run again reads how things stand.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urAdminTeamBillingPath  = "/network/team-billing"
	urAdminTeamCreatePath   = "/network/team-create"
	urAdminTeamCheckoutPath = "/network/team-checkout"
)

// POST /network/team-create's answer.
type urAdminTeamMade struct {
	NetworkName string `json:"network_name"`
	// the sign-in as the team's first Owner, "" where the renewal failed and the one before stands
	ByJwt string `json:"by_jwt"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func runUrAdminTeamCreate(ctx context.Context, cli *urCli, options docopt.Opts) error {
	purchase, err := urAdminTeamPurchaseOf(options)
	if err != nil {
		return err
	}
	person, err := signInUrPerson(ctx, cli, "Sign in as the network's owner to make it a team.")
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	billing := &urAdminTeamBilling{}
	if err := person.send(ctx, http.MethodGet, urAdminTeamBillingPath, nil, billing); err != nil {
		return err
	}
	if len(billing.Subscriptions) != 0 {
		cli.printf("%s is a team already.\n", person.name())
		printUrAdminTeamBilling(cli.stdout, billing)
		return nil
	}
	// what nobody can buy now makes no team either: it could not be undone
	prices := &strings.Builder{}
	if billing.NotForSale != "" || !printUrAdminTeamOffer(prices, billing.Offer, purchase.Term) {
		printUrAdminTeamBilling(cli.stdout, billing)
		return &urExitError{code: urExitFailed, err: errors.New("nothing was changed and nothing was charged")}
	}
	if !billing.Team {
		if 0 < billing.SeatStorageByteCount {
			fmt.Fprintf(prices, "Each seat includes %s of storage with URnetwork. More than that is paid from your credit.\n", urStorageGbText(billing.SeatStorageByteCount))
		}
		printUrAdminTeamPros(prices, billing.Pro)
		cli.printf("%sIts devices, addresses and mail stay with it, and you become the first Owner.\nThe network stays a team for good, even when its plan ends.\n", prices)
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("Make %s a team? You pay on the next page.", person.name()))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := makeUrAdminTeam(ctx, person); err != nil {
			return err
		}
		cli.printf("%s is a team now.\n", person.name())
	}
	checkout := &urAdminTeamCheckout{}
	if err := person.send(ctx, http.MethodPost, urAdminTeamCheckoutPath, purchase, checkout); err != nil {
		return fmt.Errorf("%w. Nothing was charged. To buy the plan, run ur admin team create again", err)
	}
	if err := showUrAdminTeamCheckout(cli, checkout, purchase.Term); err != nil {
		return err
	}
	return awaitUrAdminTeamPaid(ctx, cli, person)
}

// Makes the person's network a team, and goes on as its Owner.
func makeUrAdminTeam(ctx context.Context, person *urPersonSignIn) error {
	made := &urAdminTeamMade{}
	if err := person.send(ctx, http.MethodPost, urAdminTeamCreatePath, map[string]any{}, made); err != nil {
		var refused *urPersonApiError
		if errors.As(err, &refused) {
			return err
		}
		return fmt.Errorf("the answer didn't come, so whether the network is a team now is not known: %w. Run ur admin team create again: it reads that first. Nothing was charged", err)
	}
	if made.Error != nil {
		switch made.Error.Code {
		case urAdminTeamOwnStorage:
			return errors.New("this network's settings and files are kept on your own devices, and a plan needs them with URnetwork. Nothing was changed. Whether they can move there: ur storage migrate")
		case "already_team":
			return errors.New("this network is a team already, or you already made another network a team. A person can do this once")
		}
		return errors.New(sidecar.HarnessSanitizeLine(made.Error.Message))
	}
	if made.ByJwt == "" {
		return nil
	}
	return person.take(made.ByJwt)
}

// Waits until the plan is on, and says what is next.
func awaitUrAdminTeamPaid(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	cli.printf("Waiting for the payment. Ctrl-C ends the wait alone: what you pay on that page counts, and ur admin team shows it.\n")
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.TeamPaidWait)
	defer cancel()
	for {
		select {
		case <-waitCtx.Done():
			return &urExitError{code: urExitFailed, err: errors.New("no payment was seen yet. ur admin team shows the plan once it is paid, and ur admin team create opens the page again")}
		case <-time.After(cli.settings.TeamPaidInterval):
		}
		billing := &urAdminTeamBilling{}
		err := person.send(waitCtx, http.MethodGet, urAdminTeamBillingPath, nil, billing)
		// a read that failed says nothing about the payment. One that the server refuses never will
		var refused *urPersonApiError
		if errors.As(err, &refused) && refused.status/100 == 4 && refused.status != http.StatusTooManyRequests {
			return fmt.Errorf("%w. What you pay on that page counts: ur admin team shows it", err)
		}
		if err != nil || len(billing.Subscriptions) == 0 {
			continue
		}
		cli.printf("Paid. The Team plan is on.\n")
		printUrAdminTeamBilling(cli.stdout, billing)
		cli.printf("To invite somebody: ur admin members invite <email>\n")
		return nil
	}
}
