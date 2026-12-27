// Buying compute credit or a compute plan where the network keeps its own storage (DESIGN-COMPUTE §14.3, D-CACL-9). The
// server can't tell there whose device asks, so no device buys: ur asks the person to sign in for this one purchase, as
// ur compute paygo and ur pro do, and ends the sign-in when the page is open. The daemon never sees it, and a command
// that an agent's program runs is refused before anything is asked (signInUrPerson).
//
// The same holds there for the network's charges, statement and spending, and for a refund. The server shows them to a
// device that the owner's own sign-in added, as the apps' are; ur's computer was added with a key, which may be a
// server's or an agent's.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar"
)

const urComputeSignInWhy = "This network's files are kept on your own devices, so the server can't tell whose device this is. Sign in to buy: only you can, never an agent."

const (
	urComputeReadSignInWhy   = "This network's files are kept on your own devices, so the server can't tell whose device this is. Sign in to see its credits and spending."
	urComputeRefundSignInWhy = "This network's files are kept on your own devices, so the server can't tell whose device this is. Sign in to get the credit back: only you can, never an agent."
)

// Asks again, as the person, what the server refused this computer with one of codes, where the network keeps its own
// storage. refused stands for every other refusal, for an agent's program and without a terminal.
func runUrComputeRefusedAsPerson(ctx context.Context, cli *urCli, refused error, codes []string, network string, why string, run func(client *sidecar.ComputePersonClient) error) error {
	var refusal *urComputeRefusalError
	if !errors.As(refused, &refusal) || !slices.Contains(codes, refusal.code) {
		return refused
	}
	plans := &sidecar.ComputeTiers{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTiers, &sidecar.DaemonComputeParams{Network: network}, false, plans); err != nil || !plans.BuysSignedIn || plans.NetworkId == nil {
		return refused
	}
	networkId := *plans.NetworkId
	err := runUrAsPerson(ctx, cli, why, networkId.String(), func(person *urPersonSignIn) error {
		if person.networkId != networkId {
			return errors.New("that sign-in is to another network than this device's")
		}
		return urComputePersonRefusal(run(sidecar.NewComputePersonClient(networkId, nil, person.computeSend)))
	})
	if errors.Is(err, errUrPersonHarness) || errors.Is(err, errUrNoTty) {
		return refused
	}
	return err
}

// callUrCompute for the network's own money: read answers instead of the daemon where the person has to sign in for it.
func readUrComputeMoney[View any](ctx context.Context, cli *urCli, method string, params any, network string, read func(client *sidecar.ComputePersonClient) (*View, error)) (*View, error) {
	view := new(View)
	err := callUrCompute(ctx, cli, method, params, false, view)
	if err == nil {
		return view, nil
	}
	err = runUrComputeRefusedAsPerson(ctx, cli, err, []string{"consented_device_required", "may_not_see"}, network, urComputeReadSignInWhy, func(client *sidecar.ComputePersonClient) error {
		var readErr error
		view, readErr = read(client)
		return readErr
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// The person who buys, signed in to the network of the sale.
type urComputePerson struct {
	sale   *urComputeSale
	client *sidecar.ComputePersonClient
	// as this person sees them
	plans *sidecar.ComputeTiers
}

// Signs the person in to the sale's own network for run, and out again.
func runUrComputeSaleAsPerson(ctx context.Context, cli *urCli, sale *urComputeSale, run func(person *urComputePerson) error) error {
	if sale.plans.NetworkId == nil {
		return errors.New("the daemon didn't say which network this is, so nothing was bought")
	}
	networkId := *sale.plans.NetworkId
	return runUrAsPerson(ctx, cli, urComputeSignInWhy, networkId.String(), func(person *urPersonSignIn) error {
		if person.networkId != networkId {
			return errors.New("that sign-in is to another network than this device's: nothing was bought")
		}
		buyer := &urComputePerson{sale: sale, client: sidecar.NewComputePersonClient(networkId, nil, person.computeSend)}
		plans, err := buyer.client.Tiers(ctx)
		if err != nil {
			return urComputePersonRefusal(err)
		}
		buyer.plans = plans
		return run(buyer)
	})
}

// See sidecar.ComputePersonSend.
func (self *urPersonSignIn) computeSend(ctx context.Context, method string, path string, body []byte) (int, []byte, error) {
	if method == http.MethodGet {
		return urApiGet(ctx, self.client, self.apiUrl, path, self.byJwt, nil)
	}
	return urApiPost(ctx, self.client, self.apiUrl, path, self.byJwt, json.RawMessage(body), nil)
}

func (self *urComputePerson) checkout(ctx context.Context, cli *urCli, review *sidecar.ComputeTierReview) (*sidecar.ComputeCheckout, error) {
	checkout, sent, err := self.client.Checkout(ctx, self.sale.args, review)
	if errors.Is(err, sidecar.ErrComputeReviewMoved) {
		return nil, errors.New("the plan or its price changed since it was shown. Nothing was bought: run it again to see it as it is now")
	}
	var refused *sidecar.SidecarApiError
	if err != nil && sent && self.sale.args.Tier != 0 && !self.sale.args.AtRenewal && (!errors.As(err, &refused) || refused.Code == "") {
		// a plan in force is changed at once, on the card that pays for it
		return nil, fmt.Errorf("the answer got lost. If you already pay for a plan by card, it may have changed and the card may have been charged: run `ur compute plan` to see it before you try again (%w)", err)
	}
	if err != nil {
		return nil, urComputePersonRefusal(err)
	}
	return checkout, nil
}

func (self *urComputePerson) invoice(ctx context.Context, cli *urCli) (*sidecar.ComputeInvoice, error) {
	invoice, err := self.client.Invoice(ctx, self.sale.args.Credits, self.sale.asset)
	return invoice, urComputePersonRefusal(err)
}

// A refusal in ur's own words; any other error, and nil, as it is.
func urComputePersonRefusal(err error) error {
	var refused *sidecar.SidecarApiError
	switch {
	case !errors.As(err, &refused) || refused.Code == "":
		return err
	case refused.Code == urSignInAgainCode:
		return errUrPersonOldSignIn
	}
	return &urComputeRefusalError{code: refused.Code, retryAfterMs: refused.RetryAfterMs}
}
