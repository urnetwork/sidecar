// The compute views and acts on Community, and on a Pro network whose log is on its own devices (DESIGN-COMPUTE §14.3,
// D-CACL-9). There api holds no projection that names an Owner's device, so it refuses the daemon's own token the
// charges, a statement, the spend view, the compute terms, a purchase, a redemption, a refund and an acceptance of the
// web search clause, and takes the owner's sign-in for them.
// No daemon holds one (D-TEAM-7): `ur` asks the person to allow that one command, as it asks for ur admin's. A view's
// answer goes to the daemon alone, which checks it and names its ids; the terms' and an act's are checked and printed
// here, so an act that went is never told as a failure of the daemon's.
//
// Only the person is asked. A caller with a harness process among its ancestors gets the refusal, as an agent on
// Community reads no spend and buys nothing (§9.10), and so does a network whose log api holds, whose own devices api
// knows. An act keeps its own confirmation, and the consent comes on top of it.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The refusals of a caller api cannot tell for the owner's: the spend view's, the charges' and the statement's, a
// purchase's and a redemption's, a refund's and an acceptance's, and the terms'.
var urComputeUnknownDeviceCodes = []string{"consented_device_required", "may_not_see", "may_not_buy", "role_required", "credential_refused"}

// What a sign-in api refuses the view answers.
var errUrComputeSignInNotOwner = errors.New("refused: allow this read signed in as the owner of this device's network, or run it on your own consented device")

// What a sign-in api refuses the act answers.
var errUrComputeActNotOwner = errors.New("refused: allow this signed in as the owner of this device's network; nothing was done")

// Runs an act's command with the person's sign-in. A test replaces it.
var urComputeRunAct = urAdminRunCommandBeside

// Whether a harness process is among this process's ancestors. A test replaces it.
var urComputeSignInUnderHarness = func(ctx context.Context, cli *urCli) (bool, error) {
	return urUpdateUnderHarness(ctx, cli, defaultUrUpdateSettings())
}

// The network whose person may do with their own sign-in what api refused its device with refused; refused for any other
// refusal, caller or network. The plan sheet says whether api takes the owner's sign-in there: while it cannot be read
// the refusal is kept, with that beside it, since the refusal alone reads as the device's own fault.
func urComputeSignInNetwork(ctx context.Context, cli *urCli, options docopt.Opts, refused error) (*sidecar.Id, error) {
	refusal := &urComputeRefusalError{}
	if !errors.As(refused, &refusal) || !slices.Contains(urComputeUnknownDeviceCodes, refusal.code) {
		return nil, refused
	}
	if under, err := urComputeSignInUnderHarness(ctx, cli); err != nil || under {
		return nil, refused
	}
	tiers := &sidecar.ComputeTiers{}
	err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTiers, &sidecar.DaemonComputeParams{Network: urOptionString(options, "--network")}, false, tiers)
	if err != nil {
		return nil, fmt.Errorf("%w; on Community this takes your own sign-in, but this network's plan cannot be read now: %w", refused, err)
	}
	if !tiers.OwnerSignIn || tiers.NetworkId == nil {
		return nil, refused
	}
	return tiers.NetworkId, nil
}

// Reads a view through the daemon, and where api cannot tell the device with the person's own sign-in for commandOf's one read, whose answer
// goes into answer, a field of params, for the daemon to name.
func callUrComputeView(ctx context.Context, cli *urCli, options docopt.Opts, method string, params any, answer *json.RawMessage,
	commandOf func(networkId sidecar.Id) (*sidecar.AdminCommand, error), result any) error {
	refused := callUrCompute(ctx, cli, method, params, false, result)
	if refused == nil {
		return nil
	}
	networkId, err := urComputeSignInNetwork(ctx, cli, options, refused)
	if err != nil {
		return err
	}
	command, err := commandOf(*networkId)
	if err != nil {
		return err
	}
	body, err := urComputeReadSignedIn(ctx, cli, options, command)
	if err != nil {
		return err
	}
	*answer = body
	return callUrCompute(ctx, cli, method, params, false, result)
}

// Runs one read with the person's own sign-in and answers api's body.
func urComputeReadSignedIn(ctx context.Context, cli *urCli, options docopt.Opts, command *sidecar.AdminCommand) ([]byte, error) {
	// on stderr, as the consent is, so --json prints the view alone
	fmt.Fprintf(cli.stderr, "On this network this takes your own sign-in, for this one read.\n")
	// the command names its network, which the api holds the sign-in to
	body, err := urAdminRunCommand(ctx, cli, command, nil, urOptionBool(options, "--device"))
	if httpErr := (*urcliHttpError)(nil); errors.As(err, &httpErr) && httpErr.Status == http.StatusForbidden {
		return nil, errUrComputeSignInNotOwner
	}
	return body, err
}

// Runs one act with the person's own sign-in, beside as headers that open what its command commits to, and answers api's
// body. A refusal's code reads as the device's own does.
func urComputeActSignedIn(ctx context.Context, cli *urCli, options docopt.Opts, command *sidecar.AdminCommand, beside http.Header) ([]byte, error) {
	fmt.Fprintf(cli.stderr, "On this network this takes your own sign-in, for this one act.\n")
	body, err := urComputeRunAct(ctx, cli, command, beside, urOptionBool(options, "--device"))
	if err == nil {
		return body, nil
	}
	httpErr := (*urcliHttpError)(nil)
	if !errors.As(err, &httpErr) {
		return nil, err
	}
	switch {
	case 500 <= httpErr.Status:
		// sent, and its answer lost or failed: what it did is in the balance alone, or in the terms
		look := "ur compute status"
		if command.Path == "/compute/terms" {
			look = "ur compute terms"
		}
		return nil, fmt.Errorf("%w; look at `%s` before you run it again", err, look)
	case httpErr.Status == http.StatusForbidden && httpErr.Code == "credential_refused":
		return nil, errUrComputeActNotOwner
	case httpErr.Status == http.StatusForbidden || httpErr.Status == http.StatusUnauthorized || httpErr.Code == "":
		// the consent, or the token, and not the act
		return nil, err
	}
	return nil, &urComputeRefusalError{code: httpErr.Code}
}

// `ur compute buy` for the owner of networkId: credits through Checkout, or with asset an invoice.
func urComputeBuySignedIn(ctx context.Context, cli *urCli, options docopt.Opts, networkId sidecar.Id, credits int64, asset string) error {
	if asset == "" {
		command, err := sidecar.ComputeCreditsCommand(networkId, credits)
		if err != nil {
			return err
		}
		return urComputeCheckoutSignedIn(ctx, cli, options, command, 0, nil)
	}
	quantity, err := sidecar.ComputeInvoiceQuantity(sidecar.DefaultComputeClientSettings(), credits, asset)
	if err != nil {
		return err
	}
	command, err := sidecar.ComputeInvoiceCommand(networkId, asset, quantity)
	if err != nil {
		return err
	}
	body, err := urComputeActSignedIn(ctx, cli, options, command, nil)
	if err != nil {
		return err
	}
	invoice, err := sidecar.ReadComputeInvoice(body, asset, quantity)
	if err != nil {
		return err
	}
	printUrComputeInvoice(cli, credits, invoice)
	return nil
}

// Runs a checkout's command, tier 0 for credits, and prints what it answered.
func urComputeCheckoutSignedIn(ctx context.Context, cli *urCli, options docopt.Opts, command *sidecar.AdminCommand, tier sidecar.ComputeTier, review *sidecar.ComputeTierReview) error {
	body, err := urComputeActSignedIn(ctx, cli, options, command, nil)
	if err != nil {
		return err
	}
	checkout, err := sidecar.ReadComputeCheckout(body, tier)
	if err != nil {
		return err
	}
	printUrComputeCheckout(cli, checkout, tier, review)
	return nil
}
