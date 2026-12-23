// The compute views on Community (DESIGN-COMPUTE §14, D-CACL-9). There api holds no projection that names an Owner's
// device, so it refuses the daemon's own token the charges, a statement and the spend view, and takes the owner's sign-in
// for them. No daemon holds one (D-TEAM-7): `ur` asks the person to allow that one read, as it asks for ur admin's
// commands, and the daemon, handed the answer alone, checks it and names its ids.
//
// Only the person is asked. A caller with a harness process among its ancestors gets the refusal, as an agent on
// Community reads no spend (§9.10), and so does a network that keeps a plan, whose own devices api knows.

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

// The plan word of a network without one (GET /compute/tiers).
const urComputePlanCommunity = "community"

// The refusals of a caller api cannot tell for the owner's: the spend view's, and the charges' and the statement's.
var urComputeUnknownDeviceCodes = []string{"consented_device_required", "may_not_see"}

// What a sign-in api refuses the view answers.
var errUrComputeSignInNotOwner = errors.New("refused: allow this read signed in as the owner of this device's network, or run it on your own consented device")

// Whether a harness process is among this process's ancestors. A test replaces it.
var urComputeSignInUnderHarness = func(ctx context.Context, cli *urCli) (bool, error) {
	return urUpdateUnderHarness(ctx, cli, defaultUrUpdateSettings())
}

// The Community network whose person may read the view with their own sign-in, where refused is api's answer to its
// device; nil for any other refusal, caller or network. The plan sheet says which plan the network is on: while it
// cannot be read the refusal is kept, with that beside it, since the refusal alone reads as the device's own fault.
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
		return nil, fmt.Errorf("%w; on Community ur reads this with your own sign-in, but this network's plan cannot be read now: %w", refused, err)
	}
	if tiers.NetworkPlan != urComputePlanCommunity || tiers.NetworkId == nil {
		return nil, refused
	}
	return tiers.NetworkId, nil
}

// Reads a view through the daemon, and on Community with the person's own sign-in for commandOf's one read, whose answer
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
	// on stderr, as the consent is, so --json prints the view alone
	fmt.Fprintf(cli.stderr, "On Community this takes your own sign-in, for this one read.\n")
	body, err := urAdminRunCommand(ctx, cli, command, urOptionBool(options, "--device"))
	if httpErr := (*urcliHttpError)(nil); errors.As(err, &httpErr) && httpErr.Status == http.StatusForbidden {
		return errUrComputeSignInNotOwner
	}
	if err != nil {
		return err
	}
	*answer = body
	return callUrCompute(ctx, cli, method, params, false, result)
}
