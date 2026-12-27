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

package cli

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
var urComputeRunAct = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, beside http.Header, network *urAdminNetwork, device bool) ([]byte, error) {
	// money, which takes no statement of the device's
	return urAdminRunCommandOn(ctx, cli, command, beside, network, device, nil)
}

// Why ur asks for a sign-in at all.
const urComputeWhoseDevice = "This network's files are kept on your own devices, so the server can't tell whose device this is."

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
	body, err := urComputeReadSignedIn(ctx, cli, options, *networkId, command)
	if err != nil {
		return err
	}
	*answer = body
	return callUrCompute(ctx, cli, method, params, false, result)
}

// Runs one read with the person's own sign-in to networkId and answers api's body. A sign-in to another network runs
// nothing: ur sees which one it is for, and api holds it to the network that the command names.
func urComputeReadSignedIn(ctx context.Context, cli *urCli, options docopt.Opts, networkId sidecar.Id, command *sidecar.AdminCommand) ([]byte, error) {
	// on stderr, as the consent is, so --json prints the view alone
	fmt.Fprintf(cli.stderr, "%s It takes your own sign-in, for this one read.\n", urComputeWhoseDevice)
	body, err := urAdminRunCommand(ctx, cli, command, &urAdminNetwork{networkId: networkId}, urOptionBool(options, "--device"))
	if httpErr := (*urcliHttpError)(nil); errors.As(err, &httpErr) && httpErr.Status == http.StatusForbidden {
		return nil, errUrComputeSignInNotOwner
	}
	return body, err
}

// An act that was sent and whose answer was lost or failed, with the command that shows what it did.
type urComputeActLostError struct {
	look string
	err  error
}

func (self *urComputeActLostError) Error() string {
	return fmt.Sprintf("%v; look at `%s` before you run it again", self.err, self.look)
}

func (self *urComputeActLostError) Unwrap() error {
	return self.err
}

// Runs one act with the person's own sign-in to networkId, as urComputeReadSignedIn does a read, beside as headers that
// open what its command commits to, and answers api's body. A refusal's code reads as the device's own does.
func urComputeActSignedIn(ctx context.Context, cli *urCli, options docopt.Opts, networkId sidecar.Id, command *sidecar.AdminCommand, beside http.Header) ([]byte, error) {
	fmt.Fprintf(cli.stderr, "%s It takes your own sign-in, for this one act: only you can do it, never an agent.\n", urComputeWhoseDevice)
	body, err := urComputeRunAct(ctx, cli, command, beside, &urAdminNetwork{networkId: networkId}, urOptionBool(options, "--device"), nil)
	if err == nil {
		return body, nil
	}
	httpErr := (*urcliHttpError)(nil)
	answered := errors.As(err, &httpErr)
	switch {
	case errors.Is(err, errUrcliAnswerLost) || answered && 500 <= httpErr.Status:
		// what it did is in the balance alone, or in the terms
		look := "ur compute status"
		if command.Path == "/compute/terms" {
			look = "ur compute terms"
		}
		return nil, &urComputeActLostError{look: look, err: err}
	case !answered:
		return nil, err
	case httpErr.Status == http.StatusForbidden && httpErr.Code == "credential_refused":
		return nil, errUrComputeActNotOwner
	case httpErr.Status == http.StatusForbidden || httpErr.Status == http.StatusUnauthorized || httpErr.Code == "":
		// the consent, or the token, and not the act
		return nil, err
	}
	return nil, &urComputeRefusalError{code: httpErr.Code}
}
