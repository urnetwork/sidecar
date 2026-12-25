// ur connections and ur disconnect (DESIGN-COMPUTE §15.1, §25.6; CONN-M13-10): the member's connected services from the
// terminal, over the daemon's connections methods (the root's oauth_daemon_methods.go, registered by
// cmd_connections_methods.go):
//
//	ur connections ls [--json]
//	    label, service, account, features and scopes, state, route, when it was connected and its refresh token last
//	    written: never a token, a subject or a client; then each connection a lost device could read, which the person
//	    replaces with ur connect <label> --replace or keeps (connections.replace.ls, §25.7's A lost device)
//	ur connections show <label> [--json]
//	    the same for one connection
//	ur connections keep <label>
//	    the person's answer that a connection a lost device could read need not be replaced, confirmed on /dev/tty: ur no
//	    longer lists it to replace on this device (connections.replace.dismiss)
//	ur disconnect <label>
//	    what disconnecting does shown first (connections.disconnect.plan): the calendar links that name the connection,
//	    which go with it, then how each of its tokens ends and the provider's pages where the person removes the app;
//	    confirmed on /dev/tty, then the Confirm method connections.disconnect carries out what was shown. A token the
//	    provider would not end is shown with its outcome, and the person is asked again whether to disconnect anyway
//	ur disconnect --all
//	    the person's own Leave (§25.7's Leave and removal row; cmd_connections_leave.go): every connected service and
//	    every plan login of theirs, ended the same way
//
// The daemon refuses connections.disconnect and connections.leave to a caller with a harness process among its
// ancestors, so an agent's shell cannot disconnect a service. Every string the daemon answers reaches the terminal
// through HarnessSanitizeLine.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur connections's forms.
const urConnectionsUsage = "  ur connections ls [--json] [--network=<net>]\n" +
	"  ur connections show <label> [--json] [--network=<net>]\n" +
	"  ur connections keep <label> [--network=<net>]"

// The person answered other than yes.
var errUrDisconnectNotDone = errors.New("not disconnected: the connection stands")

// Registers ur connections and ur disconnect.
func init() {
	registerUrCommand(&urCommand{
		name:    "connections",
		usage:   urConnectionsUsage,
		summary: "the member's connected services, never a token",
		run:     runUrConnections,
	})
	registerUrCommand(&urCommand{
		name: "disconnect",
		usage: "  ur disconnect <label> [--network=<net>]\n" +
			"  ur disconnect --all [--network=<net>]",
		summary: "disconnect a connected service: its tokens ended, its calendar links and its storage removed; --all, before you leave the network, every one and every plan login of yours",
		run:     runUrDisconnect,
	})
}

// ur connections: the form docopt matched.
func runUrConnections(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	jsonOut := urOptionBool(options, "--json")
	if urOptionBool(options, "keep") {
		return runUrConnectionsKeep(ctx, cli, network, urOptionString(options, "<label>"))
	}
	if urOptionBool(options, "show") {
		view := &sidecar.ConnectionView{}
		if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsShow, &sidecar.DaemonConnectionLabelParams{Network: network,
			Label: urOptionString(options, "<label>")}, false, view); err != nil {
			return err
		}
		if jsonOut {
			return printUrComputeJson(cli, view)
		}
		printUrConnectionView(cli, view)
		return nil
	}
	views := []*sidecar.ConnectionView{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsLs, &sidecar.DaemonConnectionsParams{Network: network}, false, &views); err != nil {
		return err
	}
	if jsonOut {
		return printUrComputeJson(cli, views)
	}
	if len(views) == 0 {
		cli.printf("no connection: ur connect <service> adds one\n")
		return nil
	}
	for _, view := range views {
		on := []string{}
		for _, feature := range view.Features {
			if feature.On {
				on = append(on, sidecar.HarnessSanitizeLine(feature.Name))
			}
		}
		cli.printf("%-12s %s  %s  %s  %s  egress %s\n", sidecar.HarnessSanitizeLine(view.Label), sidecar.HarnessSanitizeLine(view.Service),
			sidecar.HarnessSanitizeLine(view.Account), urConnectionState(view), strings.Join(on, ","), view.Egress)
	}
	printUrConnectionsToReplace(ctx, cli, network)
	return nil
}

// Each connection a lost device could read, after the list, which stands without them: what they are is told on stderr
// where they do not read.
func printUrConnectionsToReplace(ctx context.Context, cli *urCli, network string) {
	offers := []*sidecar.ConnectionReplaceOffer{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsReplaceLs, &sidecar.DaemonConnectionsParams{Network: network}, false, &offers); err != nil {
		fmt.Fprintf(cli.stderr, "ur connections: whether a lost device could read one is not known: %s\n", sidecar.HarnessSanitizeLine(err.Error()))
		return
	}
	shown := map[sidecar.Id]bool{}
	for _, offer := range offers {
		if shown[offer.RepoId] {
			// two lost devices could read it, and one replacement answers both
			continue
		}
		shown[offer.RepoId] = true
		label := sidecar.HarnessSanitizeLine(offer.Label)
		again := ""
		if offer.Renewed {
			again = ", and it was signed in to again since"
		}
		cli.printf("%-12s a device you removed could read it%s: ur connect %s --replace, or ur connections keep %s\n", label, again, label, label)
	}
}

// ur connections keep: the person's yes, then the offers of the connection ended on this device.
func runUrConnectionsKeep(ctx context.Context, cli *urCli, network string, label string) error {
	yes, err := confirmOnTty(cli, fmt.Sprintf("Keep the connection %s as it is? A device you removed may still use its sign-in until that lapses.",
		sidecar.HarnessSanitizeLine(label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotChanged
	}
	dismissed := &sidecar.DaemonConnectionDismissed{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsReplaceDismiss, &sidecar.DaemonConnectionLabelParams{Network: network,
		Label: label}, true, dismissed); err != nil {
		return err
	}
	cli.printf("kept        %s\n", sidecar.HarnessSanitizeLine(dismissed.Label))
	return nil
}

// A connection's state, with its reason where it has one.
func urConnectionState(view *sidecar.ConnectionView) string {
	state := sidecar.HarnessSanitizeLine(string(view.State))
	if view.Reason != "" {
		state += " (" + sidecar.HarnessSanitizeLine(string(view.Reason)) + ")"
	}
	return state
}

// One connection, a line a field.
func printUrConnectionView(cli *urCli, view *sidecar.ConnectionView) {
	cli.printf("label       %s\n", sidecar.HarnessSanitizeLine(view.Label))
	cli.printf("service     %s\n", sidecar.HarnessSanitizeLine(view.Service))
	cli.printf("account     %s\n", sidecar.HarnessSanitizeLine(view.Account))
	cli.printf("state       %s\n", urConnectionState(view))
	for _, feature := range view.Features {
		state := "off"
		if feature.On {
			state = "on"
		}
		cli.printf("feature     %-12s %s\n", sidecar.HarnessSanitizeLine(feature.Name), state)
	}
	scopes := []string{}
	for _, scope := range view.Scopes {
		scopes = append(scopes, sidecar.HarnessSanitizeLine(scope))
	}
	cli.printf("scopes      %s\n", strings.Join(scopes, " "))
	cli.printf("egress      %s\n", view.Egress)
	if view.Generic {
		cli.printf("service_call on\n")
	}
	if view.ConnectedAtMs != 0 {
		cli.printf("connected   %s\n", time.UnixMilli(view.ConnectedAtMs).UTC().Format(time.RFC3339))
	}
	if view.RefreshedAtMs != 0 {
		cli.printf("refreshed   %s\n", time.UnixMilli(view.RefreshedAtMs).UTC().Format(time.RFC3339))
	}
}

// ur disconnect: the plan shown, links first; the person's yes on /dev/tty; the Confirm method; a token not ended shown
// and asked about again.
func runUrDisconnect(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "--all") {
		return runUrDisconnectAll(ctx, cli, network)
	}
	plan := &sidecar.ConnectionDisconnectPlan{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsDisconnectPlan, &sidecar.DaemonConnectionLabelParams{Network: network,
		Label: urOptionString(options, "<label>")}, false, plan); err != nil {
		return err
	}
	printUrDisconnectPlan(cli, plan)
	linkRepoIds := []sidecar.Id{}
	for _, link := range plan.Links {
		linkRepoIds = append(linkRepoIds, link.RepoId)
	}
	yes, err := confirmOnTty(cli, fmt.Sprintf("Disconnect %s, so no agent's tool reaches it?", sidecar.HarnessSanitizeLine(plan.Label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrDisconnectNotDone
	}
	params := &sidecar.DaemonConnectionDisconnectParams{Network: network, RepoId: plan.RepoId, LinkRepoIds: linkRepoIds}
	disconnected := &sidecar.ConnectionDisconnected{}
	err = callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsDisconnect, params, true, disconnected)
	var refusal *urConnectionRefusalError
	if errors.As(err, &refusal) && refusal.refusal.Code == sidecar.DaemonConnectionCodeNotRevoked {
		if refusal.disconnected != nil {
			printUrDisconnectTokens(cli, refusal.disconnected)
		}
		anyway, confirmErr := confirmOnTty(cli, "A token could not be ended at its provider, which may still answer it until it lapses. Disconnect anyway?")
		if confirmErr != nil {
			return confirmErr
		}
		if !anyway {
			return errUrDisconnectNotDone
		}
		params.Anyway = true
		disconnected = &sidecar.ConnectionDisconnected{}
		err = callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsDisconnect, params, true, disconnected)
	}
	if err != nil {
		return err
	}
	printUrDisconnected(cli, disconnected)
	return nil
}

// What disconnecting one connection does: the calendar links that go with it first, then how each token ends.
func printUrDisconnectPlan(cli *urCli, plan *sidecar.ConnectionDisconnectPlan) {
	cli.printf("disconnect  %s: %s as %s\n", sidecar.HarnessSanitizeLine(plan.Label), sidecar.HarnessSanitizeLine(plan.Service),
		sidecar.HarnessSanitizeLine(plan.Account))
	for _, link := range plan.Links {
		cli.printf("removes the calendar link %s (%s)\n", sidecar.HarnessSanitizeLine(link.Label), sidecar.HarnessSanitizeLine(link.Calendar))
	}
	for _, token := range plan.Tokens {
		cli.printf("token       %-8s %s\n", token.Platform, urDisconnectHow(token.How))
	}
	for _, page := range plan.Pages {
		cli.printf("remove the app at %s\n", sidecar.HarnessSanitizeLine(page.Url))
	}
}

// What disconnecting one connection came to.
func printUrDisconnected(cli *urCli, disconnected *sidecar.ConnectionDisconnected) {
	printUrDisconnectTokens(cli, disconnected)
	for _, link := range disconnected.Links {
		cli.printf("removed the calendar link %s\n", sidecar.HarnessSanitizeLine(link.Label))
	}
	for _, page := range disconnected.Pages {
		cli.printf("remove the app at %s\n", sidecar.HarnessSanitizeLine(page.Url))
	}
	if disconnected.Deleted {
		cli.printf("disconnected %s\n", sidecar.HarnessSanitizeLine(disconnected.Label))
	}
}

// How a planned token ends, in words.
func urDisconnectHow(how sidecar.ConnectionEndHow) string {
	switch how {
	case sidecar.ConnectionEndHere:
		return "ended at the provider from this device"
	case sidecar.ConnectionEndRevokeAccess:
		return "ended on this phone"
	case sidecar.ConnectionEndPage:
		return "valid until the app is removed on the provider's page"
	case sidecar.ConnectionEndNowhere:
		return "not ended from here: it lapses unused"
	}
	return sidecar.HarnessSanitizeLine(string(how))
}

// What became of each token.
func printUrDisconnectTokens(cli *urCli, disconnected *sidecar.ConnectionDisconnected) {
	for _, token := range disconnected.Tokens {
		outcome := sidecar.HarnessSanitizeLine(string(token.Outcome))
		if token.Code != "" {
			outcome += " (" + sidecar.HarnessSanitizeLine(token.Code) + ")"
		}
		cli.printf("token       %-8s %s\n", token.Platform, outcome)
	}
}
