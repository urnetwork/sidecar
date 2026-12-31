// ur connect's connected-services forms (DESIGN-COMPUTE §15.1, §25.5; CONN-M13-10), over the daemon's connections
// methods (the root's oauth_daemon_methods.go, registered by cmd_connections_methods.go):
//
//	ur connect <service> [--feature=<f>...] [--label=<l>]
//	    the service as the network's policy lists it and the features asked, in words, shown first; the person's yes
//	    on /dev/tty; then the Confirm method connections.connect, whose sign-in page ur prints and opens in the system
//	    browser, outside the egress (Q-CONN-10), and whose loopback takes the provider's one redirect. A disclosure the
//	    connection needs first (connect:<service>, §25.12) is shown and acknowledged on /dev/tty, then the connect is
//	    asked again
//	ur connect <label> --add=<feature>
//	    one more feature of a connection, by the same sign-in
//	ur connect <label> --here
//	    a connection made usable on this device, by this device's own sign-in
//	ur connect <label> --replace
//	    a connection a lost device could read, replaced (§25.7's A lost device): its tokens ended at the provider on every
//	    device, then this device's sign-in as the same account, connections.connect with the purpose replace; at a provider
//	    that ends no single token, the pages where the person removes the app first
//	ur connect <label> --egress=<mode>
//	    the connection's route, direct or auto (Q-CONN-16), the person's yes first; refused where the network's policy
//	    sets every connection's route
//	ur connect --issuer=<url> --client-id=<id> --api-host=<h>... --scope=<s>... [--label=<l>]
//	    a person's own definition, on desktops: what the issuer's metadata names (its issuer, hosts and scopes) shown
//	    first by connections.connect.check, the client's secret, where the provider issued one, read on /dev/tty with echo
//	    off, then the person's yes and the sign-in as above
//
// Nothing is asked or connected without a terminal: the yes comes only from /dev/tty, never stdin, which an agent could
// fill, and the daemon refuses connections.connect and its check to a caller with a harness process among its
// ancestors. A device that is not enrolled is told to enroll first with ur connect --token. Every string the daemon
// answers reaches the terminal through HarnessSanitizeLine.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	// The person answered other than yes.
	errUrConnectNotConnected = errors.New("not connected: nothing was asked of the provider")
	errUrConnectNotChanged   = errors.New("not changed: the connection stands as it was")
	// A route other than the two.
	errUrConnectEgress = errors.New("--egress takes direct or auto")
)

// Opens a sign-in page in the system browser, which ur has printed already; a test replaces it.
var urConnectOpenBrowser = openUrcliBrowser

// A refusal the daemon answered, with what a disconnect or a leave did where a token could not be ended.
type urConnectionRefusalError struct {
	refusal      *sidecar.DaemonConnectionRefusal
	disconnected *sidecar.ConnectionDisconnected
	// the old sign-ins of a connection to replace have ended all the same
	oldEnded bool
	// What a leave that could not end every login came to.
	left *sidecar.ConnectionLeaving
}

func (self *urConnectionRefusalError) Error() string {
	text := "refused: " + self.refusal.Code
	if self.refusal.Message != "" {
		text += ": " + sidecar.HarnessSanitizeLine(self.refusal.Message)
	}
	if fix := urConnectionRefusalFix(self.refusal); fix != "" {
		text += ": " + fix
	}
	if self.oldEnded {
		text += ": the old sign-ins have ended, and no device of yours can use the connection until you sign in again with ur connections replace"
	}
	return text
}

// What a person does about a refusal.
func urConnectionRefusalFix(refusal *sidecar.DaemonConnectionRefusal) string {
	switch refusal.Code {
	case sidecar.DaemonConnectionCodeNotEnrolled:
		return "this device is not enrolled: enroll it first with ur connect --token=<key>"
	case sidecar.DaemonConnectionCodeNotFound:
		return "no connection of that label: ur connections ls lists them"
	case sidecar.DaemonConnectionCodeRefused:
		return "only the person connects or disconnects a service, at a device of theirs that approves"
	case sidecar.DaemonConnectionCodeUnconfirmed:
		return "a connection changes only by the person's own confirmation"
	case sidecar.DaemonConnectionCodeChanged:
		return "a connection, a login or a calendar link changed since they were shown: run ur disconnect again"
	case sidecar.DaemonConnectionCodeNotRevoked:
		return "a token could not be ended at its provider"
	case sidecar.DaemonConnectionCodeMaxCount:
		return "the member holds as many connections as the network allows: ur disconnect removes one"
	case sidecar.DaemonConnectionCodeLabelTaken:
		return "another connection has that label: name this one with --label"
	case sidecar.DaemonConnectionCodeNoService:
		return "the network's policy lists no such service for this device"
	case sidecar.DaemonConnectionCodeInvalid:
		return "the label, a feature or the issuer does not read"
	case sidecar.DaemonConnectionCodeUnavailable:
		return "this device's connected services are not running"
	case sidecar.DaemonConnectionCodePolicyUnread:
		return "the network's compute policy is not read on this device yet: try again once it has synced"
	case sidecar.DaemonConnectionCodeDeclined:
		return "the sign-in was declined or left: nothing was connected"
	case sidecar.DaemonConnectionCodeExpired:
		return "the sign-in took longer than it may: run ur connect again"
	case sidecar.DaemonConnectionCodeReplaced:
		return "another sign-in was begun on this device, which ended this one: nothing was connected"
	case sidecar.DaemonConnectionCodeOtherMember:
		return "this device belongs to another member of the network"
	case sidecar.DaemonConnectionCodeRedirect:
		return "the provider's answer was not this sign-in's: nothing was connected"
	case sidecar.ComputeDisclosureCodeRequired:
		return fmt.Sprintf("%s version %d (%s): the person acknowledges it with ur disclosures ack %s at a terminal, or in the app",
			sidecar.HarnessSanitizeLine(refusal.Disclosure), refusal.Version, sidecar.HarnessSanitizeLine(refusal.Summary),
			sidecar.HarnessSanitizeLine(refusal.Disclosure))
	}
	return ""
}

// One connections method through the daemon: a refusal reply as an *urConnectionRefusalError, else the answer into
// result.
func callUrConnections(ctx context.Context, cli *urCli, method string, params any, confirmed bool, result any) error {
	raw := json.RawMessage{}
	if err := cli.callDaemon(ctx, method, params, confirmed, &raw); err != nil {
		return urConnectionsDaemonError(err)
	}
	return urConnectionsAnswer(method, raw, result)
}

// raw as method's answer: a refusal as an *urConnectionRefusalError, else decoded into result.
func urConnectionsAnswer(method string, raw json.RawMessage, result any) error {
	reply := &sidecar.DaemonConnectionRefusalReply{}
	if json.Unmarshal(raw, reply) == nil && reply.Refusal != nil && reply.Refusal.Code != "" {
		return &urConnectionRefusalError{refusal: reply.Refusal, disconnected: reply.Disconnected, oldEnded: reply.OldEnded, left: reply.Left}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("%s answered out of shape: %w", method, err)
	}
	return nil
}

// A daemon that hosts no network has nothing enrolled, which a connection needs first (QD-1381's option 1).
func urConnectionsDaemonError(err error) error {
	var rpcErr *sidecar.DaemonRpcError
	if errors.As(err, &rpcErr) && rpcErr.Code == sidecar.DaemonRpcFailedPrecondition &&
		rpcErr.Message == (&sidecar.DaemonNetworkError{Reason: "none"}).Error() {
		return errors.New("this device is not enrolled: enroll it first with ur connect --token=<key>, then connect a service")
	}
	return err
}

// Refuses at once where there is no terminal to ask, before anything is sent.
func urConnectNeedsTty(cli *urCli) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	return tty.Close()
}

// The connected-services form docopt matched (cmd_connect.go dispatches here when no key is given).
func runUrConnectService(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if err := urConnectNeedsTty(cli); err != nil {
		return err
	}
	switch {
	case options["--issuer"] != nil:
		return runUrConnectIssuer(ctx, cli, network, options)
	case options["--add"] != nil:
		return runUrConnectAdd(ctx, cli, network, options)
	case urOptionBool(options, "--here"):
		return runUrConnectHere(ctx, cli, network, options)
	case urOptionBool(options, "--replace"):
		return runUrConnectReplace(ctx, cli, network, options)
	case options["--egress"] != nil:
		return runUrConnectEgress(ctx, cli, network, options)
	}
	return runUrConnectNew(ctx, cli, network, options)
}

// What a person does about a service that is not listed: asking had the daemon fetch a newer list where there is one.
const urConnectNewerList = "if it was added lately, try again in a minute, once ur has fetched the newest list"

// ur connect <service>: the service and its features shown, the person's yes, the sign-in.
func runUrConnectNew(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	serviceId := urOptionString(options, "<service>")
	label := urOptionString(options, "--label")
	services := []*sidecar.ServiceListedService{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsServices, &sidecar.DaemonConnectionsParams{Network: network}, false, &services); err != nil {
		return err
	}
	var service *sidecar.ServiceListedService
	ids := []string{}
	for _, listed := range services {
		ids = append(ids, sidecar.HarnessSanitizeLine(listed.Id))
		if listed.Id == serviceId {
			service = listed
		}
	}
	if service == nil {
		if len(ids) == 0 {
			return fmt.Errorf("the network's policy lets this device connect no service: %s", urConnectNewerList)
		}
		return fmt.Errorf("the network's policy lists no service %s for this device: it lists %s: %s", sidecar.HarnessSanitizeLine(serviceId), strings.Join(ids, ", "), urConnectNewerList)
	}
	features, err := urConnectFeatures(service, urOptionStrings(options, "--feature"))
	if err != nil {
		return err
	}
	if label == "" {
		label = service.Id
	}
	cli.printf("service     %s (%s)\n", sidecar.HarnessSanitizeLine(service.Name), sidecar.HarnessSanitizeLine(service.Id))
	cli.printf("label       %s\n", sidecar.HarnessSanitizeLine(label))
	for _, feature := range features {
		cli.printf("feature     %-12s %s\n", sidecar.HarnessSanitizeLine(feature.Name), sidecar.HarnessSanitizeLine(feature.Words))
	}
	cli.printf("Your browser opens %s's sign-in page. The connection is kept sealed for your member alone; its tokens never reach an agent.\n",
		sidecar.HarnessSanitizeLine(service.Name))
	yes, err := confirmOnTty(cli, fmt.Sprintf("Connect %s as %s?", sidecar.HarnessSanitizeLine(service.Name), sidecar.HarnessSanitizeLine(label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotConnected
	}
	names := []string{}
	for _, feature := range features {
		names = append(names, feature.Name)
	}
	return urConnectSignIn(ctx, cli, &sidecar.DaemonConnectionConnectParams{Network: network, Purpose: sidecar.ConnectPurposeNew,
		Service: service.Id, Features: names, Label: label})
}

// The features asked of service: those named, each one it has, or all of them where none is named.
func urConnectFeatures(service *sidecar.ServiceListedService, names []string) ([]*sidecar.ServiceListedWords, error) {
	if len(names) == 0 {
		return service.Features, nil
	}
	features := []*sidecar.ServiceListedWords{}
	for _, name := range names {
		var found *sidecar.ServiceListedWords
		for _, feature := range service.Features {
			if feature.Name == name {
				found = feature
			}
		}
		if found == nil {
			has := []string{}
			for _, feature := range service.Features {
				has = append(has, sidecar.HarnessSanitizeLine(feature.Name))
			}
			return nil, fmt.Errorf("%s has no feature %s: it has %s", sidecar.HarnessSanitizeLine(service.Id), sidecar.HarnessSanitizeLine(name),
				strings.Join(has, ", "))
		}
		features = append(features, found)
	}
	return features, nil
}

// ur connect <label> --add: the person's yes, then the sign-in that grants one more feature.
func runUrConnectAdd(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	label := urOptionString(options, "<label>")
	feature := urOptionString(options, "--add")
	yes, err := confirmOnTty(cli, fmt.Sprintf("Add %s to the connection %s? Your browser opens the provider's sign-in page to grant it.",
		sidecar.HarnessSanitizeLine(feature), sidecar.HarnessSanitizeLine(label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotChanged
	}
	return urConnectSignIn(ctx, cli, &sidecar.DaemonConnectionConnectParams{Network: network, Purpose: sidecar.ConnectPurposeAddFeature,
		Label: label, Features: []string{feature}})
}

// ur connect <label> --here: the person's yes, then this device's own sign-in.
func runUrConnectHere(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	label := urOptionString(options, "<label>")
	yes, err := confirmOnTty(cli, fmt.Sprintf("Use the connection %s on this device? Your browser opens the provider's sign-in page for this device's own token.",
		sidecar.HarnessSanitizeLine(label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotChanged
	}
	return urConnectSignIn(ctx, cli, &sidecar.DaemonConnectionConnectParams{Network: network,
		Purpose: sidecar.ConnectPurposeUseHere, Label: label})
}

// ur connect <label> --replace: where the person removes the app first, their yes, then the tokens ended and the sign-in.
func runUrConnectReplace(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	label := urOptionString(options, "<label>")
	// how its tokens end, as a disconnect's plan reads it: at a provider that ends no single token, on the person's page
	plan := &sidecar.ConnectionDisconnectPlan{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsDisconnectPlan, &sidecar.DaemonConnectionLabelParams{Network: network, Label: label},
		false, plan); err != nil {
		return err
	}
	question := "Replace the connection %s? Its sign-in ends at the provider on all your devices, then your browser opens the provider's page to sign in again as the same account."
	if len(plan.Pages) != 0 {
		for _, page := range plan.Pages {
			cli.printf("remove the app at %s first: the provider ends no single sign-in, so a lost device's stands until you do\n",
				sidecar.HarnessSanitizeLine(page.Url))
		}
		question = "Did you remove the app there? Replace the connection %s by signing in again as the same account?"
	}
	yes, err := confirmOnTty(cli, fmt.Sprintf(question, sidecar.HarnessSanitizeLine(label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotChanged
	}
	return urConnectSignIn(ctx, cli, &sidecar.DaemonConnectionConnectParams{Network: network, Purpose: sidecar.ConnectPurposeReplace, Label: label})
}

// ur connect <label> --egress: the person's yes, then the Confirm method, which sets the route.
func runUrConnectEgress(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	label := urOptionString(options, "<label>")
	mode := sidecar.AclComputeEgress(urOptionString(options, "--egress"))
	var words string
	switch mode {
	case sidecar.AclComputeEgressDirect:
		words = "straight from this device, so the provider sees this device's address"
	case sidecar.AclComputeEgressAuto:
		words = "through the network's exits where its policy sends them"
	default:
		return errUrConnectEgress
	}
	yes, err := confirmOnTty(cli, fmt.Sprintf("Route the connection %s %s?", sidecar.HarnessSanitizeLine(label), words))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotChanged
	}
	view := &sidecar.ConnectionView{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsEgress, &sidecar.DaemonConnectionEgressParams{Network: network,
		Label: label, Egress: mode}, true, view); err != nil {
		return err
	}
	cli.printf("egress      %s %s\n", sidecar.HarnessSanitizeLine(view.Label), view.Egress)
	return nil
}

// ur connect --issuer: what the issuer's metadata names shown first, the client's secret where there is one, the
// person's yes, the sign-in.
func runUrConnectIssuer(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	params := &sidecar.DaemonConnectionConnectParams{
		Network:  network,
		Purpose:  sidecar.ConnectPurposeNew,
		Label:    urOptionString(options, "--label"),
		Issuer:   urOptionString(options, "--issuer"),
		ClientId: urOptionString(options, "--client-id"),
		ApiHosts: urOptionStrings(options, "--api-host"),
		Scopes:   urOptionStrings(options, "--scope"),
	}
	check := &sidecar.DaemonConnectionConnectCheck{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsConnectCheck, params, false, check); err != nil {
		return err
	}
	sanitized := func(values []string) string {
		lines := []string{}
		for _, value := range values {
			lines = append(lines, sidecar.HarnessSanitizeLine(value))
		}
		return strings.Join(lines, ", ")
	}
	cli.printf("issuer      %s\n", sidecar.HarnessSanitizeLine(check.Issuer))
	cli.printf("name        %s\n", sidecar.HarnessSanitizeLine(check.Name))
	cli.printf("hosts       %s\n", sanitized(check.Hosts))
	cli.printf("api hosts   %s\n", sanitized(check.ApiHosts))
	cli.printf("scopes      %s\n", sanitized(check.Scopes))
	if !check.Revocation {
		cli.printf("This provider names no way to end a token: disconnecting leaves it valid there until it lapses or you remove the app on the provider's pages.\n")
	}
	secret, err := urConnectClientSecret(cli)
	if err != nil {
		return err
	}
	defer clear(secret)
	label := params.Label
	if label == "" {
		// the daemon's default for a person's own definition
		label = sidecar.ServiceCustomId
	}
	yes, err := confirmOnTty(cli, fmt.Sprintf("Connect %s as %s? Your browser opens its sign-in page.", sidecar.HarnessSanitizeLine(check.Issuer),
		sidecar.HarnessSanitizeLine(label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrConnectNotConnected
	}
	params.ClientSecret = string(secret)
	return urConnectSignIn(ctx, cli, params)
}

// The client's secret where the provider issued one, from /dev/tty with echo off; empty for a public client. The caller
// zeroes it.
func urConnectClientSecret(cli *urCli) ([]byte, error) {
	tty, err := cli.openTty()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	secret, err := tty.readSecretLine("The client's secret, where the provider issued one (empty for none): ")
	fmt.Fprint(tty, "\n")
	if err != nil {
		return nil, err
	}
	return secret, nil
}

// The sign-in the person confirmed, its page opened as the daemon sends it; a disclosure it needs first shown and
// acknowledged on /dev/tty, then asked once more.
func urConnectSignIn(ctx context.Context, cli *urCli, params *sidecar.DaemonConnectionConnectParams) error {
	connected := &sidecar.DaemonConnectionConnected{}
	err := urConnectCall(ctx, cli, params, connected)
	var refusal *urConnectionRefusalError
	if errors.As(err, &refusal) && refusal.refusal.Code == sidecar.ComputeDisclosureCodeRequired && refusal.refusal.Disclosure != "" {
		if err := urAskDisclosureOnTty(ctx, cli, params.Network, refusal.refusal.Disclosure); err != nil {
			return err
		}
		connected = &sidecar.DaemonConnectionConnected{}
		err = urConnectCall(ctx, cli, params, connected)
	}
	if err != nil {
		return err
	}
	view := connected.Connection
	if view == nil {
		cli.printf("connected\n")
		return nil
	}
	cli.printf("connected   %s: %s as %s\n", sidecar.HarnessSanitizeLine(view.Label), sidecar.HarnessSanitizeLine(view.Service),
		sidecar.HarnessSanitizeLine(view.Account))
	for _, feature := range view.Features {
		state := "off"
		if feature.On {
			state = "on"
		}
		cli.printf("feature     %-12s %s\n", sidecar.HarnessSanitizeLine(feature.Name), state)
	}
	if len(connected.FeaturesOff) != 0 {
		off := []string{}
		for _, name := range connected.FeaturesOff {
			off = append(off, sidecar.HarnessSanitizeLine(name))
		}
		cli.printf("The provider did not grant %s: ur connect %s --add=<feature> asks again.\n", strings.Join(off, ", "),
			sidecar.HarnessSanitizeLine(view.Label))
	}
	return nil
}

// One connections.connect, confirmed, with no bound but ctx's: the daemon ends it when the sign-in's request expires.
func urConnectCall(ctx context.Context, cli *urCli, params *sidecar.DaemonConnectionConnectParams, connected *sidecar.DaemonConnectionConnected) error {
	raw := json.RawMessage{}
	notified := func(method string, data json.RawMessage) {
		if method != sidecar.DaemonNotifyConnectionsConnectBrowser {
			return
		}
		browser := &sidecar.DaemonConnectionBrowser{}
		if json.Unmarshal(data, browser) != nil || browser.Url == "" {
			return
		}
		if browser.OldEnded {
			// told now, however the sign-in ends
			cli.printf("The old sign-ins have ended, on all your devices.\n")
		}
		cli.printf("Sign in at:\n  %s\n", sidecar.HarnessSanitizeLine(browser.Url))
		// only an https page opens: the system browser is handed nothing else
		if page, err := url.Parse(browser.Url); err != nil || page.Scheme != "https" {
			return
		}
		if err := urConnectOpenBrowser(browser.Url); err != nil {
			fmt.Fprintf(cli.stderr, "ur connect: the browser did not open: open the page above yourself\n")
		}
	}
	if err := urCallDaemonFollowing(ctx, cli, sidecar.DaemonMethodConnectionsConnect, params, true, &raw, notified); err != nil {
		return urConnectionsDaemonError(err)
	}
	return urConnectionsAnswer(sidecar.DaemonMethodConnectionsConnect, raw, connected)
}
