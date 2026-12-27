// ur bridge public-tls (§13.10; TLS-M5-23): publishes a local port at a host name of the network over TLS that ends on
// this device. The publish lives in the daemon, as a socket does, so the command returns once the daemon serves it.
//
//	ur bridge public-tls <host>:[<local ip>:]<local port>
//	                                          publishes the target, 127.0.0.1 unless a local ip is given, on port 443
//	                                          unless --port names 8443, 8883 or 5671; --audience members (the default),
//	                                          members-device, link, public, accounts or invited; --tcp for a raw stream,
//	                                          with --audience public or link; --alpn=<id>[,<id>] the ALPN ids served;
//	                                          --expires how long the grant lasts, or none for until --stop, which the
//	                                          Community plan and a network's first days don't have; --proxy-protocol to
//	                                          have the target sent PROXY v2
//	    --sign-in                             the one switch (owner decision 811): visitors sign in with URnetwork,
//	                                          under accounts or --audience's choice, every route required until
//	                                          routes are set
//	    --route <prefix>=<mode>               repeatable: the endpoint's whole route table in the network's config,
//	                                          each prefix required, optional or public (§13.7's routes row)
//	    --visitors-pay off|ask|required       who pays for a signed-in visitor's bytes (owner decisions 812, 813)
//	    --invite <email>                      repeatable, under --audience invited: the endpoint's whole invite list
//	ur bridge public-tls --rules <host>       sets the endpoint's routes or invites alone, publishing nothing: what
//	                                          an admin's device runs for a name another device publishes
//	ur bridge public-tls --new-link <host>    makes the link of a publish under --audience link anew: the one before
//	                                          ends, with everyone who came by it
//	ur bridge public-tls --stop <host>        ends the publish and revokes the grant its approval activated
//	ur bridge public-tls --status             lists this device's publishes, each with its audience, routes, open
//	                                          routes and visitors pay, its certificates and its CT watch
//
// Without an active approved grant the command prints the approval prompt and waits, asking the daemon again until the
// decision lands or the wait runs out (§16.6), as expose and forward do. On a publish it prints the URL, for a raw
// link the client-certificate file's path, the expiry, the audience and "passthrough: key on this device". Under
// --audience link on http it prints the link too, once: it is a secret, so --status, which any program of the person's
// may read, never shows it, and --new-link makes another. --stop and --status are a reading: §13.10 names no spelling for ending or listing a publish, and tls_unpublish is --stop's MCP
// twin. --stop revokes the subject's own grant, which needs no confirmation (§8.8), as ur bridge close's does.
//
// Routes and invites are the network's config, which only the person's confirmation writes (D-CORE-13; the owner's
// answer to tls-signin-plan-route-table-store, QD-1508): ur prints them and asks on /dev/tty, never stdin, and with no
// terminal or no yes it sends nothing. The publish request then carries open_routes, true where a route is optional or
// public, beside visitor_pays. On a device that is no config writer the daemon saves no rule and the publish goes on:
// ur says an admin's device must set them (--rules there, or the app), and until then the front serves every route
// required. The plan's --yes is not built: §5.8 and D-CORE-13 take a confirmation only on /dev/tty or in an app
// (question tls-signin-cli-yes-flag). --rules and the --invite flag are readings: §13.10 names neither, and invited
// needs a list.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur bridge public-tls's usage lines, which ur bridge's usage carries.
var urBridgePublicTlsUsage = []string{
	"  ur bridge public-tls <publish> [--port=<port>] [--expires=<duration>] [--audience=<audience>] [--alpn=<ids>] [--tcp] [--proxy-protocol] [--sign-in] [--route=<route>]... [--visitors-pay=<mode>] [--invite=<email>]... [--network=<name>]",
	"  ur bridge public-tls --rules <host> [--port=<port>] [--route=<route>]... [--invite=<email>]... [--network=<name>]",
	"  ur bridge public-tls --new-link <host> [--port=<port>] [--network=<name>]",
	"  ur bridge public-tls --stop <host> [--port=<port>] [--network=<name>]",
	"  ur bridge public-tls --status [--network=<name>]",
}

// A command line ur bridge public-tls cannot take.
var errUrBridgePublicTlsUsage = errors.New("ur bridge public-tls <host>:[<local ip>:]<local port>: see ur bridge --help")

// Routes or invites the person did not confirm: nothing was sent.
var errUrBridgePublicTlsNotConfirmed = errors.New("not confirmed: nothing was written or published")

// A usage refusal of ur bridge public-tls saying why, never echoing a value the person gave.
func urBridgePublicTlsRefusal(reason string) error {
	return &urExitError{code: urExitUsage, err: fmt.Errorf("ur bridge public-tls: %s", reason)}
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTlsMethods)
}

// The root's tls methods, over a target that hosts Sidecars.
func urTlsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.DaemonTlsMethods()
}

// --port: absent is 0, which the daemon reads as 443.
func parseUrBridgePublicTlsPort(text string) (int, error) {
	if text == "" {
		return 0, nil
	}
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || port == 0 {
		return 0, &urExitError{code: urExitUsage, err: errUrBridgePublicTlsUsage}
	}
	return int(port), nil
}

// <host>:[<local ip>:]<local port> and the flags as the daemon's params. The daemon checks the host's grammar, the
// port's list and the audience: here only the shape is read.
func parseUrBridgePublicTls(publish string, port string, expires string, audience string, alpn string, tcp bool, proxyProtocol bool) (*sidecar.DaemonTlsPublishParams, error) {
	usage := &urExitError{code: urExitUsage, err: errUrBridgePublicTlsUsage}
	host, target, ok := strings.Cut(publish, ":")
	if !ok || host == "" || target == "" {
		return nil, usage
	}
	// the local port is the last component, and a number
	_, localPort, found := cutLast(target, ":")
	if !found {
		localPort = target
	}
	if number, err := strconv.ParseUint(localPort, 10, 16); err != nil || number == 0 {
		return nil, usage
	}
	params := &sidecar.DaemonTlsPublishParams{
		Host:          host,
		Target:        target,
		Audience:      audience,
		Tcp:           tcp,
		ProxyProtocol: proxyProtocol,
	}
	var err error
	if params.Port, err = parseUrBridgePublicTlsPort(port); err != nil {
		return nil, err
	}
	if expires == "none" {
		params.ExpiresMs = sidecar.TlsNameNoEndMs
	} else if expires != "" {
		duration, err := time.ParseDuration(expires)
		if err != nil || duration <= 0 {
			return nil, usage
		}
		params.ExpiresMs = duration.Milliseconds()
	}
	if alpn != "" {
		for _, id := range strings.Split(alpn, ",") {
			if id == "" {
				return nil, usage
			}
			params.Alpn = append(params.Alpn, id)
		}
	}
	return params, nil
}

// text around its last sep.
func cutLast(text string, sep string) (string, string, bool) {
	index := strings.LastIndex(text, sep)
	if index < 0 {
		return text, "", false
	}
	return text[:index], text[index+len(sep):], true
}

// --route's values, each <prefix>=<mode>, cut at the last "=" since a mode holds none and a prefix may, checked as the
// tls block checks a table (sidecar.ParseTlsSignInRoutes). nil for none given.
func parseUrBridgePublicTlsRoutes(texts []string) ([]sidecar.TlsSignInRoute, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	routes := []sidecar.TlsSignInRoute{}
	for _, text := range texts {
		prefix, mode, ok := cutLast(text, "=")
		if !ok || prefix == "" || mode == "" {
			return nil, urBridgePublicTlsRefusal("--route takes <prefix>=required, optional or public")
		}
		routes = append(routes, sidecar.TlsSignInRoute{Prefix: prefix, Mode: mode})
	}
	if _, err := sidecar.ParseTlsSignInRoutes(routes); err != nil {
		return nil, urBridgePublicTlsRefusal(`--route takes a prefix "/" or "/" and segments, none twice, each required, optional or public`)
	}
	return routes, nil
}

// --invite's values, checked as the tls block checks a list (sidecar.ParseTlsSignInInvites): each an email, lowercased
// and kept once. nil for none given.
func parseUrBridgePublicTlsInvites(texts []string) ([]string, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	invites, err := sidecar.ParseTlsSignInInvites(texts)
	if err != nil {
		return nil, urBridgePublicTlsRefusal(fmt.Sprintf("--invite takes an email, at most %d an endpoint", sidecar.DefaultAclTlsBlockSettings().InviteMaxCount))
	}
	return invites, nil
}

// The sign-in flags on params (owner decisions 811 to 813), refused where they mean nothing: --sign-in, --route and
// visitors paying only on an http endpoint whose audience signs visitors in, --invite only under invited. The daemon
// checks each again.
func parseUrBridgePublicTlsSignIn(params *sidecar.DaemonTlsPublishParams, signIn bool, routes []string, visitorsPay string, invites []string) error {
	params.SignIn = signIn
	params.VisitorsPay = visitorsPay
	var err error
	if params.Routes, err = parseUrBridgePublicTlsRoutes(routes); err != nil {
		return err
	}
	if params.Invites, err = parseUrBridgePublicTlsInvites(invites); err != nil {
		return err
	}
	switch visitorsPay {
	case "", sidecar.TlsPublishVisitorPaysOff, sidecar.TlsPublishVisitorPaysAsk, sidecar.TlsPublishVisitorPaysRequired:
	default:
		return urBridgePublicTlsRefusal("--visitors-pay takes off, ask or required")
	}
	audience := params.Audience
	if audience == "" {
		audience = sidecar.TlsPublishAudienceMembers
		if signIn {
			audience = sidecar.TlsPublishAudienceAccounts
		}
	}
	signsIn := false
	switch audience {
	case sidecar.TlsPublishAudienceMembers, sidecar.TlsPublishAudienceMembersDevice, sidecar.TlsPublishAudienceAccounts, sidecar.TlsPublishAudienceInvited:
		signsIn = !params.Tcp
	}
	switch {
	case signIn && !signsIn:
		return urBridgePublicTlsRefusal("--sign-in takes an http publish under members, members-device, accounts or invited, never --tcp, link or public")
	case params.Routes != nil && !signsIn:
		return urBridgePublicTlsRefusal("--route takes an http publish under members, members-device, accounts or invited, never --tcp, link or public")
	case !signsIn && visitorsPay != "" && visitorsPay != sidecar.TlsPublishVisitorPaysOff:
		return urBridgePublicTlsRefusal("--visitors-pay takes an http publish under members, members-device, accounts or invited, never --tcp, link or public")
	case params.Invites != nil && audience != sidecar.TlsPublishAudienceInvited:
		return urBridgePublicTlsRefusal("--invite takes --audience invited")
	}
	return nil
}

// The endpoint name a host and --port make: tls/<port>/<host>, 443 for 0.
func urBridgePublicTlsName(host string, port int) string {
	if port == 0 {
		port = 443
	}
	return "tls/" + strconv.Itoa(port) + "/" + host
}

// Prints the routes and invites to be written to name, then asks the person on /dev/tty: true only on a yes. With no
// terminal it fails, sending nothing.
func confirmUrBridgePublicTlsRules(cli *urCli, name string, routes []sidecar.TlsSignInRoute, invites []string) (bool, error) {
	if routes != nil {
		cli.printf("the route table of %s in the network's config becomes:\n", name)
		for _, route := range routes {
			cli.printf("  %s  %s\n", route.Prefix, route.Mode)
		}
	}
	if invites != nil {
		cli.printf("the invite list of %s in the network's config becomes:\n", name)
		for _, invite := range invites {
			cli.printf("  %s\n", invite)
		}
	}
	return confirmOnTty(cli, "Write these to the network's config?")
}

// What the person whose role does not change the access policy reads (sidecar.ErrAclPolicyRole).
const urAclPolicyRoleText = "Your role can't change the access policy. Ask an Owner, an Admin or a Network admin."

// What a rules write came to, as the person reads it: roleRefused, their role is why nothing was saved. host names the
// endpoint for --rules' line.
func printUrBridgePublicTlsRules(cli *urCli, rules string, roleRefused bool, host string) {
	if roleRefused {
		cli.printf("warning: %s The routes and invites were not saved; until they set them (ur bridge public-tls --rules %s, or the app), every route requires sign-in\n", urAclPolicyRoleText, host)
		return
	}
	switch rules {
	case sidecar.TlsSignInRulesSaved:
		cli.printf("rules      saved in the network's config\n")
	case sidecar.TlsSignInRulesUnchanged:
		cli.printf("rules      the network's config holds them already\n")
	case sidecar.TlsSignInRulesNotConfigWriter:
		cli.printf("warning: this device is no config writer, so the routes and invites were not saved: an admin's device must set them (ur bridge public-tls --rules %s there, or the app); until then every route requires sign-in\n", host)
	}
}

func runUrBridgePublicTls(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	port, _ := options.String("--port")
	routes, _ := options["--route"].([]string)
	invites, _ := options["--invite"].([]string)
	if status, _ := options.Bool("--status"); status {
		return runUrBridgePublicTlsStatus(ctx, cli, network)
	}
	if stop, _ := options.Bool("--stop"); stop {
		host, _ := options.String("<host>")
		number, err := parseUrBridgePublicTlsPort(port)
		if err != nil {
			return err
		}
		return runUrBridgePublicTlsStop(ctx, cli, &sidecar.DaemonTlsUnpublishParams{Network: network, Host: host, Port: number})
	}
	if newLink, _ := options.Bool("--new-link"); newLink {
		host, _ := options.String("<host>")
		number, err := parseUrBridgePublicTlsPort(port)
		if err != nil {
			return err
		}
		return runUrBridgePublicTlsNewLink(ctx, cli, network, host, number)
	}
	if rules, _ := options.Bool("--rules"); rules {
		host, _ := options.String("<host>")
		number, err := parseUrBridgePublicTlsPort(port)
		if err != nil {
			return err
		}
		return runUrBridgePublicTlsRules(ctx, cli, network, host, number, routes, invites)
	}
	publish, _ := options.String("<publish>")
	expires, _ := options.String("--expires")
	audience, _ := options.String("--audience")
	alpn, _ := options.String("--alpn")
	tcp, _ := options.Bool("--tcp")
	proxyProtocol, _ := options.Bool("--proxy-protocol")
	signIn, _ := options.Bool("--sign-in")
	visitorsPay, _ := options.String("--visitors-pay")
	params, err := parseUrBridgePublicTls(publish, port, expires, audience, alpn, tcp, proxyProtocol)
	if err != nil {
		return err
	}
	if err := parseUrBridgePublicTlsSignIn(params, signIn, routes, visitorsPay, invites); err != nil {
		return err
	}
	params.Network = network
	return runUrBridgePublicTlsPublish(ctx, cli, params)
}

// Calls tls.publish, confirmed where the person confirmed its routes and invites, and while it answers an approval to
// wait on, asks the person once and the daemon again each ApprovalPollInterval until the decision lands or
// ApprovalWaitTimeout has passed (§16.6). The gate answers a decided use from its record, so asking again files
// nothing twice, and the rules saved once are unchanged after. What became of the rules is printed once.
func callUrBridgePublicTls(ctx context.Context, cli *urCli, params *sidecar.DaemonTlsPublishParams, confirmed bool) (*sidecar.DaemonTlsPublishReply, error) {
	settings := urBridgeCommandSettings
	waited := time.Duration(0)
	prompted := false
	rulesPrinted := false
	for {
		reply := &sidecar.DaemonTlsPublishReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsPublish, params, confirmed, reply); err != nil {
			return nil, err
		}
		if reply.Rules != "" && !rulesPrinted {
			printUrBridgePublicTlsRules(cli, reply.Rules, reply.RoleRefused, params.Host)
			rulesPrinted = true
		}
		if reply.ApprovalId == nil {
			if reply.Publish == nil {
				return nil, errors.New("the daemon answered no publish")
			}
			return reply, nil
		}
		if !prompted {
			if err := askUrApproval(ctx, cli, *reply.ApprovalId); err != nil {
				return nil, err
			}
			prompted = true
		}
		if settings.ApprovalWaitTimeout <= waited {
			return nil, &urExitError{code: urExitFailed, err: fmt.Errorf("approval %s is still pending: run this again once it is decided", reply.ApprovalId)}
		}
		if err := urBridgeWait(ctx, settings.ApprovalPollInterval); err != nil {
			return nil, err
		}
		waited += max(settings.ApprovalPollInterval, time.Millisecond)
	}
}

// §13.10 step 4's lines for one publish.
func printUrBridgePublicTls(cli *urCli, publish *sidecar.DaemonTlsPublishStatus) {
	cli.printf("published  %s\n", publish.Url)
	if publish.ClientCertificateFile != "" {
		cli.printf("client certificate and key  %s\n", publish.ClientCertificateFile)
	}
	switch {
	case 0 < publish.ExpiresMs:
		cli.printf("expires    %s\n", time.UnixMilli(publish.ExpiresMs).UTC().Format(time.RFC3339))
	case publish.GrantId != "":
		cli.printf("expires    when you end it with --stop\n")
	default:
		cli.printf("expires    with its standing grant\n")
	}
	cli.printf("audience   %s\n", publish.Audience)
	switch publish.Audience {
	case sidecar.TlsPublishAudienceMembers, sidecar.TlsPublishAudienceMembersDevice, sidecar.TlsPublishAudienceAccounts, sidecar.TlsPublishAudienceInvited:
		if publish.AppMode == sidecar.TlsPublishAppModeHttp {
			printUrBridgePublicTlsSignIn(cli, publish)
		}
	}
	cli.printf("%s\n", publish.Passthrough)
	if !publish.Serving {
		cli.printf("warning: nothing answers on the local port yet; visitors are refused until it does\n")
	}
}

// The sign-in lines of a publish whose audience signs visitors in: its routes, as --route spells them, and its
// invites' count where tls.status gave them, its grant's open routes and visitors pay, and a note where the table opens
// a route the grant does not.
func printUrBridgePublicTlsSignIn(cli *urCli, publish *sidecar.DaemonTlsPublishStatus) {
	tableOpens := false
	if 0 < len(publish.Routes) {
		spelled := []string{}
		for _, route := range publish.Routes {
			spelled = append(spelled, route.Prefix+"="+route.Mode)
			tableOpens = tableOpens || route.Mode != "required"
		}
		cli.printf("routes     %s\n", strings.Join(spelled, " "))
	}
	if 0 < publish.InviteCount {
		cli.printf("invites    %d\n", publish.InviteCount)
	}
	openRoutes := "no"
	if publish.OpenRoutes {
		openRoutes = "yes"
	}
	cli.printf("open routes  %s\n", openRoutes)
	visitorPays := publish.VisitorPays
	if visitorPays == "" {
		visitorPays = sidecar.TlsPublishVisitorPaysOff
	}
	cli.printf("visitors pay  %s\n", visitorPays)
	if tableOpens && !publish.OpenRoutes {
		cli.printf("note: the grant carries no open routes, so every route requires sign-in until the publish asks for them again\n")
	}
}

func runUrBridgePublicTlsPublish(ctx context.Context, cli *urCli, params *sidecar.DaemonTlsPublishParams) error {
	confirmed := false
	if params.Routes != nil || params.Invites != nil {
		// the network's config, which only the person's yes on /dev/tty writes (D-CORE-13)
		yes, err := confirmUrBridgePublicTlsRules(cli, urBridgePublicTlsName(params.Host, params.Port), params.Routes, params.Invites)
		if err != nil {
			return err
		}
		if !yes {
			return &urExitError{code: urExitFailed, err: errUrBridgePublicTlsNotConfirmed}
		}
		confirmed = true
	}
	reply, err := callUrBridgePublicTls(ctx, cli, params, confirmed)
	if err != nil {
		return err
	}
	printUrBridgePublicTls(cli, reply.Publish)
	if reply.Link != "" {
		printUrBridgePublicTlsLink(cli, reply.Link)
	} else if reply.Publish.Audience == sidecar.TlsPublishAudienceLink && reply.Publish.AppMode == sidecar.TlsPublishAppModeHttp {
		cli.printf("warning: no link could be made, so nobody gets in yet: ur bridge public-tls --new-link %s makes one\n", params.Host)
	}
	cli.printf("ur bridge public-tls --stop %s ends it\n", params.Host)
	return nil
}

// The link of a publish for whoever has it.
func printUrBridgePublicTlsLink(cli *urCli, link string) {
	cli.printf("link       %s\n", link)
	cli.printf("the link is a secret: whoever has it gets in. It isn't shown again\n")
}

// --new-link: another link for a publish under --audience link, which ends the one before.
func runUrBridgePublicTlsNewLink(ctx context.Context, cli *urCli, network string, host string, port int) error {
	if host == "" {
		return &urExitError{code: urExitUsage, err: errUrBridgePublicTlsUsage}
	}
	reply := &sidecar.TlsNamePublished{}
	params := &sidecar.TlsNameKeyParams{Network: network, Key: urBridgePublicTlsName(host, port)}
	// it opens nothing that the person's yes to the publish didn't
	if err := cli.callDaemon(ctx, sidecar.TlsMethodNameLink, params, false, reply); err != nil {
		return err
	}
	if reply.Name == nil || reply.Name.Link == "" {
		return errors.New("the daemon answered no link")
	}
	cli.printf("the link before it has ended\n")
	printUrBridgePublicTlsLink(cli, reply.Name.Link)
	return nil
}

// --rules: the endpoint's routes or invites alone, on the person's yes, through the Confirm methods tls.set_routes and
// tls.set_invites. A device that is no config writer exits 1, having saved nothing.
func runUrBridgePublicTlsRules(ctx context.Context, cli *urCli, network string, host string, port int, routeTexts []string, inviteTexts []string) error {
	if host == "" || len(routeTexts) == 0 && len(inviteTexts) == 0 {
		return urBridgePublicTlsRefusal("--rules takes a host and --route or --invite")
	}
	routes, err := parseUrBridgePublicTlsRoutes(routeTexts)
	if err != nil {
		return err
	}
	invites, err := parseUrBridgePublicTlsInvites(inviteTexts)
	if err != nil {
		return err
	}
	name := urBridgePublicTlsName(host, port)
	yes, err := confirmUrBridgePublicTlsRules(cli, name, routes, invites)
	if err != nil {
		return err
	}
	if !yes {
		return &urExitError{code: urExitFailed, err: errUrBridgePublicTlsNotConfirmed}
	}
	results := []*sidecar.TlsSignInRulesResult{}
	if routes != nil {
		reply := &sidecar.TlsSignInRulesResult{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsSetRoutes, &sidecar.DaemonTlsSetRoutesParams{Network: network, Name: name, Routes: routes}, true, reply); err != nil {
			return err
		}
		results = append(results, reply)
	}
	if invites != nil {
		reply := &sidecar.TlsSignInRulesResult{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsSetInvites, &sidecar.DaemonTlsSetInvitesParams{Network: network, Name: name, Invites: invites}, true, reply); err != nil {
			return err
		}
		results = append(results, reply)
	}
	grantNeeded := false
	for _, result := range results {
		if result.RoleRefused {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("%s Nothing was saved", urAclPolicyRoleText)}
		}
		if result.Rules == sidecar.TlsSignInRulesNotConfigWriter {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("this device is no config writer, so nothing was saved: an admin's device must set the rules of %s", name)}
		}
		grantNeeded = grantNeeded || result.GrantNeeded
	}
	printUrBridgePublicTlsRules(cli, results[len(results)-1].Rules, false, host)
	if grantNeeded {
		cli.printf("note: the name's grant carries no open routes, so every route requires sign-in until its device publishes it again\n")
	}
	return nil
}

func runUrBridgePublicTlsStop(ctx context.Context, cli *urCli, params *sidecar.DaemonTlsUnpublishParams) error {
	if params.Host == "" {
		return &urExitError{code: urExitUsage, err: errUrBridgePublicTlsUsage}
	}
	reply := &sidecar.DaemonTlsUnpublishReply{}
	// the subject's own filing, which needs no confirmation (§8.8), as ur bridge close's is
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsUnpublish, params, false, reply); err != nil {
		return err
	}
	if !reply.Unpublished {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("this device does not publish %s", params.Host)}
	}
	cli.printf("unpublished  %s; its grant is revoked\n", params.Host)
	return nil
}

func runUrBridgePublicTlsStatus(ctx context.Context, cli *urCli, network string) error {
	reply := &sidecar.DaemonTlsStatusReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsStatus, &sidecar.DaemonTlsStatusParams{Network: network}, false, reply); err != nil {
		return err
	}
	if len(reply.Publishes) == 0 {
		cli.printf("no publishes\n")
	}
	for _, publish := range reply.Publishes {
		printUrBridgePublicTls(cli, publish)
	}
	for _, certificate := range reply.Certificates {
		name := certificate.CustomHost
		if name == "" {
			name = "network"
		}
		presented := ""
		if certificate.Presented {
			presented = ", presented"
		}
		cli.printf("certificate  %s  %s  %s until %s%s\n", certificate.CertId, name, certificate.State,
			time.UnixMilli(certificate.NotAfterMs).UTC().Format(time.RFC3339), presented)
	}
	if reply.CtWatchDegraded {
		cli.printf("CT watch degraded\n")
	}
	return nil
}
