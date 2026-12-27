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
//	                                          an admin's device runs for a name another device publishes. On the
//	                                          device that publishes the name, a table that opens a route opens it
//	                                          while the name stays up (tls.set_sign_in, BR5), after its own approval.
//	                                          Run again, it finishes an opening whose answer was lost
//	    --no-invites                          empties the invite list, so nobody is invited any more
//	ur bridge public-tls <host>:<port> --domain=<domain>
//	                                          publishes at a host on a domain of the network's own, and --remove <host>
//	                                          takes such a host out of the network's zone (bridge_public_tls_own.go)
//	ur bridge public-tls --new-link <host>    makes the link of a publish under --audience link anew: the one before
//	                                          ends, with everyone who came by it
//	ur bridge public-tls --stop <host>        ends the publish and revokes the grant its approval activated
//	ur bridge public-tls --status             lists this device's publishes, each with its audience, routes, open
//	                                          routes and visitors pay, its certificates and its CT watch, and first
//	                                          those that wait to come back, each with why
//
// The publish belongs to the daemon and not to the command, so it comes back by itself each time ur runs again on this
// computer, until its grant ends or --stop. While it can't, --status says why, and --stop ends it too.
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
// needs a list. --rules saves the table before the grant opens anything, so a route is closed until the approval lands;
// it keeps the publish's audience, visitors pay and expiry (owner decision 1528).

package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur bridge public-tls's usage lines, which ur bridge's usage carries.
var urBridgePublicTlsUsage = []string{
	"  ur bridge public-tls <publish> [--port=<port>] [--expires=<duration>] [--audience=<audience>] [--alpn=<ids>] [--tcp] [--proxy-protocol] [--sign-in] [--route=<route>]... [--visitors-pay=<mode>] [--invite=<email>]... [--network=<name>]",
	"  ur bridge public-tls <publish> --domain=<domain> [--cname] [--expires=<duration>] [--audience=<audience>] [--network=<name>]",
	"  ur bridge public-tls --remove <host> [--network=<name>]",
	"  ur bridge public-tls --rules <host> [--port=<port>] [--route=<route>]... [--invite=<email>]... [--no-invites] [--network=<name>]",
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

// The command that opens publish's routes, for the person to copy. The prefixes come from the network's config, whoever
// wrote it, and a prefix may hold what a shell reads as more than a word. So a command that any shell would need quotes
// for isn't spelled: the words say what to type.
func urBridgePublicTlsRulesCommand(publish *sidecar.DaemonTlsPublishStatus) string {
	command := []string{"ur", "bridge", "public-tls", "--rules"}
	port, host, ok := strings.Cut(strings.TrimPrefix(publish.Name, "tls/"), "/")
	if ok {
		command = append(command, host)
		if port != "443" {
			command = append(command, "--port="+port)
		}
		for _, route := range publish.Routes {
			command = append(command, "--route="+route.Prefix+"="+route.Mode)
		}
	}
	if line := strings.Join(command, " "); ok && urUpdateQuote(command) == line {
		return line
	}
	return "ur bridge public-tls --rules <host>, with each route above in a --route,"
}

// Whether some route lets a visitor in without signing in.
func urBridgePublicTlsRoutesOpen(routes []sidecar.TlsSignInRoute) bool {
	return slices.ContainsFunc(routes, func(route sidecar.TlsSignInRoute) bool {
		return route.Mode != sidecar.AclTlsRouteModeRequired.String()
	})
}

// Whether two tables are one: the same modes in any order, "/" required where a table doesn't name it.
func urBridgePublicTlsRoutesEqual(a []sidecar.TlsSignInRoute, b []sidecar.TlsSignInRoute) bool {
	modes := func(routes []sidecar.TlsSignInRoute) map[string]string {
		byPrefix := map[string]string{"/": sidecar.AclTlsRouteModeRequired.String()}
		for _, route := range routes {
			byPrefix[route.Prefix] = route.Mode
		}
		return byPrefix
	}
	return maps.Equal(modes(a), modes(b))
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
	if invites != nil && len(invites) == 0 {
		cli.printf("the invite list of %s in the network's config becomes empty: nobody can sign in under --audience invited then. Optional and public routes stay open\n", name)
	} else if invites != nil {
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
	if domain, _ := options.String("--domain"); domain != "" {
		return runUrBridgePublicTlsOwn(ctx, cli, options, network, domain)
	}
	if remove, _ := options.Bool("--remove"); remove {
		host, _ := options.String("<host>")
		return runUrBridgePublicTlsRemove(ctx, cli, network, host)
	}
	if stop, _ := options.Bool("--stop"); stop {
		host, _ := options.String("<host>")
		number, err := parseUrBridgePublicTlsPort(port)
		if err != nil {
			return err
		}
		if stopped, err := stopUrBridgeOwnPage(ctx, cli, network, host); stopped || err != nil {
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
		noInvites, _ := options.Bool("--no-invites")
		return runUrBridgePublicTlsRules(ctx, cli, network, host, number, routes, invites, noInvites)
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

// Calls the daemon through call, and while it answers an approval to wait on, asks the person once and the daemon
// again each ApprovalPollInterval until the decision lands or ApprovalWaitTimeout has passed (§16.6). The gate answers
// a decided use from its record, so asking again files nothing twice.
func waitUrBridgePublicTls(ctx context.Context, cli *urCli, call func() (*sidecar.Id, error)) error {
	settings := urBridgeCommandSettings
	waited := time.Duration(0)
	prompted := false
	for {
		approvalId, err := call()
		if err != nil || approvalId == nil {
			return err
		}
		if !prompted {
			if err := askUrApproval(ctx, cli, *approvalId); err != nil {
				return err
			}
			prompted = true
		}
		if settings.ApprovalWaitTimeout <= waited {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("approval %s is still pending: run this again once it is decided", approvalId)}
		}
		if err := urBridgeWait(ctx, settings.ApprovalPollInterval); err != nil {
			return err
		}
		waited += max(settings.ApprovalPollInterval, time.Millisecond)
	}
}

// Calls tls.publish until it has published, confirmed where the person confirmed its routes and invites. The rules
// saved once are unchanged after, and what became of them is printed once.
func callUrBridgePublicTls(ctx context.Context, cli *urCli, params *sidecar.DaemonTlsPublishParams, confirmed bool) (*sidecar.DaemonTlsPublishReply, error) {
	rulesPrinted := false
	var reply *sidecar.DaemonTlsPublishReply
	err := waitUrBridgePublicTls(ctx, cli, func() (*sidecar.Id, error) {
		reply = &sidecar.DaemonTlsPublishReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsPublish, params, confirmed, reply); err != nil {
			return nil, err
		}
		if reply.Rules != "" && !rulesPrinted {
			printUrBridgePublicTlsRules(cli, reply.Rules, reply.RoleRefused, params.Host)
			rulesPrinted = true
		}
		return reply.ApprovalId, nil
	})
	if err != nil {
		return nil, err
	}
	if reply.Publish == nil {
		return nil, errors.New("the daemon answered no publish")
	}
	return reply, nil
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
	if 0 < publish.OlderTlsSessionCount {
		cli.printf("older TLS  %d visitor sessions had no post-quantum protection, as the visitor's software lacks it\n", publish.OlderTlsSessionCount)
	}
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
		cli.printf("note: this publish has no open routes yet. %s opens them, or finishes an opening that was cut off\n", urBridgePublicTlsRulesCommand(publish))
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
	if reply.Publish.GrantId != "" {
		cli.printf("it comes back by itself each time ur runs again here; ur install-daemon starts ur with the computer\n")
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
	if strings.Contains(host, ".") {
		if name, err := urBridgeOwnLive(ctx, cli, network, host); err != nil {
			return err
		} else if name != nil {
			params.Key = name.Key
		}
	}
	// it opens nothing that the person's yes to the publish didn't
	if err := cli.callDaemon(ctx, sidecar.TlsMethodNameLink, params, false, reply); err != nil {
		return err
	}
	if reply.Name == nil || reply.Name.Link == "" {
		return errors.New("the daemon answered no link")
	}
	cli.printf("the link before it has ended\n")
	link := reply.Name.Link
	if own := reply.Name.Own; own != nil && own.Host == urBridgeOwnName(host) && own.Link != "" {
		link = own.Link
	}
	printUrBridgePublicTlsLink(cli, link)
	return nil
}

// This device's live publish of name, nil for none.
func urBridgePublicTlsHere(ctx context.Context, cli *urCli, network string, name string) (*sidecar.DaemonTlsPublishStatus, error) {
	reply := &sidecar.DaemonTlsStatusReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsStatus, &sidecar.DaemonTlsStatusParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	for _, publish := range reply.Publishes {
		if strings.EqualFold(publish.Name, name) {
			return publish, nil
		}
	}
	return nil, nil
}

// Whether a change of publish's sign-in can open routes while it serves: over http, under a requested grant of its own,
// for an audience that signs visitors in.
func urBridgePublicTlsOpensLive(publish *sidecar.DaemonTlsPublishStatus) bool {
	switch publish.Audience {
	case sidecar.TlsPublishAudienceMembers, sidecar.TlsPublishAudienceMembersDevice, sidecar.TlsPublishAudienceAccounts, sidecar.TlsPublishAudienceInvited:
		return publish.AppMode == sidecar.TlsPublishAppModeHttp && publish.GrantId != ""
	}
	return false
}

// Whether err, from tls.set_sign_in, says that no grant with open routes came of it. closed is whether the network's
// rules gave the name none before. Any other failure, a call cut off or an answer lost, may have left one standing.
func urBridgePublicTlsStaysClosed(err error, closed bool) bool {
	refused := (*sidecar.DaemonRpcError)(nil)
	if !errors.As(err, &refused) {
		return false
	}
	says := func(reason error) bool {
		return strings.Contains(refused.Message, reason.Error())
	}
	if says(sidecar.ErrApprovalDenied) || says(sidecar.ErrSidecarEffectNotDone) {
		return true
	}
	return closed && says(sidecar.ErrTlsRefileRefused) && !says(sidecar.ErrTlsRefileChanged)
}

// Opens the routes that publish's table opens, while it serves: its grant is asked anew with open routes, and all else
// as it stands. The approval is the publish's own kind, so no route opens here on the yes to the table alone. Asked
// again after an answer was lost, the daemon finishes that opening. closed is urBridgePublicTlsStaysClosed's.
func openUrBridgePublicTlsRoutes(ctx context.Context, cli *urCli, network string, publish *sidecar.DaemonTlsPublishStatus, closed bool) error {
	params := &sidecar.DaemonTlsSetSignInParams{
		Network: network, Name: publish.Name, Audience: publish.Audience, VisitorPays: publish.VisitorPays, OpenRoutes: true,
	}
	var reply *sidecar.DaemonTlsSetSignInReply
	// the daemon's last answer is that the approval is waited for, under which nothing is filed
	waits := false
	err := waitUrBridgePublicTls(ctx, cli, func() (*sidecar.Id, error) {
		waits = false
		reply = &sidecar.DaemonTlsSetSignInReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsSetSignIn, params, true, reply); err != nil {
			return nil, err
		}
		waits = reply.ApprovalId != nil
		return reply.ApprovalId, nil
	})
	if err == nil && (reply.Publish == nil || !reply.Publish.OpenRoutes) {
		err = errors.New("the daemon answered no open routes")
	}
	switch {
	case err == nil:
	case waits || urBridgePublicTlsStaysClosed(err, closed):
		cli.printf("note: nothing is open yet, so every route requires sign-in. To ask again, run the same command\n")
		return err
	default:
		cli.printf("note: the optional and public routes may be open now. To finish or to see why not, run the same command again\n")
		return err
	}
	cli.printf("open routes  yes; %s stayed up, and ends when it would have\n", reply.Publish.Url)
	return nil
}

// --rules: the endpoint's routes or invites alone, on the person's yes, through the Confirm methods tls.set_routes and
// tls.set_invites, and on the device that publishes the name its grant for the routes they open. A device that is no
// config writer exits 1, having saved nothing, unless it publishes the name and the table stands as asked already.
func runUrBridgePublicTlsRules(ctx context.Context, cli *urCli, network string, host string, port int, routeTexts []string, inviteTexts []string, noInvites bool) error {
	if host == "" || len(routeTexts) == 0 && len(inviteTexts) == 0 && !noInvites {
		return urBridgePublicTlsRefusal("--rules takes a host and --route, --invite or --no-invites")
	}
	if noInvites && 0 < len(inviteTexts) {
		return urBridgePublicTlsRefusal("--no-invites empties the list, so it takes no --invite")
	}
	routes, err := parseUrBridgePublicTlsRoutes(routeTexts)
	if err != nil {
		return err
	}
	invites, err := parseUrBridgePublicTlsInvites(inviteTexts)
	if err != nil {
		return err
	}
	if noInvites {
		invites = []string{}
	}
	name := urBridgePublicTlsName(host, port)
	opens := urBridgePublicTlsRoutesOpen(routes)
	if opens {
		cli.printf("optional and public routes let visitors in without signing in. If %s has open routes already, these open at once, without another question. If not, and this device publishes it, you're asked to approve that next, and it stays up\n", name)
	}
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
		if result.Rules == sidecar.TlsSignInRulesNotConfigWriter && opens && invites == nil {
			// an admin's device may have saved this very table: then only the grant is missing, which is this device's
			publish, err := urBridgePublicTlsHere(ctx, cli, network, name)
			if err != nil {
				return err
			}
			if publish != nil && urBridgePublicTlsOpensLive(publish) && urBridgePublicTlsRoutesEqual(publish.Routes, routes) {
				printUrBridgePublicTlsRules(cli, sidecar.TlsSignInRulesUnchanged, false, host)
				if publish.OpenRoutes {
					return nil
				}
				return openUrBridgePublicTlsRoutes(ctx, cli, network, publish, false)
			}
		}
		if result.RoleRefused {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("%s Nothing was saved", urAclPolicyRoleText)}
		}
		if result.Rules == sidecar.TlsSignInRulesNotConfigWriter {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("this device is no config writer, so nothing was saved: an admin's device must set the rules of %s", name)}
		}
		grantNeeded = grantNeeded || result.GrantNeeded
	}
	printUrBridgePublicTlsRules(cli, results[len(results)-1].Rules, false, host)
	if !opens {
		return nil
	}
	publish, err := urBridgePublicTlsHere(ctx, cli, network, name)
	if err != nil {
		return err
	}
	switch {
	case publish != nil && !publish.OpenRoutes && urBridgePublicTlsOpensLive(publish):
		// also where the network's rules open them already: an opening whose answer was lost, which this publish has yet to
		// take up
		return openUrBridgePublicTlsRoutes(ctx, cli, network, publish, grantNeeded)
	case !grantNeeded:
		return nil
	case publish == nil:
		cli.printf("note: the name's grant carries no open routes, so every route requires sign-in until you run the same command on the device that publishes it\n")
		return nil
	}
	cli.printf("note: the name's grant carries no open routes, and this one can't change while the name is up. To open them, stop the name and publish it again with --sign-in\n")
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

// Why a name isn't open yet, and what opens it.
func urBridgePublicTlsWaits(waits string, port int) string {
	switch waits {
	case sidecar.TlsNameWaitsNetwork:
		return "ur hasn't read the network's rules since it started. It opens by itself after that"
	case sidecar.TlsNameWaitsPortClosed:
		return fmt.Sprintf("nothing listens on port %d. It opens by itself once its program does", port)
	case sidecar.TlsNameWaitsChanged:
		return fmt.Sprintf("port %d has another program than the one you approved, or one that ur can't tell from it. To give the name to this one, stop it and publish again", port)
	case sidecar.TlsNameWaitsPlan:
		return "the network's plan doesn't let it be open now. It opens by itself once the plan does"
	case sidecar.TlsNameWaitsRules:
		return "the network's rules don't let it be open now. It opens by itself once they do"
	case sidecar.TlsNameWaitsTaken:
		return "another device has the name. It opens by itself once the name is free"
	case sidecar.TlsNameWaitsCertificate:
		return "it has no certificate yet. ur tries again by itself"
	}
	return "it couldn't be opened yet. ur tries again by itself"
}

func runUrBridgePublicTlsStatus(ctx context.Context, cli *urCli, network string) error {
	reply := &sidecar.DaemonTlsStatusReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTlsStatus, &sidecar.DaemonTlsStatusParams{Network: network}, false, reply); err != nil {
		return err
	}
	if len(reply.Publishes)+len(reply.Waiting) == 0 {
		cli.printf("no publishes\n")
	}
	for _, name := range reply.Waiting {
		cli.printf("waits      %s  %s\n", sidecar.HarnessSanitizeLine(name.ServerName), urBridgePublicTlsWaits(name.Waits, name.Port))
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
	return printUrBridgeOwnPages(ctx, cli, network)
}
