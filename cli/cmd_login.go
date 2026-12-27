// ur login (§5.6, §7.8, D-TEAM-7): TEAM-M1-08's ur-cli mints a single-use, user-owned auth key of at most 5 min in
// this process, never through the daemon or MCP; ur drops the OAuth token at once, hands the key to the daemon over
// the control socket, and then offers to register a presence key through §16's hook. ur-cli is urcli_login.go's
// (C-14). --device gets the same key by RFC 8628's device grant, for a host with no browser (cmd_login_device.go), which
// ur takes by itself over SSH and where there is no screen (urcli_where.go).
// --recover is CORE-M2-06's code-only recovery (cmd_login_recover.go). Into a further network, the daemon enrolls one
// more Sidecar beside the others (CORE-M6-01); --network re-enrolls a network it holds by name. On a paired daemon
// (CORE-M8-02) ur login unpairs: the top-level client it enrolls is the next generation, and the child goes. It asks
// first, and offers the app of a computer that isn't set up yet, since the two then count as one device
// (cmd_login_app.go). On a
// Community island's first device ur login first offers to bind the member's existing recovery code (D-CORE-25). A
// further device is told how it gets in, with the safety number to compare (cmd_status_standing.go). Into a network
// whose keys this device lost it asks to start over first (cmd_login_start_over.go). With --invite the person joins a
// Team by its link, beside any other network here, and the device asks to be let in (cmd_login_invite.go).

package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "login",
		usage:   "  ur login [--invite=<link>] [--replace] [--separate] [--network=<name>] [--device]\n  ur login --recover [--network=<name>]",
		summary: "log in with URnetwork and enroll this device's sidecar",
		run:     runUrLogin,
	})
}

func runUrLogin(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if recover, _ := options.Bool("--recover"); recover {
		return runUrLoginRecover(ctx, cli, options)
	}
	login := cli.login
	if device, _ := options.Bool("--device"); device {
		login = cli.loginDevice
	}
	if login == nil {
		return errUrNoLogin
	}
	replace, _ := options.Bool("--replace")
	network, _ := options.String("--network")
	invite := (*urLoginInvite)(nil)
	if link := urOptionString(options, "--invite"); link != "" {
		if replace || network != "" {
			return errors.New("--invite joins a Team as a new device, so it goes with neither --replace nor --network")
		}
		parsed, err := newUrLoginInvite(link)
		if err != nil {
			return err
		}
		defer parsed.erase()
		goesOn, err := cli.reviewInvite(ctx, cli, parsed)
		if err != nil {
			return err
		}
		if !goesOn {
			// an error, so that ur setup ends here too
			return errors.New("you said no, so no team was joined")
		}
		invite = parsed
	}
	if done, err := urLoginThroughApp(ctx, cli, options, invite); done || err != nil {
		return err
	}
	var lost *urNetworkStatus
	var err error
	if invite == nil {
		// a Team's device is a new one, beside any network whose keys this device lost
		lost, err = confirmUrStartOver(ctx, cli, network)
		if err != nil {
			return err
		}
	}
	if cli.loginNetwork, err = urLoginNetwork(ctx, cli, lost, network); err != nil {
		return err
	}
	authKey, drop, err := login(ctx, cli, invite)
	// the OAuth token goes before anything else runs: only the single-use key outlives it
	if drop != nil {
		drop()
	}
	if err != nil {
		return err
	}
	if lost != nil {
		if err := startUrOver(ctx, cli, lost); err != nil {
			return err
		}
		network = lost.NetworkId.String()
	}
	params := &urEnrollParams{AuthKey: authKey, Replace: replace, Network: network}
	if invite != nil {
		params.Anchor = invite.anchor()
	}
	enrolled, err := enrollThroughDaemon(ctx, cli, params)
	if invite != nil && isUrInviteOfAnotherNetwork(err) {
		return fmt.Errorf("%w. Tell the person who invited you", errUrInviteNetwork)
	}
	if err != nil {
		return err
	}
	if invite != nil {
		if err := invite.askToJoin(ctx, cli, enrolled.NetworkId); err != nil {
			return err
		}
	}
	if enrolled.NetworkId != nil {
		// a daemon that hosts another network too refuses an offer that names none
		network = enrolled.NetworkId.String()
	}
	admission := printUrLoginNetwork(ctx, cli)
	if admission != nil {
		network = admission.NetworkId.String()
	}
	// a further device waits to be let in, and its person compares the number it shows (§5.6's genesis row)
	standing := showUrLoginStanding(ctx, cli, enrolled.NetworkId)
	if invite != nil {
		cli.printf("The person who invited you lets this device in, once you've both compared its safety number.\n")
	}
	// the device is signed in from here on: a mistyped code or a cancelled key prompt never keeps from the person that it
	// waits and which number to compare
	offerErr := offerUrLogin(ctx, cli, network, standing)
	if admission != nil && (admission.ApproveSafetyNumber != "" || standing == nil && (enrolled.NetworkId == nil || admission.Waiting)) {
		// the standing said the rest already
		printUrLoginWait(cli, admission)
	}
	return offerErr
}

// The network a login is into, which its sign-in must be for: the lost one it starts over, or the one named; nil for a
// login into whichever network the person signs in to. A key made in another would open nothing here, after the start
// over had already gone (cmd_admin_same_network.go).
func urLoginNetwork(ctx context.Context, cli *urCli, lost *urNetworkStatus, named string) (*urAdminNetwork, error) {
	if lost != nil {
		return &urAdminNetwork{networkId: lost.NetworkId, name: lost.Name}, nil
	}
	if named == "" {
		return nil, nil
	}
	network, err := cli.adminNetwork(ctx, named, false)
	if err != nil {
		return nil, fmt.Errorf("nobody was signed in: %w", err)
	}
	return network, nil
}

// What a login into network offers once its device is enrolled and stands where standing says. An error says that the
// sign-in itself stands, and what to run for the rest: a second ur login would only be refused.
func offerUrLogin(ctx context.Context, cli *urCli, network string, standing *urNetworkStanding) error {
	// D-CORE-25: an island's first device offers the member's existing recovery code before any new one
	if err := offerUrRecoveryCode(ctx, cli, network, standing); err != nil {
		return fmt.Errorf("this device is signed in, but your recovery code was not bound here: %w. To try again, run ur keychain recovery-bind%s", err, urNetworkHint(ctx, cli, network))
	}
	if cli.offerPresenceKey != nil {
		if err := cli.offerPresenceKey(ctx, cli, network); err != nil {
			return fmt.Errorf("this device is signed in, but no presence key was registered: %w. To try again, run ur keys add-presence%s", err, urNetworkHint(ctx, cli, network))
		}
	}
	return nil
}

// The option that names network in a command ur tells a person to run, empty where the daemon hosts no other: the only one
// needs no name.
func urNetworkHint(ctx context.Context, cli *urCli, network string) string {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil || network == "" || len(status.Networks) < 2 {
		return ""
	}
	return " --network=" + network
}
