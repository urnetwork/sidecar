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
// further device is told how it gets in, with the safety number to compare (cmd_status_standing.go). With --invite the
// person joins a Team by its link, and the device asks to be let in (cmd_login_invite.go).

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
		usage:   "  ur login [--invite=<link>] [--replace] [--separate] [--network=<name>] [--device]\n  ur login --recover",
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
	invite := (*urLoginInvite)(nil)
	if link := urOptionString(options, "--invite"); link != "" {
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
	replace, _ := options.Bool("--replace")
	network, _ := options.String("--network")
	authKey, drop, err := login(ctx, cli, invite)
	// the OAuth token goes before anything else runs: only the single-use key outlives it
	if drop != nil {
		drop()
	}
	if err != nil {
		return err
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
	// a further device waits to be let in, and its person compares the number it shows (§5.6's genesis row)
	standing := showUrLoginStanding(ctx, cli, enrolled.NetworkId)
	if invite != nil {
		cli.printf("The person who invited you lets this device in, once you've both compared its safety number.\n")
	}
	if err := offerUrRecoveryCode(ctx, cli, standing); err != nil {
		return err
	}
	if cli.offerPresenceKey != nil {
		return cli.offerPresenceKey(ctx, cli)
	}
	return nil
}
