// ur admin mail disable (§15.15's POST /mail/disable; owner decision 1166): mail off for the whole network, where
// `ur mail disable` turns it off on this device alone; and ur admin mail enable, which turns it on again (POST
// /mail/enable-again; owner decision 1257), as no device's own ur mail enable does after that.
//
//	ur admin mail disable [--network=<network>] [--device]
//	ur admin mail enable [--network=<network>] [--device]
//
// Each says what it does, naming the network's custom domains, whose MX is in their owner's DNS, asks on /dev/tty, and runs
// the one command with an admin token a person approves in the browser, which names the network it is for (urAdminRun).
// The daemon refuses a caller with a harness process among its ancestors before anything is asked, by the pid it read off
// the socket, no MCP tool reaches it, and the server takes the command from no device's or agent's token. The daemon then
// reads the network's status again, so this device stops or starts receiving at once and the others at their next read.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The daemon's answer to either command before anything is asked.
const urMethodAdminMailPlan = "admin.mail.disable_plan"

var _ = registerUrAdminPart(&urAdminPart{
	word:  "mail",
	usage: []string{"  ur admin mail disable [--network=<network>] [--device]", "  ur admin mail enable [--network=<network>] [--device]"},
	run:   runUrAdminMail,
})

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminMailMethods)
}

// A mail target that can tell a harness's call from a person's.
type urAdminMailTarget interface {
	urMailTarget
	// Whether pid runs under a harness process of any network's run here.
	harnessCaller(ctx context.Context, pid int) bool
}

func (self *urDaemonNetwork) harnessCaller(ctx context.Context, pid int) bool {
	for _, hosted := range self.hosted() {
		if hosted.Sidecar.HarnessAncestor(ctx, pid) {
			return true
		}
	}
	return false
}

// What there is to turn off, or on again.
type urAdminMailPlanReply struct {
	Enabled bool `json:"enabled"`
	// An Owner or Admin turned it off for the whole network.
	TurnedOff bool `json:"turned_off,omitempty"`
	// The network's verified custom domains.
	CustomDomains []string `json:"custom_domains,omitempty"`
}

func urAdminMailMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urAdminMailTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodAdminMailPlan,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			if mail.harnessCaller(ctx, urCallPid(call)) {
				return nil, errors.New("ur admin mail is refused under a harness process")
			}
			client, err := mail.mailClient(params.Network)
			if err != nil {
				return nil, err
			}
			status, err := client.Status(ctx)
			if err != nil {
				return nil, err
			}
			if status.Network == nil {
				return nil, errors.New("the network's mail status could not be read, so nothing was changed")
			}
			return &urAdminMailPlanReply{Enabled: status.Network.Enabled, TurnedOff: !status.Network.TurnedOffTime.IsZero(), CustomDomains: status.Network.VerifiedDomains}, nil
		},
	}}
}

// What a person reads before the question.
func urAdminMailPlanLines(plan *urAdminMailPlanReply) []string {
	lines := []string{
		"Turn off mail for your whole network?",
		"  Mail to all its addresses is refused from then on, and codes sent to them don't arrive.",
		"  You may not get into accounts that send codes to these addresses.",
		"  Your addresses and saved mail stay, and work again when you turn it on.",
		"  Only an Owner or Admin of the network can do that, not its devices.",
	}
	if 0 < len(plan.CustomDomains) {
		lines = append(lines,
			"  Custom domains: "+strings.Join(plan.CustomDomains, ", "),
			"  Their MX records are in your own DNS: take them out there too. Until then, senders keep trying for days before they give up.",
		)
	}
	return lines
}

// What a person reads before the question whether to turn mail on again.
func urAdminMailAgainLines(plan *urAdminMailPlanReply) []string {
	lines := []string{
		"Turn mail on again for your whole network?",
		"  Its addresses take mail again. Each device that received it asks once more whether it may.",
		"  Mail to addresses outside URnetwork waits a day, as when mail was first turned on.",
	}
	if 0 < len(plan.CustomDomains) {
		lines = append(lines,
			"  Custom domains: "+strings.Join(plan.CustomDomains, ", "),
			"  If you took their MX records out of your own DNS, put them back there: ur mail records shows them.",
		)
	}
	return lines
}

// One of the two commands, as the person asked for it.
type urAdminMailCommand struct {
	path string
	// what a network has once the command ran
	enabled bool
	already string
	lines   func(plan *urAdminMailPlanReply) []string
	ask     string
	unread  string
	other   string
	done    string
}

var urAdminMailOff = &urAdminMailCommand{
	path: "/mail/disable", enabled: false, already: "mail is off already for the whole network",
	lines: urAdminMailPlanLines, ask: "turn mail off for the whole network?",
	unread: "mail is off for the network you approved it for; this device has not read that yet",
	other:  "mail is still on for this network: the browser approved it for another one, whose mail is off now",
	done:   "mail is off for the whole network; ur admin mail enable turns it on again",
}

var urAdminMailOn = &urAdminMailCommand{
	path: "/mail/enable-again", enabled: true, already: "mail is on already for the whole network",
	lines: urAdminMailAgainLines, ask: "turn mail on again for the whole network?",
	unread: "mail is on for the network you approved it for; this device has not read that yet",
	other:  "mail is still off for this network: the browser approved it for another one, whose mail is on now",
	done:   "mail is on again for the whole network",
}

func runUrAdminMail(ctx context.Context, cli *urCli, options docopt.Opts) error {
	command := urAdminMailOff
	if options["enable"] == true {
		command = urAdminMailOn
	}
	params := &urNetworkParams{Network: urOptionString(options, "--network")}
	plan := &urAdminMailPlanReply{}
	if err := cli.callDaemon(ctx, urMethodAdminMailPlan, params, false, plan); err != nil {
		return err
	}
	if plan.Enabled == command.enabled {
		cli.printf("%s\n", command.already)
		return nil
	}
	if command.enabled && !plan.TurnedOff {
		// nobody turned it off, so there is nothing to take back: the first time is a device's own enable
		return errors.New("mail was never turned on for this network: ur mail enable turns it on")
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range command.lines(plan) {
		fmt.Fprintln(tty, line)
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, command.ask)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	request, err := urAdminCommand("POST", command.path, nil)
	if err != nil {
		return err
	}
	if err := urAdminRun(ctx, cli, options, request, &struct{}{}); err != nil {
		return err
	}
	status := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, params, false, status); err != nil || !status.NetworkKnown {
		cli.printf("%s\n", command.unread)
		return nil
	}
	if status.Enabled != command.enabled {
		return errors.New(command.other)
	}
	cli.printf("%s\n", command.done)
	if status.OffHere && command.enabled {
		cli.printf("it is still off on this computer: ur mail enable turns it on here\n")
	}
	return nil
}
