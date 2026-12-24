// ur admin mail disable (§15.15's POST /mail/disable; owner decision 1166): mail off for the whole network, where
// `ur mail disable` turns it off on this device alone.
//
//	ur admin mail disable [--network=<network>] [--device]
//
// It says what stops, naming the network's custom domains, whose MX is in their owner's DNS, asks on /dev/tty, and runs
// the one command with an admin token a person approves in the browser, which names the network it is for (urAdminRun).
// The daemon refuses a caller with a harness process among its ancestors before anything is asked, by the pid it read off
// the socket, no MCP tool reaches it, and the server takes the command from no device's or agent's token. The daemon then
// reads the network's status again, so this device stops receiving at once and the others at their next read.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMethodAdminMailPlan = "admin.mail.disable_plan"

var _ = registerUrAdminPart(&urAdminPart{
	word:  "mail",
	usage: []string{"  ur admin mail disable [--network=<network>] [--device]"},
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

// What there is to turn off.
type urAdminMailPlanReply struct {
	Enabled bool `json:"enabled"`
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
				return nil, errors.New("ur admin mail disable is refused under a harness process")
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
				return nil, errors.New("the network's mail status could not be read, so nothing was turned off")
			}
			return &urAdminMailPlanReply{Enabled: status.Network.Enabled, CustomDomains: status.Network.VerifiedDomains}, nil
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
	}
	if 0 < len(plan.CustomDomains) {
		lines = append(lines,
			"  Custom domains: "+strings.Join(plan.CustomDomains, ", "),
			"  Their MX records are in your own DNS: take them out there too. Until then, senders keep trying for days before they give up.",
		)
	}
	return lines
}

func runUrAdminMail(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urNetworkParams{Network: urOptionString(options, "--network")}
	plan := &urAdminMailPlanReply{}
	if err := cli.callDaemon(ctx, urMethodAdminMailPlan, params, false, plan); err != nil {
		return err
	}
	if !plan.Enabled {
		cli.printf("mail is off already for the whole network\n")
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range urAdminMailPlanLines(plan) {
		fmt.Fprintln(tty, line)
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, "turn mail off for the whole network?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	command, err := urAdminCommand("POST", "/mail/disable", nil)
	if err != nil {
		return err
	}
	if err := urAdminRun(ctx, cli, options, command, &struct{}{}); err != nil {
		return err
	}
	status := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, params, false, status); err != nil || !status.NetworkKnown {
		cli.printf("mail is off for the network you approved it for; this device has not read that yet\n")
		return nil
	}
	if status.Enabled {
		return errors.New("mail is still on for this network: the browser approved it for another one, whose mail is off now")
	}
	cli.printf("mail is off for the whole network; ur mail enable turns it on again\n")
	return nil
}
