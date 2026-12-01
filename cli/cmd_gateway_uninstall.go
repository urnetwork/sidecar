// ur uninstall-harness <harness> (DESIGN-COMPUTE §8.8; GW-M12-07): takes the gateway's settings out of a harness's own
// files again. What ur install-harness <h> --default replaced in the harness's own config is restored byte for byte,
// from the values the install kept; the gateway's own files are removed; the harness's install is sealed again without
// the gateway, so the daemon's config check holds what stays; and the harness's gateway grant on the network the
// install sealed is revoked with its tokens. The change is shown as a diff and written once the person confirms on
// /dev/tty.
//
// ur's MCP entry, hooks and recURd skill stay installed: they are the harness's install whatever its models, and the
// gateway only added the model calls (§8.8). A file changed since the diff was shown stops the write before the seal.
// The grant is revoked through the instance's daemon; where none answers, the command names ur gateway grants revoke.
//
// An install whose gateway is the harness's default asks no mail and calendar ask (DESIGN-COMPUTE §23.5; mcp's
// harness_install_mail.go), so where the default this takes away was the gateway's and the seal holds no answer, the
// harness calls its own model from then on and was never asked. Then the uninstall asks the install's question on
// /dev/tty, once the plan stands and before the diff, as ur install-harness asks it (QD-1528): the answer is planned
// into the harness's files, a no leaving mail_list, mail_read and calendar_list out of its MCP entry, shown in the diff
// and sealed, so a later install carries it. A seal holding an answer is asked nothing. With no terminal to ask on,
// nothing changes and the gateway stays the default, as an install with no terminal writes nothing, and the command
// says to run it at one to be asked. A no for a harness whose settings cannot leave the tools out changes nothing, as
// it installs nothing (no such harness takes the gateway's default at this release).

package main

import (
	"context"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "uninstall-harness",
		usage:   "  ur uninstall-harness <harness>",
		summary: "take the local gateway's settings out of a harness, restoring what --default replaced",
		run:     runUrUninstallHarness,
	})
}

func runUrUninstallHarness(ctx context.Context, cli *urCli, options docopt.Opts) error {
	harness := urOptionString(options, "<harness>")
	urPath, err := urHarnessExecutable()
	if err != nil {
		return fmt.Errorf("ur's own path: %w", err)
	}
	home, err := urHarnessHome()
	if err != nil {
		return fmt.Errorf("the home directory: %w", err)
	}
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return err
	}
	args := &mcp.HarnessGatewayUninstallArgs{
		Harness:        harness,
		Home:           home,
		StateDirectory: stateDirectory,
		UrPath:         urPath,
		Ingest:         cli.ingest,
	}
	plan, err := mcp.PlanHarnessGatewayUninstall(args)
	if err != nil {
		return err
	}
	// the mail and calendar ask, where the default this takes away was the gateway's and the seal holds no answer
	if ask := plan.MailAsk; ask != nil {
		allowed, err := confirmOnTty(cli, ask.Question())
		if err != nil {
			return fmt.Errorf("nothing changed: once the gateway is out, %s calls its own model, so ur uninstall-harness %s asks on the terminal whether it may read your mail and calendars: run it at a terminal to be asked (%w)",
				ask.Name, harness, err)
		}
		if !allowed && !ask.LeavesOut {
			cli.printf("nothing changed: %s's settings cannot leave ur's mail and calendar tools out of its MCP entry, so the gateway stays its default while ur is installed in it\n", ask.Name)
			return nil
		}
		args.Mail = mcp.McpHarnessMailWithhold
		if allowed {
			args.Mail = mcp.McpHarnessMailAllow
		}
		plan, err = mcp.PlanHarnessGatewayUninstall(args)
		if err != nil {
			return err
		}
	}
	if diff := plan.Diff(); diff != "" {
		fmt.Fprint(cli.stdout, diff)
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("take the gateway's settings out of %s's files and revoke its grant?", harness))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := plan.Write(); err != nil {
		return err
	}
	cli.printf("the gateway's settings are out of %s; ur's MCP entry, hooks and skill stay installed, sealed as %s\n", harness, plan.Seal.ConfigSha256)
	for _, line := range urUninstallHarnessRevoke(ctx, cli, plan.Gateway.NetworkId.String(), harness, plan.Gateway.Agent) {
		cli.printf("%s\n", line)
	}
	return nil
}

// Revokes harness's grant for agent's label on network, a network id, answering what it did.
func urUninstallHarnessRevoke(ctx context.Context, cli *urCli, network string, harness string, agent string) []string {
	label := agent
	if label == "" {
		label = harness
	}
	listed := &sidecar.GatewayGrantsReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionList, Network: network}, false, listed); err != nil {
		return []string{fmt.Sprintf("the gateway's grants did not read, so none was revoked: ur gateway grants lists them and ur gateway grants revoke <grant> revokes one (%s)", err)}
	}
	lines := []string{}
	for _, view := range listed.Grants {
		grant := view.Grant
		if grant == nil || grant.Harness != harness || grant.AgentLabel != label {
			continue
		}
		grantId := grant.GrantId
		reply := &sidecar.GatewayGrantsReply{}
		params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionRevoke, GrantId: &grantId}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, params, false, reply); err != nil || !reply.Revoked {
			lines = append(lines, fmt.Sprintf("grant %s was not revoked: ur gateway grants revoke %s", grantId, grantId))
			continue
		}
		lines = append(lines, fmt.Sprintf("revoked    grant %s and its tokens", grantId))
	}
	return lines
}
