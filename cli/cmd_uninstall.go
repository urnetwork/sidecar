// ur uninstall removes the selected user or project installs in one approval. The gateway-only
// form restores the default and revokes grants while leaving ordinary configuration in place.

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Registers both forms under one command, so --gateway always selects the gateway-only removal.
func init() {
	registerUrCommand(&urCommand{
		name:    "uninstall",
		usage:   "  ur uninstall [<harness>...] [--project] [--all] [--yes] [--dry-run]\n  ur uninstall <harness> --gateway",
		summary: "remove selected installs and keep data, or with --gateway remove only the gateway settings",
		run:     runUrUninstall,
	})
}

// Selects the form docopt parsed.
func runUrUninstall(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionBool(options, "--gateway") {
		return runUrUninstallGateway(ctx, cli, options)
	}
	return runUrUninstallWhole(ctx, cli, options)
}

// Previews and confirms removal of the sealed gateway before trying to revoke the grant.
func runUrUninstallGateway(ctx context.Context, cli *urCli, options docopt.Opts) error {
	harness := urInstallNames(options)[0]
	// a harness with no gateway settings to take out, or no harness at all, is refused before any state is read
	if err := mcp.HarnessGatewayRefusal(harness); err != nil {
		return err
	}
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
	unreadable, err := urUnreadableInstalls(cli, stateDirectory, "", []string{harness})
	if err != nil {
		return err
	}
	if err := unreadable[harness]; err != nil {
		return err
	}
	unfinished, _, err := urUnfinishedInstalls(cli, stateDirectory, home, "", []string{harness})
	if err != nil {
		return err
	}
	if 0 < len(unfinished) {
		return fmt.Errorf("nothing changed. %s stopped before its end: %s puts it back", unfinished[0].name(), unfinished[0].command(cli))
	}
	plan, err := mcp.PlanHarnessGatewayUninstall(&mcp.HarnessGatewayUninstallArgs{
		Harness:        harness,
		Home:           home,
		Instance:       cli.instance,
		StateDirectory: stateDirectory,
		UrPath:         urPath,
		Ingest:         cli.ingest,
	})
	if err != nil {
		return err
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
	cli.printf("the gateway's settings are out of %s. Any existing MCP entry, hooks and skill stay installed. The remaining config seal is %s.\n", harness, plan.Seal.ConfigSha256)
	for _, line := range urUninstallHarnessRevoke(ctx, cli, plan.Gateway.NetworkId, harness, plan.Gateway.Agent) {
		cli.printf("%s\n", line)
	}
	return nil
}

// Revokes harness's grants for the sealed network and agent, answering what it did.
func urUninstallHarnessRevoke(ctx context.Context, cli *urCli, networkId sidecar.Id, harness string, agent string) []string {
	label := agent
	if label == "" {
		label = harness
	}
	listed := &sidecar.GatewayGrantsReply{}
	params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionList, Network: networkId.String()}
	listErr := callUrUninstallGatewayGrants(ctx, cli, params, listed)
	if listErr != nil || len(listed.Unread) != 0 {
		detail := strings.Join(listed.Unread, ", ")
		if listErr != nil {
			detail = listErr.Error()
		}
		return []string{
			fmt.Sprintf("gateway grant cleanup is unresolved for %s, agent %s, network %s. The grants did not read, so none was revoked (%s).",
				harness, label, networkId, detail),
			fmt.Sprintf("Once the grants can be read, use ur --instance=%s gateway grants --network=%s to find the matching grant, then ur --instance=%s gateway grants revoke <grant>.",
				cli.instance, networkId, cli.instance),
		}
	}
	lines := []string{}
	for _, view := range listed.Grants {
		if view == nil || view.NetworkId != networkId {
			continue
		}
		grant := view.Grant
		if grant == nil || grant.Harness != harness || grant.AgentLabel != label {
			continue
		}
		grantId := grant.GrantId
		reply := &sidecar.GatewayGrantsReply{}
		params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionRevoke, GrantId: &grantId}
		if err := callUrUninstallGatewayGrants(ctx, cli, params, reply); err != nil || !reply.Revoked {
			lines = append(lines, fmt.Sprintf("grant %s was not revoked. Run ur --instance=%s gateway grants revoke %s.",
				grantId, cli.instance, grantId))
			continue
		}
		lines = append(lines, fmt.Sprintf("revoked    grant %s and its tokens", grantId))
	}
	return lines
}

// Calls gateway.grants on the instance's running daemon without starting it.
func callUrUninstallGatewayGrants(ctx context.Context, cli *urCli, params *sidecar.GatewayGrantsParams, reply *sidecar.GatewayGrantsReply) error {
	callCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	defer cancel()
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		return err
	}
	client, err := cli.dialDaemon(callCtx, socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(callCtx, sidecar.DaemonMethodGatewayGrants, params, false, reply)
}
