// ur plan gateway turns a particular desktop harness's access to a personal
// plan on or off. A human reads the risk and confirms on the controlling tty.
package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The desktop form requires an explicit harness and action.
const urPlanGatewayUsage = "  ur plan gateway <id> --harness=<h> (on | off) [--network=<net>]"

// Keep the control call behind the daemon's same process-ancestry guard
// as connecting or ending an account. Installation never invokes it.
func init() {
	registerUrCommand(&urCommand{name: "plan", usage: urPlanUsage, summary: "manage a personal plan on this device", run: runUrPlan})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urPlanGatewayMethods)
}

// Host the method on network daemons only.
func urPlanGatewayMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	methods := sidecar.DaemonPlanMethods()
	for _, method := range methods {
		if !method.Confirm {
			continue
		}
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urConnectionsUnderHarness(ctx, call) || urSupportUnderHarness(ctx, running.daemon, call) {
				return nil, errUrConnectionsUnderHarness
			}
			return handler(ctx, call)
		}
	}
	return methods
}

// Show the exact warning accepted by the daemon before setting the switch.
func runUrPlanGateway(ctx context.Context, cli *urCli, options docopt.Opts) error {
	args := &sidecar.DaemonPlanGatewayParams{Network: urOptionString(options, "--network"), Plan: urOptionString(options, "<id>"), Harness: urOptionString(options, "--harness"), On: urOptionBool(options, "on")}
	warning, err := sidecar.PlanGatewayWarning(args.Plan, args.Harness)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Turn off %s access to your %s plan on this device?", args.Harness, args.Plan)
	if args.On {
		args.Warning = warning
		question = warning + " Turn on access on this device?"
	}
	yes, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errors.New("plan access is unchanged")
	}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanGateway, args, true, &struct{}{}); err != nil {
		return err
	}
	can := "can no longer use"
	if args.On {
		can = "can now use"
	}
	cli.printf("%s %s %s on this device.\n", args.Harness, can, args.Plan)
	return nil
}
