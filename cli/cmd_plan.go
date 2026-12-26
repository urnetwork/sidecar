// ur plan on a desktop. Authorization pages and user codes go straight
// to the controlling terminal. Confirmation never comes from standard input.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// A login is named by the service. Neither a URL nor account credentials
// are accepted in command arguments.
const urPlanUsage = "  ur plan ls [--json] [--network=<net>]\n" +
	"  ur plan connect (chatgpt | grok) [--network=<net>]\n" +
	"  ur plan connect google [--on=<machine>] [--network=<net>]\n" +
	"  ur plan disconnect <id> [--on=<machine>] [--network=<net>]\n" +
	"  ur plan replace <id> [--network=<net>]\n" +
	"  ur plan enclave <enclave-id> (on | off) [--network=<net>]\n" + urPlanGatewayUsage

// Whether this build starts a plan's sign-in at all. Tests replace it.
var urPlanSignInOn = func() bool {
	return sidecar.DefaultPlanSettings().SignInOn
}

// The daemon and UI share one account projection.
func runUrPlan(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if (urOptionBool(options, "connect") || urOptionBool(options, "replace")) && !urPlanSignInOn() {
		// said before anything is asked: no notice, no disclosure, no question. The daemon refuses the same act by itself
		return sidecar.ErrPlanSigninDark
	}
	if urOptionBool(options, "enclave") {
		return runUrPlanEnclave(ctx, cli, options)
	}
	if urOptionBool(options, "gateway") {
		return runUrPlanGateway(ctx, cli, options)
	}
	args := &sidecar.DaemonPlanParams{Network: urOptionString(options, "--network")}
	if urOptionBool(options, "ls") {
		views := []*sidecar.PlanView{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanList, args, false, &views); err != nil {
			return err
		}
		if urOptionBool(options, "--json") {
			return printUrComputeJson(cli, views)
		}
		if len(views) == 0 {
			cli.printf("No personal plans connected.\n")
		}
		for _, view := range views {
			state := string(view.State)
			if machine := view.Managed; machine != nil {
				cli.printf("google  %s  %s  version %s  running %d  queued %d\n", sidecar.HarnessSanitizeLine(machine.ManagedHost), sidecar.HarnessSanitizeLine(machine.Account), sidecar.HarnessSanitizeLine(machine.Version), machine.Running, machine.Queued)
				for _, limit := range machine.Limits {
					cli.printf("  %s  %.0f%% of %s left, resets %s\n", sidecar.HarnessSanitizeLine(limit.Group), 100*limit.Left, sidecar.HarnessSanitizeLine(limit.Window), limit.Resets.UTC().Format(time.RFC3339))
				}
				if machine.Credits {
					cli.printf("AI credits on: Google charges them past your plan's limit\n")
				}
				if machine.Workspace {
					cli.printf("Your administrator sets the data terms for this Workspace account.\n")
				}
				if view.Waiting != "" {
					cli.printf("  %s\n", sidecar.HarnessSanitizeLine(view.Waiting))
				}
				continue
			}
			if view.Waiting != "" {
				state += " " + view.Waiting
			}
			if view.Limit != nil {
				state += " until " + time.UnixMilli(view.Limit.ResetAtMs).UTC().Format(time.RFC3339)
			}
			cli.printf("%s  %s  %s  exit %s  harnesses %s\n", sidecar.HarnessSanitizeLine(view.Id), sidecar.HarnessSanitizeLine(view.Account),
				sidecar.HarnessSanitizeLine(state), sidecar.HarnessSanitizeLine(string(view.Exit)), sidecar.HarnessSanitizeLine(strings.Join(view.Harnesses, ", ")))
		}
		return nil
	}
	args.Id = urOptionString(options, "<id>")
	if urOptionBool(options, "chatgpt") {
		args.Id = sidecar.PlanIdChatGpt
	}
	if urOptionBool(options, "grok") {
		args.Id = sidecar.PlanIdGrok
	}
	if urOptionBool(options, "google") {
		args.Id = sidecar.PlanIdGoogle
	}
	args.Host = urOptionString(options, "--on")
	if args.Id == sidecar.PlanIdGoogle && !urOptionBool(options, "replace") {
		return runUrPlanGoogle(ctx, cli, args, urOptionBool(options, "disconnect"))
	}
	if args.Host != "" {
		return errors.New("only Google AI uses a connected machine")
	}
	if args.Id != sidecar.PlanIdChatGpt && args.Id != sidecar.PlanIdGrok {
		return errors.New("a plan is chatgpt or grok")
	}
	switch {
	case urOptionBool(options, "disconnect"):
		if err := urPlanConfirm(cli, "Disconnect "+args.Id+" on all your devices?"); err != nil {
			return err
		}
		var ended sidecar.PlanEnded
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanDisconnect, args, true, &ended); err != nil {
			return err
		}
		cli.printf("Disconnected %s.\n", args.Id)
		if ended.How == sidecar.PlanEndPage {
			cli.printf("Remove the app on the company's connected apps page to end its access there.\n")
		}
		return nil
	case urOptionBool(options, "replace"):
		return urPlanSignin(ctx, cli, args, true)
	default:
		return urPlanSignin(ctx, cli, args, false)
	}
}

// An absent terminal and any answer except yes refuse the act.
func urPlanConfirm(cli *urCli, question string) error {
	yes, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errors.New("the plan is unchanged")
	}
	return nil
}

// The notice is first. Read the complete signed disclosure on the tty
// and record acknowledgment of that version before beginning any flow.
func urPlanSignin(ctx context.Context, cli *urCli, args *sidecar.DaemonPlanParams, replace bool) error {
	if args.Id == sidecar.PlanIdGrok {
		if err := urPlanConfirm(cli, sidecar.PlanGrokNotice+"\nContinue?"); err != nil {
			return err
		}
		args.NoticeAccepted = true
	} else {
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		tty.Close()
	}
	args.Locale = urDisclosureLocale(cli)
	if err := runUrDisclosuresAck(ctx, cli, args.Network, sidecar.PlanDisclosureId(args.Id)); err != nil {
		return err
	}
	method := sidecar.DaemonMethodPlanConnect
	question := "Connect your " + args.Id + " plan?"
	if replace {
		method = sidecar.DaemonMethodPlanReplace
		question = "End this " + args.Id + " login on all your devices and sign in again?"
	}
	if err := urPlanConfirm(cli, question); err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	notified := func(name string, data json.RawMessage) {
		var page sidecar.PlanPresentation
		if name != sidecar.DaemonNotifyPlanSignin || json.Unmarshal(data, &page) != nil || page.Id != args.Id {
			return
		}
		if page.Confirmation != "" && page.Standing != "" && page.New != "" {
			question := fmt.Sprintf("Replace %s with %s on all devices?", sidecar.HarnessSanitizeLine(page.Standing), sidecar.HarnessSanitizeLine(page.New))
			yes, err := confirmOnTty(cli, question)
			if err != nil {
				cancel()
				return
			}
			reply := &sidecar.DaemonPlanParams{Network: args.Network, Id: args.Id, Confirmation: page.Confirmation, Replace: yes}
			if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanConfirm, reply, true, &struct{}{}); err != nil {
				cancel()
			}
			return
		}
		target, err := url.Parse(page.Url)
		if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil {
			return
		}
		fmt.Fprintln(tty, "Sign in at", sidecar.HarnessSanitizeLine(page.Url))
		if page.UserCode != "" {
			fmt.Fprintln(tty, "Enter code", sidecar.HarnessSanitizeLine(page.UserCode))
		}
		if err := urConnectOpenBrowser(page.Url); err != nil {
			fmt.Fprintln(tty, "Open this page in your browser.")
		}
	}
	if err := urCallDaemonFollowing(ctx, cli, method, args, true, &struct{}{}, notified); err != nil {
		return err
	}
	cli.printf("Connected %s.\n", args.Id)
	return nil
}

// Establish the person’s choice for one existing Cathedral enclave. Require
// its stable id and a fresh controlling-terminal decision in either direction.
func runUrPlanEnclave(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := sidecar.ParseId(urOptionString(options, "<enclave-id>"))
	if err != nil {
		return errors.New("choose one enclave by id")
	}
	args := &sidecar.DaemonPlanEnclaveParams{Network: urOptionString(options, "--network"), Id: id.String(), On: urOptionBool(options, "on")}
	question := fmt.Sprintf("Stop copying personal plan logins to enclave %s?", args.Id)
	if args.On {
		args.Warning = sidecar.PlanCathedralWarning
		question = fmt.Sprintf("%s Copy your personal plan logins to enclave %s?", args.Warning, args.Id)
	}
	yes, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errors.New("plan access is unchanged")
	}
	return cli.callDaemon(ctx, sidecar.DaemonMethodPlanEnclave, args, true, &struct{}{})
}
