// ur support auto (DESIGN-COMPUTE §28.6's automatic reports): the person's grants for automatic failure reports, off
// until they turn them on, each with an end, and what would go. The person's own acts, refused to a caller with a
// harness process among its ancestors:
//
//	ur support auto [--json] [--network=<net>]
//	    whether automatic reports are on, until when, for the network and for each agent, and what holds them
//	ur support auto on [--agent=<name> | --indexer] [--days=<n>] [--network=<net>]
//	    on for sidecar's own failures and every agent's reports, or for one agent's alone, for 30 days or the days
//	    named, at most 90, confirmed on /dev/tty after the words of what goes; again moves the end. With --indexer it
//	    is on for the network's indexer enclave alone, an Owner's or Admin's act for the network, since that enclave is
//	    no one member's
//	ur support auto off [--agent=<name> | --indexer] [--network=<net>]
//	    off for one agent, or, with none named, for the network and every agent; what waits is not sent. With
//	    --indexer it is off for the network's indexer enclave alone, which no other off ends
//	ur support auto preview [<code>] [--network=<net>]
//	    the exact report that would go now for each failure the support log holds, or for one code, printed only to the
//	    terminal and never sent

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur support auto calls (support_daemon.go).
const (
	urMethodSupportAuto        = sidecar.DaemonMethodSupportAuto
	urMethodSupportAutoSet     = sidecar.DaemonMethodSupportAutoSet
	urMethodSupportAutoPreview = sidecar.DaemonMethodSupportAutoPreview
)

// ur support auto's forms.
func runUrSupportAuto(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	params.Agent = urOptionString(options, "--agent")
	params.Indexer = options["--indexer"] == true
	switch {
	case options["preview"] == true:
		return runUrSupportAutoPreview(ctx, cli, options, params)
	case options["on"] == true, options["off"] == true:
		return runUrSupportAutoSet(ctx, cli, options, params)
	}
	reply := &sidecar.SupportAutoView{}
	if err := cli.callDaemon(ctx, urMethodSupportAuto, params, false, reply); err != nil {
		return err
	}
	if jsonOutput, _ := options.Bool("--json"); jsonOutput {
		return urSupportPrintJson(cli.printed(), reply)
	}
	renderUrSupportAuto(cli, reply)
	return nil
}

// ur support auto on and off, after the person's yes on /dev/tty.
func runUrSupportAutoSet(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	whose := "sidecar's own failures and your agents' reports"
	switch {
	case params.Agent != "":
		whose = "agent " + sidecar.ApprovalPrintable(params.Agent) + "'s reports"
	case params.Indexer:
		whose = "the failures of your network's indexer enclave"
	}
	question := fmt.Sprintf("stop automatic reports of %s to URnetwork's support?", whose)
	params.Auto = "off"
	if options["on"] == true {
		if days := urOptionString(options, "--days"); days != "" {
			count, err := strconv.Atoi(days)
			if err != nil || count < 1 {
				return fmt.Errorf("%q is not a number of days", days)
			}
			params.Days = count
		} else {
			// the daemon's own default, which the question names and the grant then takes
			view := &sidecar.SupportAutoView{}
			if err := cli.callDaemon(ctx, urMethodSupportAuto, params, false, view); err != nil {
				return err
			}
			params.Days = view.DefaultDays
		}
		params.Auto = "on"
		length := fmt.Sprintf("%d days", params.Days)
		if params.Days == 1 {
			length = "1 day"
		}
		question = fmt.Sprintf("send automatic reports of %s to URnetwork's support for %s? A report holds a failure's code, how often it came, sidecar's version and this system's kind, no text, no name and no address.",
			whose, length)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.SupportAutoView{}
	if err := cli.callDaemon(ctx, urMethodSupportAutoSet, params, true, reply); err != nil {
		return err
	}
	renderUrSupportAuto(cli, reply)
	return nil
}

// ur support auto preview: the reports on /dev/tty alone.
func runUrSupportAutoPreview(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	params.Code = urOptionString(options, "<code>")
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	reply := &sidecar.SupportAutoPreview{}
	if err := cli.callDaemon(ctx, urMethodSupportAutoPreview, params, false, reply); err != nil {
		return err
	}
	return renderUrSupportAutoPreview(tty, reply)
}

// The reports, each as the bytes a send posts, but for the reference each send makes.
func renderUrSupportAutoPreview(tty io.Writer, reply *sidecar.SupportAutoPreview) error {
	if len(reply.Reports) == 0 {
		fmt.Fprintln(tty, "The support log holds no failure an automatic report would send.")
		return nil
	}
	for _, report := range reply.Reports {
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintf(tty, "%s\n", encoded)
	}
	fmt.Fprintln(tty, "Nothing was sent. client_ref is made as a report is queued.")
	return nil
}

// The grants as one line each, and what holds them.
func renderUrSupportAuto(cli *urCli, view *sidecar.SupportAutoView) {
	until := func(millis int64) string {
		return time.UnixMilli(millis).UTC().Format(time.RFC3339)
	}
	if view.On {
		cli.printf("automatic reports: on until %s\n", until(view.ExpiresMillis))
	} else {
		cli.printf("automatic reports: off\n")
	}
	for _, agent := range view.Agents {
		cli.printf("agent %s: on until %s\n", sidecar.ApprovalPrintable(agent.Agent), until(agent.ExpiresMillis))
	}
	switch indexer := view.Indexer; {
	case indexer == nil:
	case indexer.On:
		cli.printf("the network's indexer enclave: on until %s\n", until(indexer.ExpiresMillis))
	case indexer.CanSet:
		cli.printf("the network's indexer enclave: off\n")
	}
	switch {
	case !view.Network:
		cli.printf("the network's support settings let none go now\n")
	case !view.NetworkAgents:
		cli.printf("the network's support settings let no agent's go now\n")
	}
}
