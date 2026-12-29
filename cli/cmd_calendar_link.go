// ur calendar link's four forms (DESIGN-COMPUTE §23.6; MAILCAL-M13-04): set, ls, rm and default, each over the daemon's
// calendar.link methods; cmd_calendar.go's header says what each does. The secret a set reads stays in this process for
// the call alone: read with echo off from /dev/tty, sent to the daemon over its peer-uid socket, and zeroed after.

package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The terminal's answer is yes.
func urCalendarYes(answer string) bool {
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

// Prints what a check found on the terminal: the calendar, the hosts, what else the credential opens, and the words of
// what a link is.
func printUrCalendarCheck(tty urTty, check *sidecar.CalendarLinkCheck) {
	if check.Chosen != nil {
		fmt.Fprintf(tty, "  calendar  %s\n", sidecar.HarnessSanitizeLine(check.Chosen.Summary))
		if check.Chosen.TimeZone != "" {
			fmt.Fprintf(tty, "  zone      %s\n", sidecar.HarnessSanitizeLine(check.Chosen.TimeZone))
		}
		if check.Chosen.Audience != "" {
			fmt.Fprintf(tty, "  shared    %s\n", sidecar.HarnessSanitizeLine(check.Chosen.Audience))
		}
	}
	for _, host := range check.Hosts {
		fmt.Fprintf(tty, "  host      %s\n", sidecar.HarnessSanitizeLine(host))
	}
	if check.Private {
		if check.PlainHttp {
			fmt.Fprintf(tty, "  reached   over your network's overlay, plain http to one of its sidecars\n")
		} else {
			fmt.Fprintf(tty, "  reached   over your network's overlay, its key pinned: %s\n", sidecar.HarnessSanitizeLine(check.Pin))
		}
	}
	if check.Reach != "" {
		fmt.Fprintf(tty, "  note      %s\n", sidecar.HarnessSanitizeLine(check.Reach))
	}
	if check.Ask != "" {
		fmt.Fprintf(tty, "  instead   %s\n", sidecar.HarnessSanitizeLine(check.Ask))
	}
	fmt.Fprintf(tty, "\n%s\n\n", sidecar.HarnessSanitizeLine(check.Notice))
}

// ur calendar link set: the secret from /dev/tty, or for google and microsoft the connection named, then the check,
// the pin and the calendar picked there, and the person's yes before the Confirm method saves it.
func runUrCalendarLinkSet(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonCalendarLinkParams{
		Network: urOptionString(options, "--network"),
		Label:   urOptionString(options, "<label>"),
		Default: urOptionBool(options, "--default"),
	}
	if google, microsoft := urOptionBool(options, "--google"), urOptionBool(options, "--microsoft"); google || microsoft {
		// a connection's: no secret of its own, its calls through the connection's exit (§25.13)
		params.Form = sidecar.CalendarLinkFormGoogle
		if microsoft {
			params.Form = sidecar.CalendarLinkFormMicrosoft
		}
		params.Connection = urOptionString(options, "--connection")
		params.Egress = sidecar.AclComputeEgressAuto
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		defer tty.Close()
		return finishUrCalendarLinkSet(ctx, cli, tty, params)
	}
	switch egress := urOptionString(options, "--egress"); egress {
	case "", string(sidecar.AclComputeEgressAuto):
		params.Egress = sidecar.AclComputeEgressAuto
	case string(sidecar.AclComputeEgressDirect):
		params.Egress = sidecar.AclComputeEgressDirect
	default:
		return errUrCalendarEgress
	}
	prompt := ""
	if address := urOptionString(options, "--caldav"); address != "" {
		params.Form = sidecar.CalendarLinkFormCaldav
		params.Address = address
		params.Username = urOptionString(options, "--user")
		prompt = fmt.Sprintf("App password for %s at %s (not shown): ", sidecar.HarnessSanitizeLine(params.Username),
			sidecar.HarnessSanitizeLine(address))
	} else {
		params.Form = sidecar.CalendarLinkFormIcs
		prompt = "The calendar's ICS address, kept sealed and never shown again (not shown): "
	}
	// only the terminal: never argv, the environment or stdin, which a pipe or another process could fill
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	secret, err := tty.readSecretLine(prompt)
	fmt.Fprint(tty, "\n")
	if err != nil {
		return err
	}
	defer clear(secret)
	if len(secret) == 0 {
		return errUrCalendarNoSecret
	}
	params.Secret = string(secret)
	defer func() { params.Secret = "" }()
	return finishUrCalendarLinkSet(ctx, cli, tty, params)
}

// The rest of a set from the check: the pin and the calendar picked on tty, what it is shown, and the person's yes
// before the Confirm method saves it.
func finishUrCalendarLinkSet(ctx context.Context, cli *urCli, tty urTty, params *sidecar.DaemonCalendarLinkParams) error {
	check := &sidecar.CalendarLinkCheck{}
	if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarLinkCheck, params, false, check); err != nil {
		return err
	}
	if check.NeedsPin {
		fmt.Fprintf(tty, "%s is a private name of your network. Its key's SHA-256 is\n  %s\nPin this key, so the link reaches only this server? [y/N] ",
			sidecar.HarnessSanitizeLine(check.Host), sidecar.HarnessSanitizeLine(check.Pin))
		answer, err := tty.readLine()
		if err != nil {
			return err
		}
		if !urCalendarYes(answer) {
			return errUrCalendarNotSaved
		}
		params.Pin = check.Pin
		if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarLinkCheck, params, false, check); err != nil {
			return err
		}
	}
	if check.Chosen == nil {
		if len(check.Calendars) == 0 {
			return fmt.Errorf("no calendar was found there: no link was saved")
		}
		fmt.Fprintf(tty, "The calendars there:\n")
		for i, calendar := range check.Calendars {
			fmt.Fprintf(tty, "  %d  %s\n", i+1, sidecar.HarnessSanitizeLine(calendar.Summary))
		}
		fmt.Fprintf(tty, "Which one? [1-%d] ", len(check.Calendars))
		answer, err := tty.readLine()
		if err != nil {
			return err
		}
		picked, err := strconv.Atoi(strings.TrimSpace(answer))
		if err != nil || picked < 1 || len(check.Calendars) < picked {
			return errUrCalendarNotSaved
		}
		check.Chosen = check.Calendars[picked-1]
	}
	if check.Chosen.Url != "" {
		params.Calendar = check.Chosen.Url
	}
	if check.Chosen.Id != "" {
		params.Calendar = check.Chosen.Id
	}
	fmt.Fprintf(tty, "The link %s:\n", sidecar.HarnessSanitizeLine(params.Label))
	if check.Connection != "" {
		fmt.Fprintf(tty, "  through   your %s connection %s\n", sidecar.HarnessSanitizeLine(check.Provider), sidecar.HarnessSanitizeLine(check.Connection))
	}
	printUrCalendarCheck(tty, check)
	switch {
	case check.Egress == sidecar.AclComputeEgressDirect && params.Egress == sidecar.AclComputeEgressDirect:
		fmt.Fprintf(tty, "Its calls leave from this device's own address, not an exit (--egress direct).\n")
	case check.Egress == sidecar.AclComputeEgressDirect:
		fmt.Fprintf(tty, "Your network's rules send its calls from this device's own address, not an exit.\n")
	case check.Egress != "" && params.Egress == sidecar.AclComputeEgressDirect:
		fmt.Fprintf(tty, "Your network's rules send its calls through an exit, whatever --egress says.\n")
	}
	fmt.Fprintf(tty, "Save this link? [y/N] ")
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !urCalendarYes(answer) {
		return errUrCalendarNotSaved
	}
	saved := &sidecar.CalendarLinkSaveResult{}
	if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarLinkSet, params, true, saved); err != nil {
		return err
	}
	if saved.Link != nil {
		cli.printf("saved       %s: %s\n", sidecar.HarnessSanitizeLine(saved.Link.Label), sidecar.HarnessSanitizeLine(saved.Link.Calendar))
	}
	return nil
}

// ur calendar link ls: label, provider host, form, writable, default and egress.
func runUrCalendarLinkLs(ctx context.Context, cli *urCli, options docopt.Opts) error {
	views := []*sidecar.CalendarLinkView{}
	params := &sidecar.DaemonCalendarParams{Network: urOptionString(options, "--network")}
	if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarLinkLs, params, false, &views); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrComputeJson(cli, views)
	}
	if len(views) == 0 {
		cli.printf("no calendar link: ur calendar link set adds one\n")
		return nil
	}
	for _, view := range views {
		access := "reads"
		if view.Writable {
			access = "writes"
		}
		marks := []string{string(view.Form), access, "egress " + string(view.Egress)}
		if view.Default {
			marks = append(marks, "default")
		}
		if view.Private {
			marks = append(marks, "private")
		}
		cli.printf("%-12s %s  %s  %s\n", sidecar.HarnessSanitizeLine(view.Label), sidecar.HarnessSanitizeLine(view.Host),
			sidecar.HarnessSanitizeLine(view.Calendar), strings.Join(marks, ", "))
	}
	return nil
}

// ur calendar link rm: the person's yes on /dev/tty, then the Confirm method; the provider's revocation page named.
func runUrCalendarLinkRm(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonCalendarLabelParams{Network: urOptionString(options, "--network"), Label: urOptionString(options, "<label>")}
	yes, err := confirmOnTty(cli, fmt.Sprintf("Remove the calendar link %s, so no agent's tool reaches that calendar?", sidecar.HarnessSanitizeLine(params.Label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrCalendarNotRemoved
	}
	removed := &sidecar.CalendarLinkRemoved{}
	if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarLinkRm, params, true, removed); err != nil {
		return err
	}
	cli.printf("removed     %s\n", sidecar.HarnessSanitizeLine(removed.Label))
	if removed.Revoke != "" {
		cli.printf("its app password still works at the provider: %s\n", sidecar.HarnessSanitizeLine(removed.Revoke))
	}
	return nil
}

// ur calendar link default: the person's yes on /dev/tty, then the Confirm method.
func runUrCalendarLinkDefault(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonCalendarLabelParams{Network: urOptionString(options, "--network"), Label: urOptionString(options, "<label>")}
	yes, err := confirmOnTty(cli, fmt.Sprintf("Send new events to the calendar link %s when a call names none?", sidecar.HarnessSanitizeLine(params.Label)))
	if err != nil {
		return err
	}
	if !yes {
		return errUrCalendarNotChanged
	}
	view := &sidecar.CalendarLinkView{}
	if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarLinkDefault, params, true, view); err != nil {
		return err
	}
	cli.printf("default     %s\n", sidecar.HarnessSanitizeLine(view.Label))
	return nil
}
